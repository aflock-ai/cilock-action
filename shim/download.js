// Node-builtin stand-in for @actions/tool-cache's downloadTool, including the
// parts of @actions/http-client 2.2.3 it relied on: redirect following, the
// https-to-http downgrade refusal and the three-attempt retry, with the same
// log messages. Proxies are not supported: a set HTTP(S)_PROXY is refused.

"use strict";

const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const https = require("https");
const path = require("path");
const stream = require("stream");
const util = require("util");

const { info, debug } = require("./core");

const USER_AGENT = "actions/tool-cache";
const REDIRECT_CODES = [301, 302, 303, 307, 308];
const MAX_REDIRECTS = 50;
// A connection that sends nothing for this long is abandoned, so a stalled
// server costs one attempt rather than the whole job. It is an idle timeout:
// it covers the wait for headers and every gap in the body.
const IDLE_TIMEOUT_MS = 60 * 1000;

class HTTPError extends Error {
  constructor(httpStatusCode) {
    super(`Unexpected HTTP response: ${httpStatusCode}`);
    this.httpStatusCode = httpStatusCode;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

// PROXY_VARS are the variables @actions/http-client honoured. This module has
// no proxy support (no CONNECT tunnel, no NO_PROXY matching), so a set one is
// refused before any request rather than silently bypassed: a runner that
// needs the proxy would otherwise fail later with a connect error that hides
// why, and one that is meant to bypass it cannot be told apart here.
const PROXY_VARS = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"];

function refuseProxy() {
  const set = PROXY_VARS.find((name) => process.env[name]);
  if (set) {
    throw new Error(
      `${set} is set, but the cilock-action shim downloads without proxy support. Unset ${set} for this step, or pin cilock-action to a release that predates the builtin downloader.`,
    );
  }
}

// abortWhenIdle destroys req once its socket has been silent for the idle
// timeout; the error reaches the caller through req's own "error" event.
function abortWhenIdle(req, what) {
  const ms = getGlobal("TEST_DOWNLOAD_TOOL_IDLE_TIMEOUT_MS", IDLE_TIMEOUT_MS);
  req.setTimeout(ms, () => {
    req.destroy(new Error(`${what} timed out after ${ms} ms without data`));
  });
}

// requestRaw hands Node the parsed URL itself, never a host/port/path built
// from its fields: http.request's own URL conversion is the one place that
// turns an authority into a socket address (it strips an IPv6 literal's
// brackets, which URL.hostname keeps), and it serves the first request and
// every redirect alike.
function requestRaw(parsedUrl) {
  return new Promise((resolve, reject) => {
    const usingSsl = parsedUrl.protocol === "https:";
    const req = (usingSsl ? https : http).request(
      parsedUrl,
      { method: "GET", headers: { "user-agent": USER_AGENT } },
      resolve,
    );
    req.on("error", reject);
    // The socket timeout outlives the headers, so a body that stalls is cut
    // too: destroying req errors the response stream the pipeline reads.
    abortWhenIdle(req, `GET ${parsedUrl.href}`);
    req.end();
  });
}

// httpGet is HttpClient.get with allowRetries=false: it follows up to 50
// redirects, refuses an https-to-http downgrade, and returns the final
// response unread. A relative Location resolves against the URL that sent
// it (http-client threw on one; RFC 9110 10.2.2 allows it).
async function httpGet(requestUrl) {
  const parsedUrl = new URL(requestUrl);
  let currentUrl = parsedUrl;
  let response = await requestRaw(parsedUrl);
  let redirectsRemaining = MAX_REDIRECTS;
  while (
    response.statusCode &&
    REDIRECT_CODES.includes(response.statusCode) &&
    redirectsRemaining > 0
  ) {
    const redirectUrl = response.headers["location"];
    if (!redirectUrl) {
      break;
    }
    const parsedRedirectUrl = new URL(redirectUrl, currentUrl);
    if (
      parsedUrl.protocol === "https:" &&
      parsedUrl.protocol !== parsedRedirectUrl.protocol
    ) {
      throw new Error(
        "Redirect from HTTPS to HTTP protocol. This downgrade is not allowed for security reasons. If you want to allow this behavior, set the allowRedirectDowngrade option to true.",
      );
    }
    response.resume();
    currentUrl = parsedRedirectUrl;
    response = await requestRaw(parsedRedirectUrl);
    redirectsRemaining--;
  }
  return response;
}

function getTempDirectory() {
  const tempDirectory = process.env["RUNNER_TEMP"] || "";
  assert.ok(tempDirectory, "Expected RUNNER_TEMP to be defined");
  return tempDirectory;
}

function getGlobal(key, defaultValue) {
  const value = global[key];
  return value !== undefined ? value : defaultValue;
}

async function downloadToolAttempt(url, dest) {
  if (fs.existsSync(dest)) {
    throw new Error(`Destination file path ${dest} already exists`);
  }
  const response = await httpGet(url);
  if (response.statusCode !== 200) {
    response.resume();
    debug(
      `Failed to download from "${url}". Code(${response.statusCode}) Message(${response.statusMessage})`,
    );
    throw new HTTPError(response.statusCode);
  }
  let succeeded = false;
  try {
    await util.promisify(stream.pipeline)(response, fs.createWriteStream(dest));
    debug("download complete");
    succeeded = true;
    return dest;
  } finally {
    if (!succeeded) {
      debug("download failed");
      try {
        fs.rmSync(dest, { force: true, recursive: true });
      } catch (err) {
        debug(`Failed to delete '${dest}'. ${err.message}`);
      }
    }
  }
}

// downloadTool streams url to a fresh file under RUNNER_TEMP. Three attempts,
// 10-20 s apart; a 4xx other than 408/429 is final at once.
async function downloadTool(url, dest) {
  refuseProxy();
  dest = dest || path.join(getTempDirectory(), crypto.randomUUID());
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  debug(`Downloading ${url}`);
  debug(`Destination ${dest}`);
  const maxAttempts = 3;
  const minSeconds = Math.floor(
    getGlobal("TEST_DOWNLOAD_TOOL_RETRY_MIN_SECONDS", 10),
  );
  const maxSeconds = Math.floor(
    getGlobal("TEST_DOWNLOAD_TOOL_RETRY_MAX_SECONDS", 20),
  );
  const isRetryable = (err) =>
    !(
      err instanceof HTTPError &&
      err.httpStatusCode &&
      err.httpStatusCode < 500 &&
      err.httpStatusCode !== 408 &&
      err.httpStatusCode !== 429
    );
  for (let attempt = 1; attempt < maxAttempts; attempt++) {
    try {
      return await downloadToolAttempt(url, dest);
    } catch (err) {
      if (!isRetryable(err)) {
        throw err;
      }
      info(err.message);
    }
    const seconds =
      Math.floor(Math.random() * (maxSeconds - minSeconds + 1)) + minSeconds;
    info(`Waiting ${seconds} seconds before trying again`);
    await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
  }
  return await downloadToolAttempt(url, dest);
}

module.exports = { downloadTool, getTempDirectory, HTTPError };
