"use strict";

// Behaviour tests for core.js and download.js, the builtin replacements for
// @actions/core and @actions/tool-cache's downloadTool. Local HTTP servers
// only, no external network. Anything that asserts on stdout runs in a child
// Node process (node() below).

const { test, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");

const core = require("./core");
const { downloadTool } = require("./download");

const ENV_KEYS = [
  "RUNNER_TEMP",
  "INPUT_VERSION",
  "INPUT_CILOCK-BINARY-URL",
  "GITHUB_OUTPUT",
  "HTTP_PROXY",
  "http_proxy",
  "HTTPS_PROXY",
  "https_proxy",
  "NO_PROXY",
  "no_proxy",
];
let savedEnv;
let tmp;

beforeEach(() => {
  savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  for (const k of ENV_KEYS) delete process.env[k];
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "shim-test-"));
  process.env.RUNNER_TEMP = tmp;
  global.TEST_DOWNLOAD_TOOL_RETRY_MIN_SECONDS = 0;
  global.TEST_DOWNLOAD_TOOL_RETRY_MAX_SECONDS = 0;
});

afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  fs.rmSync(tmp, { recursive: true, force: true });
  delete global.TEST_DOWNLOAD_TOOL_RETRY_MIN_SECONDS;
  delete global.TEST_DOWNLOAD_TOOL_RETRY_MAX_SECONDS;
  delete global.TEST_DOWNLOAD_TOOL_IDLE_TIMEOUT_MS;
  process.exitCode = undefined;
});

// node runs script in a child Node process, so assertions see exactly what
// the action would print and its real exit code. The test runner reports over
// this process's stdout, so the parent never redirects its own.
function node(script, env = {}) {
  return new Promise((resolve) => {
    const cp = childProcess.spawn(process.execPath, ["-e", script], {
      cwd: __dirname,
      env: { ...process.env, ...env },
    });
    let stdout = "";
    let stderr = "";
    cp.stdout.on("data", (d) => (stdout += d));
    cp.stderr.on("data", (d) => (stderr += d));
    cp.on("close", (status) => resolve({ stdout, stderr, status }));
  });
}

const ZERO_BACKOFF =
  "global.TEST_DOWNLOAD_TOOL_RETRY_MIN_SECONDS = 0; global.TEST_DOWNLOAD_TOOL_RETRY_MAX_SECONDS = 0;";

test("getInput reads INPUT_<NAME> uppercased, hyphens kept, trimmed", () => {
  process.env["INPUT_CILOCK-BINARY-URL"] = "  https://example.test/x  ";
  assert.equal(core.getInput("cilock-binary-url"), "https://example.test/x");
  assert.equal(core.getInput("version"), "");
});

test("setFailed emits an escaped ::error:: command and sets exit code 1", async () => {
  const { stdout, status } = await node(
    `require("./core").setFailed("100% bad\\r\\nnext")`,
  );
  assert.equal(stdout, `::error::100%25 bad%0D%0Anext${os.EOL}`);
  assert.equal(status, 1);
});

// --- downloadTool --------------------------------------------------------

function serve(handler, host = "127.0.0.1") {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once("error", reject);
    server.listen(0, host, () => resolve(server));
  });
}

function urlOf(server, p) {
  const { address, port } = server.address();
  const host = net.isIPv6(address) ? `[${address}]` : address;
  return `http://${host}:${port}${p}`;
}

// A runner with IPv6 disabled cannot bind ::1; those tests skip rather than
// pass, so the skip is visible in the report.
async function ipv6Loopback() {
  try {
    const probe = await serve(() => {}, "::1");
    probe.close();
    return true;
  } catch {
    return false;
  }
}

test("downloadTool retries a 5xx and succeeds on the second attempt", async () => {
  let hits = 0;
  const server = await serve((req, res) => {
    hits++;
    assert.equal(req.headers["user-agent"], "actions/tool-cache");
    if (hits === 1) {
      res.writeHead(500);
      res.end("boom");
      return;
    }
    res.writeHead(200);
    res.end("payload");
  });
  try {
    const { stdout, stderr, status } = await node(
      `${ZERO_BACKOFF}
       require("./download").downloadTool(process.env.URL)
         .then((f) => console.error("FILE=" + f));`,
      { URL: urlOf(server, "/asset") },
    );
    assert.equal(status, 0, stderr);
    assert.equal(hits, 2);
    const file = stderr.match(/^FILE=(.*)$/m)[1];
    assert.equal(fs.readFileSync(file, "utf8"), "payload");
    assert.equal(path.dirname(file), tmp);
    // Visible lines exactly; ::debug:: lines show only with step debug on.
    const visible = stdout.split(os.EOL).filter((l) => !l.startsWith("::debug::"));
    assert.deepEqual(visible, [
      "Unexpected HTTP response: 500",
      "Waiting 0 seconds before trying again",
      "",
    ]);
    assert.match(stdout, new RegExp(`^::debug::Downloading ${urlOf(server, "/asset")}$`, "m"));
  } finally {
    server.close();
  }
});

test("downloadTool gives up after three attempts with the last error", async () => {
  let hits = 0;
  const server = await serve((req, res) => {
    hits++;
    res.writeHead(503);
    res.end();
  });
  try {
    const { stderr, status } = await node(
      `${ZERO_BACKOFF}
       require("./download").downloadTool(process.env.URL)
         .catch((e) => { console.error("ERR=" + e.message); process.exitCode = 2; });`,
      { URL: urlOf(server, "/asset") },
    );
    assert.equal(status, 2);
    assert.match(stderr, /^ERR=Unexpected HTTP response: 503$/m);
    assert.equal(hits, 3);
  } finally {
    server.close();
  }
});

test("downloadTool does not retry a 404", async () => {
  let hits = 0;
  const server = await serve((req, res) => {
    hits++;
    res.writeHead(404);
    res.end();
  });
  try {
    await assert.rejects(downloadTool(urlOf(server, "/missing")), {
      message: "Unexpected HTTP response: 404",
    });
    assert.equal(hits, 1);
  } finally {
    server.close();
  }
});

// Every connection the downloader opens, the first request and each redirect
// hop (absolute or relative), must reach the host its URL names, for every
// spelling of that host. requestRaw is the only place a URL becomes a socket,
// so this quantifies over all of them.
test("every hop reaches the host its URL names, for each host spelling", async (t) => {
  const hosts = ["127.0.0.1"];
  if (await ipv6Loopback()) hosts.push("::1");
  else t.diagnostic("no IPv6 loopback on this host; [::1] cases not run");
  for (const host of hosts) {
    const seen = [];
    const target = await serve((req, res) => {
      seen.push(req.headers.host);
      if (req.url === "/rel/hop") {
        res.writeHead(302, { location: "blob" });
        res.end();
        return;
      }
      res.writeHead(req.url === "/rel/blob" || req.url === "/blob" ? 200 : 404);
      res.end(`from-${host}`);
    }, host);
    const front = await serve((req, res) => {
      res.writeHead(302, { location: urlOf(target, "/blob") });
      res.end();
    });
    const authority = new URL(urlOf(target, "/")).host;
    try {
      for (const [hop, url] of [
        ["direct", urlOf(target, "/blob")],
        ["relative redirect", urlOf(target, "/rel/hop")],
        ["absolute redirect", urlOf(front, "/abs")],
      ]) {
        seen.length = 0;
        const file = await downloadTool(url);
        assert.equal(fs.readFileSync(file, "utf8"), `from-${host}`, `${host} ${hop}`);
        assert.ok(seen.length > 0, `${host} ${hop}: target never reached`);
        for (const h of seen) assert.equal(h, authority, `${host} ${hop}`);
      }
    } finally {
      front.close();
      target.close();
    }
  }
});

// Proxy support was cut: every variable http-client honoured, for either
// scheme and whatever NO_PROXY says, refuses before a single request, so the
// failure names the variable instead of surfacing as a connect error.
test("downloadTool refuses any proxy variable before connecting", async () => {
  let hits = 0;
  const server = await serve((req, res) => {
    hits++;
    res.writeHead(200);
    res.end("must-not-download");
  });
  try {
    for (const name of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]) {
      for (const noProxy of [undefined, "*"]) {
        for (const k of ENV_KEYS.filter((k) => /proxy/i.test(k))) delete process.env[k];
        process.env[name] = "http://proxy.example.test:3128";
        if (noProxy) process.env.NO_PROXY = noProxy;
        for (const url of [urlOf(server, "/asset"), "https://releases.example.test/asset"]) {
          await assert.rejects(downloadTool(url), {
            message: new RegExp(`^${name} is set, but the cilock-action shim downloads without proxy support\\.`),
          });
        }
      }
    }
    assert.equal(hits, 0);
  } finally {
    server.close();
  }
});

test("downloadTool abandons a server that never sends headers and retries", async () => {
  global.TEST_DOWNLOAD_TOOL_IDLE_TIMEOUT_MS = 200;
  let hits = 0;
  const server = await serve((req, res) => {
    hits++;
    if (hits === 1) return; // accept, then say nothing
    res.writeHead(200);
    res.end("after-stall");
  });
  try {
    const file = await downloadTool(urlOf(server, "/asset"));
    assert.equal(fs.readFileSync(file, "utf8"), "after-stall");
    assert.equal(hits, 2);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test("downloadTool abandons a body that stalls mid-stream and retries", async () => {
  global.TEST_DOWNLOAD_TOOL_IDLE_TIMEOUT_MS = 200;
  let hits = 0;
  const server = await serve((req, res) => {
    hits++;
    res.writeHead(200, { "content-length": "11" });
    if (hits === 1) {
      res.write("half"); // then stall with seven bytes owed
      return;
    }
    res.end("whole-again");
  });
  try {
    const file = await downloadTool(urlOf(server, "/asset"));
    assert.equal(fs.readFileSync(file, "utf8"), "whole-again");
    assert.equal(hits, 2);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test("downloadTool requires RUNNER_TEMP", async () => {
  delete process.env.RUNNER_TEMP;
  await assert.rejects(downloadTool("http://127.0.0.1:1/x"), {
    message: "Expected RUNNER_TEMP to be defined",
  });
});
