// Node-builtin stand-in for the three @actions/core calls the action shim
// makes (getInput, info, setFailed), plus the ::debug:: writer the download
// path uses. Output is byte-identical to @actions/core 1.11.1, which the shim
// used to vendor.

"use strict";

const os = require("os");

function getInput(name) {
  const val =
    process.env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`] || "";
  return val.trim();
}

function isDebug() {
  return process.env["RUNNER_DEBUG"] === "1";
}

function info(message) {
  process.stdout.write(message + os.EOL);
}

// debug writes a ::debug:: command; the runner shows it only with step
// debug logging on. The shim keeps tool-cache's download and extract lines.
function debug(message) {
  process.stdout.write(`::debug::${escapeData(message)}${os.EOL}`);
}

function toCommandValue(input) {
  if (input === null || input === undefined) {
    return "";
  }
  if (typeof input === "string" || input instanceof String) {
    return input;
  }
  return JSON.stringify(input);
}

function escapeData(s) {
  return toCommandValue(s)
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function setFailed(message) {
  process.exitCode = 1;
  const text = message instanceof Error ? message.toString() : message;
  process.stdout.write(`::error::${escapeData(text)}${os.EOL}`);
}

module.exports = { getInput, isDebug, info, debug, setFailed };
