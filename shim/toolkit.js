// The collaborators index.js runs with: Node-builtin stand-ins for the five
// @actions/* calls the shim used to make (core.getInput/info/setFailed,
// tool-cache downloadTool/extractTar, exec.exec). extractTar and exec here
// reproduce @actions/tool-cache 2.0.2 and @actions/exec 1.1.1 on the
// linux/darwin runners the shim supports, including the "[command]" echo and
// every error message.

"use strict";

const childProcess = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const core = require("./core");
const { downloadTool, getTempDirectory } = require("./download");

async function extractTar(file) {
  if (!file) {
    throw new Error("parameter 'file' is required");
  }
  const dest = path.join(getTempDirectory(), crypto.randomUUID());
  fs.mkdirSync(dest, { recursive: true });
  core.debug("Checking tar --version");
  let versionOutput = "";
  await exec("tar", ["--version"], {
    ignoreReturnCode: true,
    silent: true,
    listeners: {
      stdout: (data) => (versionOutput += data.toString()),
      stderr: (data) => (versionOutput += data.toString()),
    },
  });
  core.debug(versionOutput.trim());
  const isGnuTar = versionOutput.toUpperCase().includes("GNU TAR");
  const args = ["xz"];
  if (core.isDebug()) {
    args.push("-v");
  }
  if (isGnuTar) {
    // Suppress warnings when using GNU tar to extract archives created by BSD tar
    args.push("--warning=no-unknown-keyword");
    args.push("--overwrite");
  }
  args.push("-C", dest, "-f", file);
  await exec("tar", args);
  return dest;
}

function isUnixExecutable(stats) {
  return (
    (stats.mode & 1) > 0 ||
    ((stats.mode & 8) > 0 && stats.gid === process.getgid()) ||
    ((stats.mode & 64) > 0 && stats.uid === process.getuid())
  );
}

function tryGetExecutablePath(filePath) {
  let stats;
  try {
    stats = fs.statSync(filePath);
  } catch (err) {
    if (err.code !== "ENOENT") {
      console.log(
        `Unexpected error attempting to determine if executable file exists '${filePath}': ${err}`,
      );
    }
  }
  return stats && stats.isFile() && isUnixExecutable(stats) ? filePath : "";
}

// which is io.which(tool, true) for the linux/darwin runners the shim
// supports: a rooted path must be an executable file, a bare name is looked
// up on PATH.
function which(tool) {
  let found = "";
  if (path.isAbsolute(tool)) {
    found = tryGetExecutablePath(tool);
  } else if (!tool.includes(path.sep)) {
    for (const dir of (process.env.PATH || "").split(path.delimiter)) {
      if (dir && (found = tryGetExecutablePath(path.join(dir, tool)))) {
        break;
      }
    }
  }
  if (!found) {
    throw new Error(
      `Unable to locate executable file: ${tool}. Please verify either the file path exists or the file can be found within a directory specified by the PATH environment variable. Also check the file mode to verify the file is executable.`,
    );
  }
  return found;
}

// exec runs tool with args, echoing "[command]..." and forwarding the
// child's stdout AND stderr to this process's stdout, as @actions/exec did.
// It resolves with the exit code; a non-zero code rejects unless
// ignoreReturnCode. If the child exits but a grandchild holds its stdio open,
// it settles 10 s after exit rather than waiting forever.
async function exec(tool, args = [], options = {}) {
  let toolPath = tool;
  if (!path.isAbsolute(toolPath) && toolPath.includes("/")) {
    toolPath = path.resolve(process.cwd(), toolPath);
  }
  toolPath = which(toolPath);
  if (!options.silent) {
    let cmd = `[command]${toolPath}`;
    for (const a of args) {
      cmd += ` ${a}`;
    }
    process.stdout.write(cmd + os.EOL);
  }
  const listeners = options.listeners || {};
  return new Promise((resolve, reject) => {
    const cp = childProcess.spawn(toolPath, args, {});
    cp.stdout.on("data", (data) => {
      if (listeners.stdout) listeners.stdout(data);
      if (!options.silent) process.stdout.write(data);
    });
    cp.stderr.on("data", (data) => {
      if (listeners.stderr) listeners.stderr(data);
      if (!options.silent) process.stdout.write(data);
    });
    let done = false;
    let timer = null;
    let exitCode = null;
    const finish = (processError) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      cp.removeAllListeners();
      if (processError) {
        reject(
          new Error(
            `There was an error when attempting to execute the process '${toolPath}'. This may indicate the process failed to start. Error: ${processError}`,
          ),
        );
      } else if (exitCode !== 0 && !options.ignoreReturnCode) {
        reject(
          new Error(`The process '${toolPath}' failed with exit code ${exitCode}`),
        );
      } else {
        resolve(exitCode);
      }
    };
    cp.on("error", (err) => finish(err.message));
    cp.on("exit", (code) => {
      exitCode = code;
      if (!timer) {
        timer = setTimeout(() => {
          // A grandchild that inherited the pipes keeps them open, and an
          // open pipe keeps node alive. Release them before settling.
          cp.stdout.destroy();
          cp.stderr.destroy();
          finish();
        }, 10000);
      }
    });
    cp.on("close", (code) => {
      exitCode = code;
      finish();
    });
  });
}

module.exports = {
  core: { getInput: core.getInput, info: core.info, setFailed: core.setFailed },
  tc: { downloadTool, extractTar },
  exec: { exec },
};
