"use strict";

// Behaviour tests for index.js's run() and the extractTar/exec half of
// toolkit.js: the checksum refusal, the binary's outputs, and exit handling,
// with real tar and child processes and a faked release download. No network.

const { test, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const toolkit = require("./toolkit");
const { run } = require("./index");
const { resolveAsset, dlAssetName } = require("./resolve");
const { HTTPError } = require("./download");

const ENV_KEYS = [
  "RUNNER_TEMP",
  "GITHUB_ACTION_REF",
  "INPUT_VERSION",
  "INPUT_CILOCK-BINARY-URL",
  "GITHUB_OUTPUT",
];
let savedEnv;
let tmp;

beforeEach(() => {
  savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  for (const k of ENV_KEYS) delete process.env[k];
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "shim-test-"));
  process.env.RUNNER_TEMP = tmp;
});

afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  fs.rmSync(tmp, { recursive: true, force: true });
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

function fakeCore() {
  const calls = { info: [], failed: [] };
  return {
    calls,
    core: {
      getInput: toolkit.core.getInput,
      info: (m) => calls.info.push(m),
      setFailed: (m) => calls.failed.push(m),
    },
  };
}

// releaseFixture writes a tar.gz holding a `cilock-action` shell script, the
// cilock.dev .sha256 sidecar and the legacy GitHub checksums.txt, and returns
// a fake downloadTool serving them by URL. dlMissing makes every cilock.dev
// URL a 404, as for a release that predates the fan-out's cilock_action build.
function releaseFixture(script, { corruptChecksum = false, tag = "v1.2.3", dlMissing = false } = {}) {
  const { assetName, goos, goarch } = resolveAsset(process.platform, process.arch);
  const dlName = dlAssetName(tag, goos, goarch);
  const src = path.join(tmp, "src");
  fs.mkdirSync(src);
  fs.writeFileSync(path.join(src, "cilock-action"), script);
  const archive = path.join(tmp, "release.tar.gz");
  childProcess.execFileSync("tar", ["-czf", archive, "-C", src, "cilock-action"]);
  let digest = crypto
    .createHash("sha256")
    .update(fs.readFileSync(archive))
    .digest("hex");
  if (corruptChecksum) digest = "0".repeat(64);
  const checksums = path.join(tmp, "checksums.txt");
  fs.writeFileSync(checksums, `${digest}  ${assetName}\n`);
  const sidecar = path.join(tmp, "sidecar.sha256");
  fs.writeFileSync(sidecar, `${"e".repeat(64)}  ${dlName}.other\n${digest}  ${dlName}\n`);
  const dl = `https://cilock.dev/dl/${tag}/`;
  const gh = `https://github.com/aflock-ai/cilock-action/releases/download/${tag}/`;
  const urls = [];
  const downloadTool = async (url) => {
    urls.push(url);
    if (url.startsWith(dl) && dlMissing) throw new HTTPError(404);
    if (url === dl + dlName) return archive;
    if (url === dl + dlName + ".sha256") return sidecar;
    if (url === gh + assetName) return archive;
    if (url === gh + "checksums.txt") return checksums;
    throw new Error(`unexpected url ${url}`);
  };
  return { assetName, dlName, archive, checksums, sidecar, urls, downloadTool, digest, goos, goarch };
}

// stampFile writes a shim/release.json the way the mirror does, pinning this
// platform to digest (the other three get a digest nothing matches).
function stampFile(tag, goos, goarch, digest) {
  const sha256 = {};
  for (const t of ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"]) sha256[t] = "f".repeat(64);
  sha256[`${goos}/${goarch}`] = digest;
  const p = path.join(tmp, "release.json");
  fs.writeFileSync(p, JSON.stringify({ schema: 1, version: tag, sha256 }));
  return p;
}

function neverRuns() {
  const seen = { extracted: false, executed: false };
  return {
    seen,
    tc: (downloadTool) => ({
      downloadTool,
      extractTar: async () => {
        seen.extracted = true;
        return tmp;
      },
    }),
    exec: {
      exec: async () => {
        seen.executed = true;
        return 0;
      },
    },
  };
}

// --- checksum ------------------------------------------------------------

test("a checksum mismatch refuses before anything is extracted or executed", async () => {
  process.env.INPUT_VERSION = "v1.2.3";
  const marker = path.join(tmp, "ran");
  const fx = releaseFixture(`#!/bin/sh\ntouch '${marker}'\n`, {
    corruptChecksum: true,
  });
  const { calls, core } = fakeCore();
  let extracted = false;
  let executed = false;
  await run({
    core,
    tc: {
      downloadTool: fx.downloadTool,
      extractTar: async () => {
        extracted = true;
        return tmp;
      },
    },
    exec: {
      exec: async () => {
        executed = true;
        return 0;
      },
    },
  });

  const got = crypto
    .createHash("sha256")
    .update(fs.readFileSync(fx.archive))
    .digest("hex");
  assert.deepEqual(calls.failed, [
    `sha256 mismatch for ${fx.dlName}: expected ${"0".repeat(64)}, got ${got}`,
  ]);
  assert.equal(extracted, false, "a mismatched archive must not be extracted");
  assert.equal(executed, false, "a mismatched archive must not be executed");
  assert.equal(fs.existsSync(marker), false);
  assert.deepEqual(fx.urls, [
    `https://cilock.dev/dl/v1.2.3/${fx.dlName}`,
    `https://cilock.dev/dl/v1.2.3/${fx.dlName}.sha256`,
  ]);
});

// --- pinning -------------------------------------------------------------

test("a stamped copy verifies against the digest in the commit and fetches no checksum", async () => {
  process.env.GITHUB_ACTION_REF = "692973e3d937129bcbf40652eb9f2f61becf3332";
  const fx = releaseFixture("#!/bin/sh\nexit 0\n", { tag: "v4.9.0" });
  const stampPath = stampFile("v4.9.0", fx.goos, fx.goarch, fx.digest);
  const { calls, core } = fakeCore();
  const r = neverRuns();
  await run({ core, tc: { ...r.tc(fx.downloadTool), extractTar: async () => tmp }, exec: r.exec, stampPath });
  assert.deepEqual(calls.failed, []);
  assert.deepEqual(fx.urls, [`https://cilock.dev/dl/v4.9.0/${fx.dlName}`]);
  assert.ok(calls.info.includes(`sha256 verified: ${fx.digest} (pinned by this commit's release stamp)`), calls.info.join("\n"));
  assert.equal(r.seen.executed, true);
});

test("a stamped copy refuses bytes that differ from its digest, even when the server's sidecar agrees", async () => {
  const fx = releaseFixture("#!/bin/sh\nexit 0\n", { tag: "v4.9.0" });
  const stampPath = stampFile("v4.9.0", fx.goos, fx.goarch, "0".repeat(64));
  const { calls, core } = fakeCore();
  const r = neverRuns();
  await run({ core, tc: r.tc(fx.downloadTool), exec: r.exec, stampPath });
  assert.deepEqual(calls.failed, [
    `sha256 mismatch for ${fx.dlName}: this commit pins ${"0".repeat(64)}, the download is ${fx.digest}`,
  ]);
  assert.deepEqual(fx.urls, [`https://cilock.dev/dl/v4.9.0/${fx.dlName}`]);
  assert.equal(r.seen.extracted, false);
  assert.equal(r.seen.executed, false);
});

test("a malformed stamp fails the step before any download", async () => {
  const stampPath = path.join(tmp, "release.json");
  fs.writeFileSync(stampPath, "{\"schema\":1}");
  const fx = releaseFixture("#!/bin/sh\nexit 0\n");
  const { calls, core } = fakeCore();
  const r = neverRuns();
  await run({ core, tc: r.tc(fx.downloadTool), exec: r.exec, stampPath });
  assert.equal(calls.failed.length, 1);
  assert.match(calls.failed[0], /release stamp/);
  assert.deepEqual(fx.urls, []);
});

test("an unstamped copy with no release ref refuses instead of downloading latest", async () => {
  process.env.GITHUB_ACTION_REF = "main";
  const fx = releaseFixture("#!/bin/sh\nexit 0\n");
  const { calls, core } = fakeCore();
  const r = neverRuns();
  await run({ core, tc: r.tc(fx.downloadTool), exec: r.exec, stampPath: path.join(tmp, "absent.json") });
  assert.equal(calls.failed.length, 1);
  assert.match(calls.failed[0], /no release stamp/);
  assert.deepEqual(fx.urls, []);
  assert.equal(r.seen.executed, false);
});

test("a release that predates cilock.dev falls back to its GitHub release and checksums.txt", async () => {
  process.env.INPUT_VERSION = "v4.6.2";
  const fx = releaseFixture("#!/bin/sh\nexit 0\n", { tag: "v4.6.2", dlMissing: true });
  const { calls, core } = fakeCore();
  const r = neverRuns();
  await run({ core, tc: { ...r.tc(fx.downloadTool), extractTar: async () => tmp }, exec: r.exec, stampPath: path.join(tmp, "absent.json") });
  assert.deepEqual(calls.failed, []);
  assert.deepEqual(fx.urls, [
    `https://cilock.dev/dl/v4.6.2/${fx.dlName}`,
    `https://github.com/aflock-ai/cilock-action/releases/download/v4.6.2/${fx.assetName}`,
    "https://github.com/aflock-ai/cilock-action/releases/download/v4.6.2/checksums.txt",
  ]);
  assert.equal(r.seen.executed, true);
});

test("a cilock.dev failure other than 404 is not papered over by the GitHub fallback", async () => {
  process.env.INPUT_VERSION = "v4.6.2";
  const fx = releaseFixture("#!/bin/sh\nexit 0\n", { tag: "v4.6.2" });
  const downloadTool = async (url) => {
    fx.urls.push(url);
    throw new HTTPError(503);
  };
  const { calls, core } = fakeCore();
  const r = neverRuns();
  await run({ core, tc: r.tc(downloadTool), exec: r.exec, stampPath: path.join(tmp, "absent.json") });
  assert.deepEqual(calls.failed, ["Unexpected HTTP response: 503"]);
  assert.deepEqual(fx.urls, [`https://cilock.dev/dl/v4.6.2/${fx.dlName}`]);
});

test("version latest resolves through the cilock.dev manifest, then verifies that release's sidecar", async () => {
  process.env.INPUT_VERSION = "latest";
  const fx = releaseFixture("#!/bin/sh\nexit 0\n", { tag: "v4.9.0" });
  const manifest = path.join(tmp, "manifest.json");
  fs.writeFileSync(manifest, JSON.stringify({ schema: 1, latest: "v4.9.0", versions: [] }));
  const downloadTool = async (url) => (url === "https://cilock.dev/dl/manifest.json" ? (fx.urls.push(url), manifest) : fx.downloadTool(url));
  const { calls, core } = fakeCore();
  const r = neverRuns();
  await run({ core, tc: { ...r.tc(downloadTool), extractTar: async () => tmp }, exec: r.exec, stampPath: path.join(tmp, "absent.json") });
  assert.deepEqual(calls.failed, []);
  assert.deepEqual(fx.urls, [
    "https://cilock.dev/dl/manifest.json",
    `https://cilock.dev/dl/v4.9.0/${fx.dlName}`,
    `https://cilock.dev/dl/v4.9.0/${fx.dlName}.sha256`,
  ]);
});

// --- outputs -------------------------------------------------------------

// runRelease runs index.js's run() in a child with the real toolkit except
// downloadTool, which serves the fixture instead of github.com.
function runRelease(fx, env = {}) {
  const script = `
    const toolkit = require("./toolkit");
    const { run } = require("./index");
    const downloadTool = async (url) =>
      url.endsWith(".sha256") ? ${JSON.stringify(fx.sidecar)} : ${JSON.stringify(fx.archive)};
    run({ core: toolkit.core, tc: { ...toolkit.tc, downloadTool }, exec: toolkit.exec });
  `;
  return node(script, { INPUT_VERSION: "v1.2.3", ...env });
}

test("a verified release runs the binary, which writes GITHUB_OUTPUT with the multiline delimiter intact", async () => {
  const outputFile = path.join(tmp, "github_output");
  fs.writeFileSync(outputFile, "");
  const fx = releaseFixture(
    [
      "#!/bin/sh",
      'printf "git_oid=abc123\\n" >> "$GITHUB_OUTPUT"',
      'printf "attestation_file<<ghadelimiter_7f\\nline one\\nline two\\nghadelimiter_7f\\n" >> "$GITHUB_OUTPUT"',
      "echo to-stderr >&2",
      "exit 0",
      "",
    ].join("\n"),
  );
  const { stdout, status } = await runRelease(fx, { GITHUB_OUTPUT: outputFile });

  assert.equal(status, 0, stdout);
  assert.doesNotMatch(stdout, /::error::/);
  assert.match(stdout, new RegExp(`^sha256 verified: ${fx.digest}$`, "m"));
  assert.equal(
    fs.readFileSync(outputFile, "utf8"),
    "git_oid=abc123\nattestation_file<<ghadelimiter_7f\nline one\nline two\nghadelimiter_7f\n",
  );
  // @actions/exec echoed each command and forwarded the child's stderr to stdout.
  assert.match(stdout, /^\[command\]\S*chmod \+x \S+cilock-action$/m);
  assert.match(stdout, /^\[command\]\S+cilock-action$/m);
  assert.match(stdout, /^to-stderr$/m);
});

test("a non-zero binary exit fails the step with the exit code", async () => {
  const fx = releaseFixture("#!/bin/sh\nexit 3\n");
  const { stdout, status } = await runRelease(fx);
  assert.equal(status, 1);
  assert.match(stdout, /^::error::cilock-action exited with code 3$/m);
});

// --- exec ----------------------------------------------------------------

test("exec names a missing executable the way @actions/io did", async () => {
  const missing = path.join(tmp, "nope");
  await assert.rejects(toolkit.exec.exec(missing), {
    message: `Unable to locate executable file: ${missing}. Please verify either the file path exists or the file can be found within a directory specified by the PATH environment variable. Also check the file mode to verify the file is executable.`,
  });
});

test("exec rejects a non-zero exit unless ignoreReturnCode", async () => {
  const sh = path.join(tmp, "fail.sh");
  fs.writeFileSync(sh, "#!/bin/sh\nexit 4\n", { mode: 0o755 });
  await assert.rejects(toolkit.exec.exec(sh, [], { silent: true }), {
    message: `The process '${sh}' failed with exit code 4`,
  });
  assert.equal(
    await toolkit.exec.exec(sh, [], { silent: true, ignoreReturnCode: true }),
    4,
  );
});

test("the shim's node exits when a grandchild keeps the pipes open", () => {
  // The binary exits 0 but leaves a grandchild holding its stdout and
  // stderr. After the grace period exec must resolve AND release the pipes,
  // or node stays alive until the grandchild dies.
  const pidFile = path.join(tmp, "grandchild.pid");
  const sh = path.join(tmp, "leak.sh");
  fs.writeFileSync(
    sh,
    `#!/bin/sh\n"${process.execPath}" -e 'require("fs").writeFileSync(process.argv[1], String(process.pid)); setTimeout(() => {}, 60000)' "${pidFile}" &\nexit 0\n`,
    { mode: 0o755 },
  );
  const driver = `require(${JSON.stringify(path.join(__dirname, "toolkit"))}).exec.exec(${JSON.stringify(sh)}, [], { silent: true }).then((c) => console.log("resolved " + c))`;
  const started = Date.now();
  try {
    const res = childProcess.spawnSync(process.execPath, ["-e", driver], {
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(res.signal, null, "shim node was killed by the test timeout: it hung");
    assert.equal(res.status, 0);
    assert.match(res.stdout, /^resolved 0$/m);
    assert.ok(Date.now() - started < 30000);
  } finally {
    try {
      process.kill(Number(fs.readFileSync(pidFile, "utf8")));
    } catch {}
  }
});

// Codex on #17222: a manifest with no usable latest re-resolved as an empty
// version, which picked the stamp (or an exact-tag ref) and ran a release the
// user did not ask for. latest must name a release tag or the step fails.
test("version latest refuses a manifest that names no release, stamped or not", async () => {
  process.env.INPUT_VERSION = "latest";
  process.env.GITHUB_ACTION_REF = "v4.6.2";
  for (const body of [{}, { latest: "" }, { latest: "main" }, { latest: 4 }, null]) {
    for (const stamped of [true, false]) {
      const fx = releaseFixture("#!/bin/sh\nexit 0\n", { tag: "v4.9.0" });
      const manifest = path.join(tmp, "manifest.json");
      fs.writeFileSync(manifest, JSON.stringify(body));
      const downloadTool = async (url) => (url === "https://cilock.dev/dl/manifest.json" ? (fx.urls.push(url), manifest) : fx.downloadTool(url));
      const stampPath = stamped ? stampFile("v4.9.0", fx.goos, fx.goarch, fx.digest) : path.join(tmp, "absent.json");
      const { calls, core } = fakeCore();
      const r = neverRuns();
      await run({ core, tc: r.tc(downloadTool), exec: r.exec, stampPath });
      const what = JSON.stringify({ body, stamped });
      assert.equal(calls.failed.length, 1, what);
      assert.match(calls.failed[0], /names no release tag/, what);
      assert.deepEqual(fx.urls, ["https://cilock.dev/dl/manifest.json"], what);
      assert.equal(r.seen.executed, false, what);
      fs.rmSync(path.join(tmp, "src"), { recursive: true, force: true });
    }
  }
});
