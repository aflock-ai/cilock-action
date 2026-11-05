const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { resolveAsset, exactTag, parseStamp, resolveSource, parseChecksums } = require("./resolve");

// The release stamp jade release mirror writes into a mirrored release commit.
// Absent in the monorepo and in any copy that did not come from a release.
const STAMP_PATH = path.join(__dirname, "release.json");

function sha256Of(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

// fetchVerified downloads the binary src names and returns its path once its
// digest matches: the commit's stamp when there is one, else the release's
// .sha256 sidecar, else (404 on cilock.dev only) the legacy GitHub release.
async function fetchVerified(src, { core, tc }) {
  if (src.sha256) {
    core.info(`Downloading cilock-action ${src.tag} from ${src.url}`);
    const file = await tc.downloadTool(src.url);
    const got = sha256Of(file);
    if (got !== src.sha256) {
      throw new Error(`sha256 mismatch for ${src.assetName}: this commit pins ${src.sha256}, the download is ${got}`);
    }
    core.info(`sha256 verified: ${got} (pinned by this commit's release stamp)`);
    return file;
  }
  let url = src.url;
  let checksumsURL = src.sha256URL;
  let assetName = src.assetName;
  let file;
  try {
    core.info(`Downloading cilock-action ${src.tag} from ${url}`);
    file = await tc.downloadTool(url);
  } catch (e) {
    // Only "this release has no cilock.dev binary" falls back. An outage or
    // a 5xx is reported as itself, never routed around.
    if (!(e && e.httpStatusCode === 404)) throw e;
    ({ url, checksumsURL, assetName } = src.legacy);
    core.info(`${src.url} is not published; downloading the GitHub release ${url}`);
    file = await tc.downloadTool(url);
  }
  const want = parseChecksums(fs.readFileSync(await tc.downloadTool(checksumsURL), "utf8"), assetName);
  const got = sha256Of(file);
  if (got !== want) {
    throw new Error(`sha256 mismatch for ${assetName}: expected ${want}, got ${got}`);
  }
  core.info(`sha256 verified: ${got}`);
  return file;
}
const toolkit = require("./toolkit");

// run takes its three collaborators as a parameter so index.test.js can fake
// the network; the action itself always runs with the builtin toolkit.
async function run({ core, tc, exec, stampPath = STAMP_PATH } = toolkit) {
  try {
    const customURL = core.getInput("cilock-binary-url");

    let binaryPath;
    if (customURL) {
      // Escape hatch: user-supplied binary. The user owns platform fit and
      // integrity (e.g. rookery-builder custom binaries).
      binaryPath = await tc.downloadTool(customURL);
    } else {
      // Fail fast with a clear message on unsupported runners (Windows,
      // exotic arches) instead of a 404 from a nonexistent release asset.
      const { goos, goarch } = resolveAsset(process.platform, process.arch);
      const stamp = fs.existsSync(stampPath) ? parseStamp(fs.readFileSync(stampPath, "utf8")) : null;
      const query = {
        stamp,
        version: core.getInput("version"),
        actionRef: process.env.GITHUB_ACTION_REF,
        goos,
        goarch,
      };
      let src = resolveSource(query);
      if (src.latest) {
        const manifestURL = src.manifestURL;
        const manifest = JSON.parse(fs.readFileSync(await tc.downloadTool(manifestURL), "utf8"));
        // latest must come out of the manifest as a release tag. Anything else
        // re-resolved as "" would quietly pick the stamp or the ref instead.
        const latest = exactTag(manifest && typeof manifest.latest === "string" ? manifest.latest : "");
        if (!latest) {
          throw new Error(`version latest: ${manifestURL} names no release tag (latest: ${JSON.stringify(manifest && manifest.latest)})`);
        }
        src = resolveSource({ ...query, version: latest });
      }
      const downloaded = await fetchVerified(src, { core, tc });
      const extractedDir = await tc.extractTar(downloaded);
      binaryPath = path.join(extractedDir, "cilock-action");
    }

    // Make executable (supported runners are linux/darwin only)
    await exec.exec("chmod", ["+x", binaryPath]);

    // Run the Go binary — it reads INPUT_* env vars directly
    const exitCode = await exec.exec(binaryPath, [], {
      ignoreReturnCode: true,
    });

    if (exitCode !== 0) {
      core.setFailed(`cilock-action exited with code ${exitCode}`);
    }
  } catch (error) {
    core.setFailed(error.message);
  }
}

if (require.main === module) {
  run();
}

module.exports = { run };
