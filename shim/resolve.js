// Pure resolution logic for the cilock-action shim: maps the runner's
// platform/arch to a release asset and the version ref to a download base URL.
// No I/O here — everything is unit-testable with `node --test` (resolve.test.js).

"use strict";

const REPO = "aflock-ai/cilock-action";

// The complete set of goos/goarch targets that cilock releases ship
// (mirrors the cilock release build matrix). Windows is deliberately
// absent: the cilock attestor stack (e.g. omnitrail) is linux/darwin-only,
// so no Windows binaries are released.
const SUPPORTED_TARGETS = [
  "linux/amd64",
  "linux/arm64",
  "darwin/amd64",
  "darwin/arm64",
];

// Node's process.platform → goos. win32 is handled separately for a
// clearer error message.
const OS_MAP = { linux: "linux", darwin: "darwin" };

// Node's process.arch → goarch.
const ARCH_MAP = { x64: "amd64", arm64: "arm64" };

function supportedList() {
  return SUPPORTED_TARGETS.join(", ");
}

// resolveAsset maps Node's (process.platform, process.arch) to the exact
// release asset name. Throws a clear error naming the supported set for
// anything outside it — never lets an unsupported runner fall through to
// an opaque 404.
function resolveAsset(platform, arch) {
  if (platform === "win32") {
    throw new Error(
      `cilock-action does not support Windows runners — cilock binaries are linux/darwin only. ` +
        `Supported targets: ${supportedList()}. Use an ubuntu-* or macos-* runner.`,
    );
  }

  const goos = OS_MAP[platform];
  const goarch = ARCH_MAP[arch];
  if (!goos || !goarch || !SUPPORTED_TARGETS.includes(`${goos}/${goarch}`)) {
    throw new Error(
      `unsupported runner platform/arch: ${platform}/${arch}. ` +
        `Supported targets: ${supportedList()}.`,
    );
  }

  return { goos, goarch, assetName: `cilock-action_${goos}_${goarch}.tar.gz` };
}

// DL is where the release fan-out publishes the cilock-action binaries, each
// one source- and build-attested and verified like cilock's
// (.github/workflows/release-fanout.yml).
const DL = "https://cilock.dev/dl";

// TAG_RE is a release tag: vX.Y.Z with an optional prerelease, leading v optional.
const TAG_RE = /^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?)$/;

// exactTag returns the vX.Y.Z tag v names, or null for a branch, a floating
// alias (v4, v4.6), a commit SHA or anything else.
function exactTag(v) {
  const m = TAG_RE.exec((v || "").trim());
  return m ? `v${m[1]}` : null;
}

// dlAssetName is the fan-out's archive name. The underscore keeps it out of
// the fan-out's cilock-* globs.
function dlAssetName(tag, goos, goarch) {
  return `cilock_action-${tag.slice(1)}-${goos}-${goarch}.tar.gz`;
}

// parseStamp validates shim/release.json, which jade release mirror writes
// into the public repo's commit for a release: the tag and the sha256 of the
// binary for every supported platform, read from the fan-out's manifest. It
// throws on anything malformed: a stamp that is present but unreadable must
// never degrade to an unpinned download.
function parseStamp(text) {
  const fail = (why) => {
    throw new Error(`shim/release.json is not a valid release stamp: ${why}`);
  };
  let s;
  try {
    s = JSON.parse(text);
  } catch (e) {
    fail(e.message);
  }
  if (!s || typeof s !== "object" || Array.isArray(s)) fail("not an object");
  if (s.schema !== 1) fail(`schema ${JSON.stringify(s.schema)}, want 1`);
  const tag = exactTag(s.version);
  if (!tag || tag !== s.version) fail(`version ${JSON.stringify(s.version)} is not a vX.Y.Z tag`);
  if (!s.sha256 || typeof s.sha256 !== "object") fail("no sha256 map");
  const sha256 = {};
  for (const t of SUPPORTED_TARGETS) {
    if (typeof s.sha256[t] !== "string" || !/^[0-9a-f]{64}$/.test(s.sha256[t])) {
      fail(`no lowercase hex sha256 for ${t}`);
    }
    sha256[t] = s.sha256[t];
  }
  return { tag, sha256 };
}

// resolveSource decides which binary to download and what to verify it with.
//
//   - A stamped copy (a mirrored release commit, reached by its tag, the vN
//     alias, main or a commit SHA) downloads its own release and verifies it
//     against the digest in the commit. Nothing the server says can change
//     what runs, so pinning the commit pins the binary.
//   - An explicit version (or, unstamped, an exact tag ref) downloads that
//     release from cilock.dev and verifies it against its .sha256 sidecar,
//     with the GitHub release as the fallback for releases cut before the
//     fan-out built cilock-action.
//   - "latest" is resolved by the caller through the manifest.
//   - An unstamped copy with no release to name refuses: it used to take
//     the latest release, so a pinned SHA ran whatever was newest.
function resolveSource({ stamp, version, actionRef, goos, goarch }) {
  const v = (version || "").trim();
  if (stamp && (v === "" || exactTag(v) === stamp.tag)) {
    const assetName = dlAssetName(stamp.tag, goos, goarch);
    return {
      tag: stamp.tag,
      assetName,
      url: `${DL}/${stamp.tag}/${assetName}`,
      sha256: stamp.sha256[`${goos}/${goarch}`],
    };
  }
  if (v === "latest") return { latest: true, manifestURL: `${DL}/manifest.json` };
  if (v !== "" && !exactTag(v)) {
    throw new Error(`version ${JSON.stringify(v)} is not a release tag (vX.Y.Z) or "latest"`);
  }
  const tag = exactTag(v) || exactTag(actionRef);
  if (!tag) {
    throw new Error(
      `this copy of cilock-action has no release stamp (shim/release.json), so the ref ${JSON.stringify(actionRef || "")} ` +
        `names no binary. Use a released action (a vX.Y.Z tag, the major alias, main or a commit of aflock-ai/cilock-action), ` +
        `or set version: vX.Y.Z.`,
    );
  }
  const assetName = dlAssetName(tag, goos, goarch);
  const url = `${DL}/${tag}/${assetName}`;
  const legacyName = `cilock-action_${goos}_${goarch}.tar.gz`;
  const gh = `https://github.com/${REPO}/releases/download/${tag}`;
  return {
    tag,
    assetName,
    url,
    sha256URL: `${url}.sha256`,
    legacy: { url: `${gh}/${legacyName}`, checksumsURL: `${gh}/checksums.txt`, assetName: legacyName },
  };
}

// parseChecksums extracts the sha256 hex digest for assetName from a
// goreleaser checksums.txt body ("<hex>  <filename>" per line). Throws if
// the asset has no entry — a release missing its checksum is not trusted.
function parseChecksums(text, assetName) {
  for (const line of (text || "").split("\n")) {
    const m = line.trim().match(/^([0-9a-fA-F]{64})[ \t*]+(\S+)$/);
    if (m && m[2] === assetName) {
      return m[1].toLowerCase();
    }
  }
  throw new Error(`checksums.txt has no entry for ${assetName}`);
}

module.exports = {
  SUPPORTED_TARGETS,
  resolveAsset,
  exactTag,
  dlAssetName,
  parseStamp,
  resolveSource,
  parseChecksums,
};
