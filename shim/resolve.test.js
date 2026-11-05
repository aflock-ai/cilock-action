"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");

const {
  SUPPORTED_TARGETS,
  resolveAsset,
  parseChecksums,
} = require("./resolve");

test("supported targets mirror the cilock release matrix exactly", () => {
  assert.deepEqual(SUPPORTED_TARGETS, [
    "linux/amd64",
    "linux/arm64",
    "darwin/amd64",
    "darwin/arm64",
  ]);
});

test("resolveAsset maps every supported (platform, arch) pair to the exact tarball", () => {
  // (process.platform, process.arch) → release asset, one row per GitHub
  // runner family: ubuntu-latest, ubuntu-24.04-arm, macos-13, macos-latest.
  const cases = [
    ["linux", "x64", "cilock-action_linux_amd64.tar.gz"],
    ["linux", "arm64", "cilock-action_linux_arm64.tar.gz"],
    ["darwin", "x64", "cilock-action_darwin_amd64.tar.gz"],
    ["darwin", "arm64", "cilock-action_darwin_arm64.tar.gz"],
  ];
  for (const [platform, arch, want] of cases) {
    const got = resolveAsset(platform, arch);
    assert.equal(got.assetName, want, `${platform}/${arch}`);
  }
});

test("resolveAsset maps x64 to amd64 and passes arm64 through", () => {
  assert.equal(resolveAsset("linux", "x64").goarch, "amd64");
  assert.equal(resolveAsset("linux", "arm64").goarch, "arm64");
  assert.equal(resolveAsset("darwin", "x64").goarch, "amd64");
  assert.equal(resolveAsset("darwin", "arm64").goarch, "arm64");
});

test("resolveAsset rejects windows runners with a clear unsupported error", () => {
  for (const arch of ["x64", "arm64", "ia32"]) {
    assert.throws(
      () => resolveAsset("win32", arch),
      /does not support Windows runners/,
      `win32/${arch} must name Windows explicitly`,
    );
    assert.throws(
      () => resolveAsset("win32", arch),
      /linux\/amd64, linux\/arm64, darwin\/amd64, darwin\/arm64/,
      `win32/${arch} must name the supported set`,
    );
  }
});

test("resolveAsset rejects unsupported platform/arch pairs naming the supported set", () => {
  const cases = [
    ["linux", "ppc64"],
    ["linux", "s390x"],
    ["linux", "riscv64"],
    ["linux", "ia32"],
    ["darwin", "ppc64"],
    ["freebsd", "x64"],
    ["aix", "ppc64"],
    ["sunos", "x64"],
  ];
  for (const [platform, arch] of cases) {
    assert.throws(
      () => resolveAsset(platform, arch),
      /unsupported runner platform\/arch/,
      `${platform}/${arch} must throw`,
    );
    assert.throws(
      () => resolveAsset(platform, arch),
      /linux\/amd64, linux\/arm64, darwin\/amd64, darwin\/arm64/,
      `${platform}/${arch} must name the supported set`,
    );
  }
});

test("parseChecksums finds the asset digest in goreleaser checksums.txt", () => {
  const a = "a".repeat(64);
  const b = "B".repeat(64);
  const body = [
    `${a}  cilock-action_linux_amd64.tar.gz`,
    `${b}  cilock-action_darwin_arm64.tar.gz`,
    "",
  ].join("\n");

  assert.equal(parseChecksums(body, "cilock-action_linux_amd64.tar.gz"), a);
  // digest is normalized to lowercase
  assert.equal(
    parseChecksums(body, "cilock-action_darwin_arm64.tar.gz"),
    "b".repeat(64),
  );
});

test("parseChecksums throws when the asset has no entry", () => {
  const body = `${"a".repeat(64)}  cilock-action_linux_amd64.tar.gz\n`;
  assert.throws(
    () => parseChecksums(body, "cilock-action_linux_arm64.tar.gz"),
    /no entry for cilock-action_linux_arm64\.tar\.gz/,
  );
  assert.throws(() => parseChecksums("", "x.tar.gz"), /no entry/);
  // a tampered/garbled line must not match
  assert.throws(
    () => parseChecksums("nothex  x.tar.gz", "x.tar.gz"),
    /no entry/,
  );
});

// --- release stamp + source resolution (pinning) --------------------------

const { parseStamp, resolveSource, dlAssetName } = require("./resolve");

const HEX = (c) => c.repeat(64);
function stampJSON(overrides = {}) {
  return JSON.stringify({
    schema: 1,
    version: "v4.9.0",
    sha256: {
      "linux/amd64": HEX("a"),
      "linux/arm64": HEX("b"),
      "darwin/amd64": HEX("c"),
      "darwin/arm64": HEX("d"),
    },
    ...overrides,
  });
}

test("dlAssetName is the fan-out's archive name, which cilock-* globs do not match", () => {
  assert.equal(dlAssetName("v4.9.0", "linux", "amd64"), "cilock_action-4.9.0-linux-amd64.tar.gz");
  assert.equal(dlAssetName("v4.9.0-rc.1", "darwin", "arm64"), "cilock_action-4.9.0-rc.1-darwin-arm64.tar.gz");
});

test("parseStamp accepts the mirror's stamp and returns the tag and digests", () => {
  const s = parseStamp(stampJSON());
  assert.equal(s.tag, "v4.9.0");
  assert.equal(s.sha256["linux/amd64"], HEX("a"));
});

test("parseStamp refuses a stamp that is present but malformed, never degrading to latest", () => {
  const bad = [
    "not json",
    stampJSON({ schema: 2 }),
    stampJSON({ version: "4.9.0" }), // the mirror always writes the v
    stampJSON({ version: "v4" }),
    stampJSON({ version: "main" }),
    stampJSON({ sha256: { "linux/amd64": HEX("a") } }), // a platform missing
    stampJSON({ sha256: { "linux/amd64": "A".repeat(64), "linux/arm64": HEX("b"), "darwin/amd64": HEX("c"), "darwin/arm64": HEX("d") } }), // uppercase is not what the mirror writes
    stampJSON({ sha256: { "linux/amd64": HEX("a").slice(1), "linux/arm64": HEX("b"), "darwin/amd64": HEX("c"), "darwin/arm64": HEX("d") } }),
    stampJSON({ sha256: null }),
    "null",
    "[]",
  ];
  for (const text of bad) {
    assert.throws(() => parseStamp(text), /release stamp/, text);
  }
});

test("a stamped copy downloads its own release and pins the digest, whatever ref named it", () => {
  const stamp = parseStamp(stampJSON());
  for (const actionRef of ["v4", "main", "692973e3d937129bcbf40652eb9f2f61becf3332", "v4.9.0", ""]) {
    for (const version of ["", "v4.9.0", "4.9.0", " v4.9.0 "]) {
      const src = resolveSource({ stamp, version, actionRef, goos: "linux", goarch: "arm64" });
      assert.equal(src.tag, "v4.9.0");
      assert.equal(src.url, "https://cilock.dev/dl/v4.9.0/cilock_action-4.9.0-linux-arm64.tar.gz");
      assert.equal(src.sha256, HEX("b"), "the digest comes from the commit, not the server");
      assert.equal(src.sha256URL, undefined, "a pinned download fetches no checksum from the server");
      assert.equal(src.legacy, undefined);
    }
  }
});

test("an explicit other version leaves the stamp and verifies against that release's sidecar", () => {
  const stamp = parseStamp(stampJSON());
  const src = resolveSource({ stamp, version: "v4.10.1", actionRef: "v4.9.0", goos: "darwin", goarch: "amd64" });
  assert.equal(src.tag, "v4.10.1");
  assert.equal(src.sha256, undefined);
  assert.equal(src.url, "https://cilock.dev/dl/v4.10.1/cilock_action-4.10.1-darwin-amd64.tar.gz");
  assert.equal(src.sha256URL, src.url + ".sha256");
  assert.equal(src.assetName, "cilock_action-4.10.1-darwin-amd64.tar.gz");
  assert.deepEqual(src.legacy, {
    url: "https://github.com/aflock-ai/cilock-action/releases/download/v4.10.1/cilock-action_darwin_amd64.tar.gz",
    checksumsURL: "https://github.com/aflock-ai/cilock-action/releases/download/v4.10.1/checksums.txt",
    assetName: "cilock-action_darwin_amd64.tar.gz",
  });
});

test("an unstamped copy uses an exact release tag from version or the action ref", () => {
  for (const [version, actionRef] of [["v4.6.2", ""], ["", "v4.6.2"], ["4.6.2", "main"]]) {
    const src = resolveSource({ stamp: null, version, actionRef, goos: "linux", goarch: "amd64" });
    assert.equal(src.tag, "v4.6.2", JSON.stringify([version, actionRef]));
    assert.equal(src.sha256URL, "https://cilock.dev/dl/v4.6.2/cilock_action-4.6.2-linux-amd64.tar.gz.sha256");
  }
});

test("an unstamped copy refuses a ref it cannot tie to a binary instead of downloading latest", () => {
  for (const actionRef of ["", "main", "v4", "v4.6", "692973e3d937129bcbf40652eb9f2f61becf3332", "deadbeef"]) {
    assert.throws(
      () => resolveSource({ stamp: null, version: "", actionRef, goos: "linux", goarch: "amd64" }),
      /no release stamp/,
      actionRef,
    );
  }
});

test("a version that is neither a release tag nor latest is refused, stamped or not", () => {
  const stamp = parseStamp(stampJSON());
  for (const s of [stamp, null]) {
    // The last is the old resolver's unanchored-regex hole: it matched a
    // tag prefix, so the path walked to another repo's release and its
    // checksums.txt, which then "verified" the download.
    for (const version of ["main", "v4", "692973e3d937129bcbf40652eb9f2f61becf3332", "../v4.9.0", "v1.2.3/../../../../attacker/repo/releases/download/v1"]) {
      assert.throws(
        () => resolveSource({ stamp: s, version, actionRef: "", goos: "linux", goarch: "amd64" }),
        /not a release tag/,
        version,
      );
    }
  }
});

test("version latest asks the caller to resolve it through the manifest", () => {
  const src = resolveSource({ stamp: null, version: "latest", actionRef: "main", goos: "linux", goarch: "amd64" });
  assert.deepEqual(src, { latest: true, manifestURL: "https://cilock.dev/dl/manifest.json" });
});

// jade release mirror writes this exact file (jade/cmd/release_mirror_test.go
// TestReleaseStampMatchesTheShimGolden reads the same bytes), so the two
// sides of the stamp cannot drift apart.
test("parseStamp accepts the mirror's golden stamp byte for byte", () => {
  const golden = require("node:fs").readFileSync(require("node:path").join(__dirname, "testdata", "release.golden.json"), "utf8");
  const s = parseStamp(golden);
  assert.equal(s.tag, "v4.9.0");
  assert.deepEqual(s.sha256, {
    "darwin/amd64": HEX("c"),
    "darwin/arm64": HEX("d"),
    "linux/amd64": HEX("a"),
    "linux/arm64": HEX("b"),
  });
});
