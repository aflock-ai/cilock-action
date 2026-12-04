// jade:ring local

package gitlab_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const legacyTemplate = "cilock.gitlab-ci.yml"

// bannedInAirGap are the hosts and images a template must never name: an
// air-gapped appliance reaches the platform and the operator's registry only.
// The scan reads comments and examples too, so a copy-pasted include cannot
// bring them back.
var bannedInAirGap = regexp.MustCompile(`(?i)github\.com|githubusercontent|ghcr\.io|docker\.io|golang:`)

func TestTemplatesNameNoPublicHostOrImage(t *testing.T) {
	for _, name := range []string{platformTemplate, legacyTemplate} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if m := bannedInAirGap.FindString(line); m != "" {
				t.Errorf("%s:%d names %q, unreachable in an air gap: %s", name, i+1, m, strings.TrimSpace(line))
			}
		}
	}
}

// TestPlatformTemplateImageIsARequiredInput: the container image comes from an
// input and the job uses it, so a private registry mirror is one include line.
// The input has no default (#24888). Any default is an image the template
// author chose: "curlimages/curl:8.10.1" named no host, so a runner resolved it
// on Docker Hub and an air-gapped job failed at the pull, and no public
// registry is reachable there either. Without a default GitLab refuses the
// include at lint and names the input.
func TestPlatformTemplateImageIsARequiredInput(t *testing.T) {
	spec, body := docs(t, platformTemplate)
	in, ok := spec["spec"].(map[string]any)["inputs"].(map[string]any)["image"].(map[string]any)
	if !ok {
		t.Fatal("spec.inputs.image missing")
	}
	if def, has := in["default"]; has {
		t.Errorf("image has the default %q; it must be required, like platform_url", def)
	}
	if got := body[".cilock"].(map[string]any)["image"]; got != "$[[ inputs.image ]]" {
		t.Errorf(".cilock.image = %v, want $[[ inputs.image ]]", got)
	}
}

func legacyJob(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(legacyTemplate)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	job, ok := doc[".cilock"].(map[string]any)
	if !ok {
		t.Fatal("no .cilock job")
	}
	return job
}

// TestLegacyTemplateSetsNoImage: the job's own image (or the runner default,
// which an air-gapped operator points at a private registry) is used.
func TestLegacyTemplateSetsNoImage(t *testing.T) {
	if img, has := legacyJob(t)["image"]; has {
		t.Errorf(".cilock sets image %v; it must leave the image to the job", img)
	}
}

func legacySetup(t *testing.T) string {
	t.Helper()
	bs, ok := legacyJob(t)["before_script"].([]any)
	if !ok || len(bs) != 1 {
		t.Fatalf("before_script: want one entry, got %v", legacyJob(t)["before_script"])
	}
	return bs[0].(string)
}

func runLegacySetup(t *testing.T, env ...string) (string, string, error) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	bin, logDir := t.TempDir(), t.TempDir()
	log := filepath.Join(logDir, "curl.log")
	for name, body := range map[string]string{
		// CURL_FAIL, when set, makes every URL containing it fail the way
		// curl -f does on a 404 (exit 22, no file). A manifest.json answers
		// MANIFEST_STATUS (default 200 with MANIFEST_BODY, else 404), printed
		// for -w; MANIFEST_STATUS=000 is a connection failure (exit 7).
		"curl":      "#!/bin/sh\necho \"$@\" >> " + log + "\nfor a in \"$@\"; do case \"$a\" in *\"${CURL_FAIL:-\\0}\"*) [ -n \"${CURL_FAIL:-}\" ] && exit 22 ;; esac; done\nurl=; out=; w=\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=$2; shift ;; -w) w=1; shift ;; -*) ;; *) url=$1 ;; esac; shift; done\ncase \"$url\" in *manifest.json) st=${MANIFEST_STATUS:-}; [ -n \"$st\" ] || { [ -n \"${MANIFEST_BODY:-}\" ] && st=200 || st=404; }; [ \"$st\" = 000 ] && exit 7; [ \"$st\" = 200 ] && printf '%s' \"$MANIFEST_BODY\" > \"$out\" || printf 'error page' > \"$out\"; [ -n \"$w\" ] && printf '%s' \"$st\"; exit 0 ;; *) : > \"$out\" ;; esac\n",
		"sha256sum": "#!/bin/sh\nexit 0\n",
		// The installed stub records every run: the setup must never run it.
		"tar":   "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -C ] && d=$2; shift; done\nprintf '#!/bin/sh\\necho ran >> " + log + ".ran\\n' > \"$d/cilock-action\"\n",
		"grep":  "#!/bin/sh\nexit 0\n",
		"uname": "#!/bin/sh\ncase \"$1\" in -s) echo Linux ;; -m) echo x86_64 ;; esac\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Redirect the install dir and /tmp so nothing is installed for real.
	// The /tmp rewrite must run first: the temp dirs themselves may live under /tmp.
	script := strings.ReplaceAll(legacySetup(t), "/tmp", logDir)
	script = strings.ReplaceAll(script, "/usr/local/bin", bin)
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin", "CILOCK_VERSION=v1.2.3"}, env...)
	out, err := cmd.CombinedOutput()
	logged, _ := os.ReadFile(log)
	if ran, _ := os.ReadFile(log + ".ran"); len(ran) > 0 {
		t.Errorf("the setup ran cilock-action, which runs CILOCK_COMMAND (main.go reads no flags): %q", ran)
	}
	return string(out), string(logged), err
}

// TestLegacyTemplateRefusesWithoutADownloadBase: with no mirror named the setup
// stops and names the variable; it must not fall back to a public host.
func TestLegacyTemplateRefusesWithoutADownloadBase(t *testing.T) {
	out, logged, err := runLegacySetup(t)
	if err == nil {
		t.Fatalf("setup succeeded with no CILOCK_ACTION_BASE_URL:\n%s", out)
	}
	if !strings.Contains(out, "CILOCK_ACTION_BASE_URL") {
		t.Errorf("error does not name the variable:\n%s", out)
	}
	if logged != "" {
		t.Errorf("curl ran before the check: %s", logged)
	}
}

// TestLegacyTemplateDownloadsOnlyFromTheConfiguredBase: every fetch goes to
// <base>/<version>/<asset>; a trailing slash on the base changes nothing, and a
// non-https base is refused.
func TestLegacyTemplateDownloadsOnlyFromTheConfiguredBase(t *testing.T) {
	for _, base := range []string{"https://mirror.corp.internal/cilock-action", "https://mirror.corp.internal/cilock-action/"} {
		out, logged, err := runLegacySetup(t, "CILOCK_ACTION_BASE_URL="+base)
		if err != nil {
			t.Fatalf("base %q: %v\n%s", base, err, out)
		}
		lines := strings.Split(strings.TrimSpace(logged), "\n")
		if len(lines) != 2 {
			t.Fatalf("want 2 fetches (archive, sha256), got %q", logged)
		}
		for _, l := range lines {
			if !strings.Contains(l, "https://mirror.corp.internal/cilock-action/v1.2.3/") {
				t.Errorf("fetch outside <base>/<version>/: %s", l)
			}
		}
	}
	for _, bad := range []string{"http://mirror.corp.internal/x", "ftp://x/y", "mirror.corp.internal/x", "file:///etc"} {
		if out, _, err := runLegacySetup(t, "CILOCK_ACTION_BASE_URL="+bad); err == nil {
			t.Errorf("base %q accepted:\n%s", bad, out)
		}
	}
}

// The release fan-out publishes cilock_action-<ver>-<os>-<arch>.tar.gz with a
// .sha256 beside it (cilock.dev/dl/<tag>/). A mirror of that layout is used
// first for an exact tag; a mirror of the older GitHub-release layout
// (cilock-action_<os>_<arch>.tar.gz + checksums.txt) still works.
func TestLegacyTemplatePrefersTheFanOutLayoutAndFallsBack(t *testing.T) {
	base := "CILOCK_ACTION_BASE_URL=https://mirror.corp.internal/cilock-action"
	out, logged, err := runLegacySetup(t, base)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"/v1.2.3/cilock_action-1.2.3-linux-amd64.tar.gz", "/v1.2.3/cilock_action-1.2.3-linux-amd64.tar.gz.sha256"} {
		if !strings.Contains(logged, want) {
			t.Errorf("fan-out layout: no fetch of %s in %q", want, logged)
		}
	}
	if strings.Contains(logged, "/v1.2.3/checksums.txt") {
		t.Errorf("fan-out layout found, yet the legacy checksums were fetched: %q", logged)
	}

	out, logged, err = runLegacySetup(t, base, "CURL_FAIL=cilock_action-")
	if err != nil {
		t.Fatalf("fallback: %v\n%s", err, out)
	}
	for _, want := range []string{"/v1.2.3/cilock-action_linux_amd64.tar.gz", "/v1.2.3/checksums.txt"} {
		if !strings.Contains(logged, want) {
			t.Errorf("legacy fallback: no fetch of %s in %q", want, logged)
		}
	}

	// latest on a mirror with no manifest.json: the legacy layout, loudly.
	out, logged, err = runLegacySetup(t, base, "CILOCK_VERSION=latest")
	if err != nil {
		t.Fatalf("latest: %v\n%s", err, out)
	}
	if strings.Contains(logged, "cilock_action-") || !strings.Contains(logged, "/latest/cilock-action_linux_amd64.tar.gz") {
		t.Errorf("latest without a manifest: want only the legacy layout, got %q", logged)
	}
	if !strings.Contains(out, "WARNING") {
		t.Errorf("latest fell back to the legacy layout without a warning:\n%s", out)
	}

	// Neither layout present: fail, naming both.
	out, _, err = runLegacySetup(t, base, "CURL_FAIL=cilock")
	if err == nil {
		t.Fatalf("succeeded with nothing to download:\n%s", out)
	}
}

// latest resolves through the mirror's manifest.json (a mirror of
// cilock.dev/dl carries it) to the release's fan-out archive. The fan-out
// publishes nothing in the legacy layout, so without this a fan-out mirror
// fails and a stale legacy latest/ installs an old binary unnoticed.
func TestLegacyTemplateResolvesLatestThroughTheManifest(t *testing.T) {
	base := "CILOCK_ACTION_BASE_URL=https://mirror.corp.internal/cilock-action"
	for _, body := range []string{`{"schema":1,"latest":"v4.9.0","versions":[]}`, "{\n  \"schema\": 1,\n  \"latest\": \"v4.9.0\",\n  \"versions\": []\n}\n"} {
		out, logged, err := runLegacySetup(t, base, "CILOCK_VERSION=latest", "MANIFEST_BODY="+body)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for _, want := range []string{"/manifest.json", "/v4.9.0/cilock_action-4.9.0-linux-amd64.tar.gz", "/v4.9.0/cilock_action-4.9.0-linux-amd64.tar.gz.sha256"} {
			if !strings.Contains(logged, want) {
				t.Errorf("no fetch of %s in %q", want, logged)
			}
		}
		if strings.Contains(logged, "/latest/") {
			t.Errorf("a manifest named the release, yet the legacy latest/ was fetched: %q", logged)
		}
	}
	for _, bad := range []string{`{"latest":"../outside"}`, `{"latest":"main"}`, `{"latest":"v4.9.0/../v6.6.6"}`, `{"latest":""}`, `{}`} {
		if out, logged, err := runLegacySetup(t, base, "CILOCK_VERSION=latest", "MANIFEST_BODY="+bad); err == nil {
			t.Errorf("manifest %s accepted:\n%s\n%s", bad, out, logged)
		}
	}
}

// CILOCK_VERSION is a release tag or latest, checked before any download: a
// glob let v1.2.3/../v6.6.6 and ../outside walk to another directory.
func TestLegacyTemplateRefusesAVersionThatIsNotATag(t *testing.T) {
	base := "CILOCK_ACTION_BASE_URL=https://mirror.corp.internal/cilock-action"
	for _, bad := range []string{"v1.2.3/../v6.6.6", "../outside", "v1.2.3 ", "v1", "v1.2", "1.2.3", "v1..2.3", "v1.2.3/x", "", "main"} {
		out, logged, err := runLegacySetup(t, base, "CILOCK_VERSION="+bad)
		if err == nil {
			t.Errorf("CILOCK_VERSION %q accepted:\n%s", bad, out)
		}
		if logged != "" {
			t.Errorf("CILOCK_VERSION %q: curl ran before the check: %q", bad, logged)
		}
	}
	for _, good := range []string{"v1.2.3", "v10.20.30-rc.1"} {
		if out, _, err := runLegacySetup(t, base, "CILOCK_VERSION="+good); err != nil {
			t.Errorf("CILOCK_VERSION %q refused: %v\n%s", good, err, out)
		}
	}
}

// Only a mirror that answers 404 for manifest.json falls back to latest/.
// A 5xx, an auth failure or a dead connection is reported as itself: a mirror
// with a current manifest and a stale latest/ must not install the stale
// binary because the manifest fetch blipped (Codex on #17313).
func TestLegacyTemplateLatestFailsOnAManifestErrorInsteadOfFallingBack(t *testing.T) {
	base := "CILOCK_ACTION_BASE_URL=https://mirror.corp.internal/cilock-action"
	for _, status := range []string{"500", "503", "403", "401", "000"} {
		out, logged, err := runLegacySetup(t, base, "CILOCK_VERSION=latest", "MANIFEST_STATUS="+status, `MANIFEST_BODY={"latest":"v4.9.0"}`)
		if err == nil {
			t.Errorf("manifest %s: setup succeeded:\n%s", status, out)
		}
		if strings.Contains(logged, "/latest/") || strings.Contains(logged, "cilock_action-") {
			t.Errorf("manifest %s: downloaded anyway: %q", status, logged)
		}
	}
}
