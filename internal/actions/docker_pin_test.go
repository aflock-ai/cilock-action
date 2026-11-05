// jade:ring local

package actions

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fakeDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeDocker puts a `docker` on PATH that logs each invocation's argv (one
// arg per line) to <log>/argv-N and, for `run`, its environment to
// <log>/env-N, and answers `image inspect` like the real CLI.
func fakeDocker(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake docker is a shell script")
	}
	bin := t.TempDir()
	logDir := t.TempDir()
	script := `#!/bin/sh
n=$(ls "` + logDir + `" | wc -l | tr -d ' ')
printf '%s\n' "$@" > "` + logDir + `/argv-$n"
case "$1 $2" in
  "image inspect")
    case "$4" in
      *RepoDigests*) echo "ghcr.io/other/img@sha256:ffff"; echo "alpine@` + fakeDigest + `" ;;
      *) echo "` + fakeDigest + `" ;;
    esac ;;
  "run "*) env > "` + logDir + `/env-$n"
    prev=""; for a in "$@"; do [ "$prev" = "--env-file" ] && cp "$a" "` + logDir + `/envfile-$n"; prev="$a"; done ;;
esac
`
	require.NoError(t, os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logDir
}

func readInvocation(t *testing.T, logDir, kind string, want func([]string) bool) (argv []string, env string) {
	t.Helper()
	entries, err := os.ReadDir(logDir)
	require.NoError(t, err)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "argv-") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(logDir, e.Name()))
		require.NoError(t, err)
		a := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		if want(a) {
			envb, _ := os.ReadFile(filepath.Join(logDir, "env-"+strings.TrimPrefix(e.Name(), "argv-")))
			return a, string(envb)
		}
	}
	t.Fatalf("no docker %s invocation logged", kind)
	return nil, ""
}

// The harness repro (action/oidc-withheld-docker-argv): a secret in the
// action env was on docker's argv, host PATH was forced into the container,
// and the image was recorded by tag.
func TestRunDocker_SecretsOffArgvNoHostPathImageByDigest(t *testing.T) {
	logDir := fakeDocker(t)
	t.Setenv("GITHUB_WORKSPACE", t.TempDir())
	const secret = "s3cr3t-deploy-token-value"

	r := NewRunner(map[string]string{"token": secret + "-input"}, map[string]string{"DEPLOY_TOKEN": secret})
	r.Stdout, r.Stderr = &strings.Builder{}, &strings.Builder{}
	meta := &ActionMetadata{Runs: ActionRuns{Using: "docker", Image: "docker://alpine:3.20"}}
	require.NoError(t, r.runDocker(context.Background(), meta, ""))

	argv, env := readInvocation(t, logDir, "run", func(a []string) bool { return a[0] == "run" })
	flat := strings.Join(argv, "\n")
	assert.NotContains(t, flat, secret, "secret value on docker argv")
	assert.Contains(t, argv, "INPUT_TOKEN", "an input goes by name")
	assert.Contains(t, env, "INPUT_TOKEN="+secret+"-input", "value must reach the docker CLI's env for -e NAME to carry it")
	assert.NotContains(t, env, "DEPLOY_TOKEN=", "an action-env value stays out of the host CLI's env")
	assert.Contains(t, argv, "--env-file", "and goes through the env-file instead")
	assert.NotContains(t, argv, "PATH", "host PATH forced into the container")

	want := "alpine@" + fakeDigest
	assert.Equal(t, want, argv[len(argv)-1], "container must run from the digest it records")
	require.NotNil(t, r.DockerCfg)
	assert.Equal(t, want, r.DockerCfg.Image)

	pull, _ := readInvocation(t, logDir, "pull", func(a []string) bool { return a[0] == "pull" })
	assert.Equal(t, []string{"pull", "alpine:3.20"}, pull)
}

func TestPinImage_BuiltImageRecordedByID(t *testing.T) {
	fakeDocker(t)
	r := NewRunner(nil, nil)
	got, err := r.pinImage(context.Background(), "cilock-action-1:latest", true)
	require.NoError(t, err)
	assert.Equal(t, fakeDigest, got)
}

func TestPinImage_NoMatchingRepoDigestRefuses(t *testing.T) {
	_, err := pickRepoDigest("busybox:1", []string{"alpine@" + fakeDigest})
	require.Error(t, err)

	for img, want := range map[string]string{
		"alpine:3.20":                   "alpine@" + fakeDigest,
		"docker.io/library/alpine:3.20": "alpine@" + fakeDigest,
		"ghcr.io/acme/tool:v1":          "ghcr.io/acme/tool@" + fakeDigest,
		"localhost:5000/acme/tool":      "localhost:5000/acme/tool@" + fakeDigest,
	} {
		got, err := pickRepoDigest(img, []string{"other@sha256:aa", want})
		require.NoError(t, err, img)
		assert.Equal(t, want, got, img)
	}
}

// Codex review: a container's own DOCKER_HOST (docker-in-docker actions set
// one) or HOME must reach the container without reconfiguring the host's
// docker CLI.
func TestRunDocker_ContainerDockerHostDoesNotRedirectCLI(t *testing.T) {
	logDir := fakeDocker(t)
	t.Setenv("GITHUB_WORKSPACE", t.TempDir())
	t.Setenv("RUNNER_TEMP", t.TempDir())
	t.Setenv("DOCKER_HOST", "unix:///host/docker.sock")
	t.Setenv("DOCKER_CONFIG", "/host/docker-config")

	t.Setenv("HOME", "/host/home")
	r := NewRunner(nil, map[string]string{"DOCKER_HOST": "tcp://dind:2375", "DOCKER_CONTEXT": "inner", "HOME": "/github/home", "NEW_VAR": "v"})
	r.Stdout, r.Stderr = &strings.Builder{}, &strings.Builder{}
	meta := &ActionMetadata{Runs: ActionRuns{Using: "docker", Image: "alpine:3.20"}}
	require.NoError(t, r.runDocker(context.Background(), meta, ""))

	argv, env := readInvocation(t, logDir, "run", func(a []string) bool { return a[0] == "run" })
	assert.Contains(t, env, "DOCKER_HOST=unix:///host/docker.sock\n", "the CLI must talk to the host daemon")
	assert.NotContains(t, env, "DOCKER_CONTEXT=")
	assert.Contains(t, env, "HOME=/host/home\n", "a container HOME must not move the CLI's config")
	assert.NotContains(t, env, "NEW_VAR=")
	assert.NotContains(t, argv, "HOME")
	assert.NotContains(t, argv, "DOCKER_HOST")
	assert.Contains(t, argv, "DOCKER_CONFIG", "a DOCKER_* value equal to the host's still goes by name")
	assert.Contains(t, argv, "--env-file")

	n := ""
	entries, _ := os.ReadDir(logDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "envfile-") {
			n = e.Name()
		}
	}
	require.NotEmpty(t, n, "env-file not passed")
	b, err := os.ReadFile(filepath.Join(logDir, n))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"DOCKER_HOST=tcp://dind:2375", "DOCKER_CONTEXT=inner", "HOME=/github/home", "NEW_VAR=v"}, strings.Fields(string(b)))

	left, _ := os.ReadDir(os.Getenv("RUNNER_TEMP"))
	assert.Empty(t, left, "env-file left behind")
}

// Codex review: no container value may change the host docker CLI's own
// environment (LD_PRELOAD, HOME, DOCKER_HOST, ...); multi-line values must
// still reach the container. A multi-line input goes by name; any other
// multi-line override falls back to argv, as before this change.
func TestRunDocker_HostCLIEnvUnchanged(t *testing.T) {
	logDir := fakeDocker(t)
	t.Setenv("GITHUB_WORKSPACE", t.TempDir())
	t.Setenv("RUNNER_TEMP", t.TempDir())
	t.Setenv("DEPLOY_KEY", "old")
	pem := "-----BEGIN KEY-----\nabc\n-----END KEY-----"
	r := NewRunner(map[string]string{"script": "line1\nline2"},
		map[string]string{"DEPLOY_KEY": pem, "LD_PRELOAD": "/tmp/evil.so", "LD_LIBRARY_PATH": "/tmp/evil"})
	r.Stdout, r.Stderr = &strings.Builder{}, &strings.Builder{}
	meta := &ActionMetadata{Runs: ActionRuns{Using: "docker", Image: "alpine:3.20"}}
	require.NoError(t, r.runDocker(context.Background(), meta, ""))

	argv, env := readInvocation(t, logDir, "run", func(a []string) bool { return a[0] == "run" })
	assert.NotContains(t, env, "LD_PRELOAD=")
	assert.NotContains(t, env, "LD_LIBRARY_PATH=/tmp/evil")
	assert.Contains(t, env, "DEPLOY_KEY=old\n", "host CLI keeps the host's value")
	assert.Contains(t, env, "INPUT_SCRIPT=line1\nline2", "multi-line input goes by name")
	assert.Contains(t, argv, "INPUT_SCRIPT")
	assert.Contains(t, strings.Join(argv, "\n"), "-e\nDEPLOY_KEY="+pem, "multi-line override falls back to argv")

	n := ""
	entries, _ := os.ReadDir(logDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "envfile-") {
			n = e.Name()
		}
	}
	require.NotEmpty(t, n)
	b, err := os.ReadFile(filepath.Join(logDir, n))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"LD_PRELOAD=/tmp/evil.so", "LD_LIBRARY_PATH=/tmp/evil"}, strings.Fields(string(b)))
}
