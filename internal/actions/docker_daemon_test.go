// jade:ring local

package actions

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// dockerProbeTimeout bounds each docker CLI call and the socket dial.
const dockerProbeTimeout = 15 * time.Second

// dockerDaemonAbsent reports why no docker daemon is here (absent != "", err
// == nil), that one answers (both zero), or that it could not tell (err !=
// nil). It is judge's jade/internal/dockerprobe.Daemon, which this module
// cannot import (#25664): a CLI on PATH is not a daemon, and a failed
// `docker version` is not absence. Absence is verified only two ways: no CLI,
// or a unix endpoint where no socket exists or nothing listens.
func dockerDaemonAbsent() (absent string, err error) {
	out, verr := dockerCLI("version", "--format", "{{.Server.Version}}")
	switch {
	case errors.Is(verr, exec.ErrNotFound):
		return "no docker CLI on PATH", nil
	case verr == nil && strings.TrimSpace(out) == "":
		return "", errors.New("docker version printed no server version")
	case verr == nil:
		return "", nil
	}
	// The CLI reached no daemon. Its current context names the endpoint it
	// used (DOCKER_HOST outranks DOCKER_CONTEXT, which outranks the config).
	ctxOut, err := dockerCLI("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err != nil {
		return "", fmt.Errorf("docker version failed (%w) and so did docker context inspect: %w", verr, err)
	}
	endpoint := strings.TrimSpace(ctxOut)
	if path, ok := strings.CutPrefix(endpoint, "unix://"); ok && path != "" {
		fi, err := os.Stat(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return "no daemon listens at " + path + " (no socket there)", nil
		case err == nil && fi.Mode()&os.ModeSocket != 0:
			c, err := net.DialTimeout("unix", path, dockerProbeTimeout)
			if errors.Is(err, syscall.ECONNREFUSED) {
				return "no daemon listens at " + path + " (connection refused)", nil
			}
			if err == nil {
				_ = c.Close()
			}
		}
	}
	// A socket that accepts, a path that is no socket, or an endpoint this
	// cannot verify (tcp, ssh, none named), behind a CLI that failed.
	return "", fmt.Errorf("docker endpoint %q is not verified absent, but docker version failed: %w", endpoint, verr)
}

func dockerCLI(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dockerProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("docker %s: no answer within %s", args[0], dockerProbeTimeout)
	}
	if err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// skipWithoutDockerDaemon skips t where no docker daemon is verified to be
// here and fails it where the probe could not tell.
func skipWithoutDockerDaemon(t *testing.T) {
	t.Helper()
	why, err := dockerDaemonAbsent()
	if err != nil {
		t.Fatalf("could not tell whether a docker daemon is here, so this test neither runs nor skips: %v", err)
	}
	if why != "" {
		// judge's dockerprobe.AbsentSkipPrefix: judge's local ring fails a
		// suite that skips with it where it promised a daemon (#25684).
		t.Skip("no docker daemon here (verified absent): " + why)
	}
}

// fakeDockerCLI puts a docker CLI first on PATH that runs body. Like the
// real CLI, `docker context inspect` reports DOCKER_HOST when it is set.
func fakeDockerCLI(t *testing.T, body string) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		`if [ "$1" = context ] && [ -n "$DOCKER_HOST" ]; then echo "$DOCKER_HOST"; exit 0; fi` + "\n" +
		body + "\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil { //nolint:gosec // an executable fake
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/bin:/usr/bin")
	t.Setenv("DOCKER_HOST", "")
	t.Setenv("DOCKER_CONTEXT", "")
}

// unixSocketAt returns a short socket path; listening says whether anything
// accepts on it, or it is the stale file a daemon that died leaves behind.
func unixSocketAt(t *testing.T, listening bool) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "dkp") // short: sun_path holds ~104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if !listening {
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = l.Close()
		return sock
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return sock
}

// #25664: a docker CLI on PATH is not a daemon, and a failed `docker version`
// is not absence. The guard skips only when absence is verified (no CLI, or
// a unix endpoint with no socket or no listener) and reports every other
// failure, so a broken or unreachable daemon is a red test, never a skip.
func TestDockerDaemonAbsentSkipsOnlyOnVerifiedAbsence(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake docker is a POSIX shell script")
	}
	const versionFails = `[ "$1" = version ] && { echo 'failed to connect to the docker API' >&2; exit 1; }`
	cases := []struct {
		name       string
		setup      func(t *testing.T)
		wantAbsent bool
		wantErr    bool
	}{
		{name: "no CLI on PATH", wantAbsent: true, setup: func(t *testing.T) {
			t.Setenv("PATH", t.TempDir())
		}},
		{name: "daemon answers", setup: func(t *testing.T) {
			fakeDockerCLI(t, `[ "$1" = version ] && { echo 28.0.0; exit 0; }; exit 9`)
		}},
		{name: "version names no server", wantErr: true, setup: func(t *testing.T) {
			fakeDockerCLI(t, `[ "$1" = version ] && exit 0; exit 9`)
		}},
		{name: "CLI, no socket at the unix endpoint", wantAbsent: true, setup: func(t *testing.T) {
			fakeDockerCLI(t, versionFails)
			t.Setenv("DOCKER_HOST", "unix://"+filepath.Join(t.TempDir(), "none.sock"))
		}},
		{name: "CLI, stale socket nobody listens on", wantAbsent: true, setup: func(t *testing.T) {
			fakeDockerCLI(t, versionFails)
			t.Setenv("DOCKER_HOST", "unix://"+unixSocketAt(t, false))
		}},
		{name: "CLI, a listener that accepts but version fails", wantErr: true, setup: func(t *testing.T) {
			fakeDockerCLI(t, versionFails)
			t.Setenv("DOCKER_HOST", "unix://"+unixSocketAt(t, true))
		}},
		{name: "CLI, endpoint is a regular file", wantErr: true, setup: func(t *testing.T) {
			fakeDockerCLI(t, versionFails)
			f := filepath.Join(t.TempDir(), "d.sock")
			if err := os.WriteFile(f, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DOCKER_HOST", "unix://"+f)
		}},
		{name: "CLI, tcp endpoint refuses", wantErr: true, setup: func(t *testing.T) {
			fakeDockerCLI(t, versionFails)
			t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:1")
		}},
		{name: "CLI, context inspect fails", wantErr: true, setup: func(t *testing.T) {
			fakeDockerCLI(t, versionFails+"; exit 3")
		}},
		{name: "CLI, context names no endpoint", wantErr: true, setup: func(t *testing.T) {
			fakeDockerCLI(t, versionFails+"; exit 0")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			absent, err := dockerDaemonAbsent()
			if (absent != "") != tc.wantAbsent || (err != nil) != tc.wantErr {
				t.Fatalf("dockerDaemonAbsent() = %q, %v; want absent=%v err=%v", absent, err, tc.wantAbsent, tc.wantErr)
			}
		})
	}
}
