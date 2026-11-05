// jade:ring local

package platform

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// parseGitHubOutput reads a GITHUB_OUTPUT file the way the Actions runner
// does: one command per line, where a line is ended by \r\n, \n or a lone \r
// (.NET StreamReader.ReadLine), and each command is either key=value or
// key<<DELIM followed by value lines up to a line that is exactly DELIM. The
// separator that comes first decides which.
func parseGitHubOutput(t *testing.T, data string) map[string]string {
	t.Helper()
	lines := regexp.MustCompile(`\r\n|\n|\r`).Split(data, -1)
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	out := map[string]string{}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		eq, hd := strings.Index(line, "="), strings.Index(line, "<<")
		if eq >= 0 && (hd < 0 || eq < hd) {
			out[line[:eq]] = line[eq+1:]
			continue
		}
		require.GreaterOrEqual(t, hd, 0, "line %d is neither key=value nor key<<DELIM: %q", i, line)
		key, delim := line[:hd], line[hd+2:]
		var val []string
		for i++; ; i++ {
			require.Less(t, i, len(lines), "heredoc for %q never closed by %q", key, delim)
			if lines[i] == delim {
				break
			}
			val = append(val, lines[i])
		}
		out[key] = strings.Join(val, "\n")
	}
	return out
}

func githubOutputFile(t *testing.T) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "github_output")
	require.NoError(t, os.WriteFile(f, nil, 0o600))
	t.Setenv("GITHUB_OUTPUT", f)
	return f
}

// Port of harness case cmd/output-injection-newline: the outfile input is a
// path the workflow chose, and a path may hold a newline. With a fixed EOF
// delimiter, "att\nEOF\ninjected=pwned" closed the heredoc early and set a
// second output.
func TestSetGitHubOutput_ValueCannotInjectAnOutput(t *testing.T) {
	for name, value := range map[string]string{
		"fixed EOF delimiter":   "/tmp/att\nEOF\ninjected=pwned\nx",
		"lone CR ends a line":   "/tmp/att\rinjected=pwned",
		"CRLF":                  "/tmp/att\r\ninjected=pwned",
		"old delimiter, at end": "/tmp/att\nEOF",
		"heredoc opener":        "/tmp/att\ninjected<<X\npwned\nX",
	} {
		t.Run(name, func(t *testing.T) {
			f := githubOutputFile(t)
			require.NoError(t, SetOutput(PlatformGitHub, "attestation_file", value))
			data, err := os.ReadFile(f)
			require.NoError(t, err)
			got := parseGitHubOutput(t, string(data))
			require.NotContains(t, got, "injected", "a value set another output: %q", data)
			require.Len(t, got, 1, "%q", data)
			if !strings.Contains(value, "\r") {
				require.Equal(t, value, got["attestation_file"], "the value must round-trip")
			}
		})
	}
}

// The delimiter is unguessable and fresh per value, as @actions/core does
// (ghadelimiter_<uuid>), so a value cannot be written to close it.
func TestSetGitHubOutput_DelimiterIsRandomPerValue(t *testing.T) {
	f := githubOutputFile(t)
	require.NoError(t, SetOutput(PlatformGitHub, "a", "1\n2"))
	require.NoError(t, SetOutput(PlatformGitHub, "b", "3\n4"))
	data, err := os.ReadFile(f)
	require.NoError(t, err)
	m := regexp.MustCompile(`(?m)^[ab]<<(ghadelimiter_[0-9a-f-]{36})$`).FindAllStringSubmatch(string(data), -1)
	require.Len(t, m, 2, "%q", data)
	require.NotEqual(t, m[0][1], m[1][1], "the delimiter was reused")
	require.Equal(t, map[string]string{"a": "1\n2", "b": "3\n4"}, parseGitHubOutput(t, string(data)))
}

func TestSetGitHubOutput_RefusesAKeyThatIsNotOneCommand(t *testing.T) {
	for _, key := range []string{"", "a\nb", "a\rb", "a=b", "a<<b"} {
		f := githubOutputFile(t)
		require.Error(t, SetOutput(PlatformGitHub, key, "v"), "key %q", key)
		data, err := os.ReadFile(f)
		require.NoError(t, err)
		require.Empty(t, data, "a refused key still wrote %q", data)
	}
}

// The ::set-output fallback is a workflow command on stdout, where a newline
// in the value starts a second command (::add-mask::, ::stop-commands::).
// Escape it the way @actions/core's escapeData does.
func TestSetGitHubOutput_SetOutputFallbackEscapesTheValue(t *testing.T) {
	t.Setenv("GITHUB_OUTPUT", "")
	out := captureStdout(t, func() {
		require.NoError(t, SetOutput(PlatformGitHub, "attestation_file", "a%b\r\n::add-mask::x"))
	})
	require.Equal(t, "::set-output name=attestation_file::a%25b%0D%0A::add-mask::x\n", out)
}

// Port of harness case gitlab/dotenv-injection: GitLab's dotenv report is
// one KEY=VALUE per line and has no multi-line form, so a value with a line
// break is refused rather than written as a second variable.
func TestSetGitLabOutput_RefusesALineBreak(t *testing.T) {
	for _, value := range []string{"/tmp/a\nINJECTED=1\nb", "/tmp/a\rINJECTED=1"} {
		f := filepath.Join(t.TempDir(), "cilock.env")
		t.Setenv("CILOCK_DOTENV_FILE", f)
		require.Error(t, SetOutput(PlatformGitLab, "attestation_file", value))
		data, err := os.ReadFile(f)
		if err == nil {
			require.NotContains(t, string(data), "INJECTED")
			require.Empty(t, data)
		}
	}
	for _, key := range []string{"", "a\nb", "a=b"} {
		t.Setenv("CILOCK_DOTENV_FILE", filepath.Join(t.TempDir(), "cilock.env"))
		require.Error(t, SetOutput(PlatformGitLab, key, "v"), "key %q", key)
	}
}
