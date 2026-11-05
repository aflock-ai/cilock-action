// jade:ring local

package actions

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeAction writes a minimal composite action.yml named name into dir.
func writeAction(t *testing.T, dir, name string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))
	yml := "name: " + name + "\nruns:\n  using: composite\n  steps:\n    - run: echo " + name + "\n      shell: bash\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "action.yml"), []byte(yml), 0o644))
}

// A production binary must resolve a pinned ref to the code GitHub serves for
// it, whatever CILOCK_LOCAL_ACTION_DIR says: the job env (or GITHUB_ENV) can
// set that variable, and the attestation would still record refpinned: true.
func TestResolve_LocalActionDirIgnoredOutsideTestBinaries(t *testing.T) {
	prev := localActionDirHook
	localActionDirHook = false
	t.Cleanup(func() { localActionDirHook = prev })

	local := t.TempDir()
	writeAction(t, filepath.Join(local, "acme", "js", "v1"), "swapped")
	t.Setenv("CILOCK_LOCAL_ACTION_DIR", local)
	t.Setenv("GITHUB_TOKEN", "")
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)

	archive := createTestTarGz(t, "action.yml", "name: Downloaded fixture\nruns:\n  using: node20\n  main: index.js\n")
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = resolverTestTransport(func(req *http.Request) (*http.Response, error) {
		assert.Equal(t, "/repos/acme/js/tarball/v1", req.URL.Path)
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header),
			Body: io.NopCloser(bytes.NewReader(archive)), Request: req}, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resolved, err := Resolve(ctx, "acme/js@v1")
	require.NoError(t, err)
	assert.Equal(t, "Downloaded fixture", resolved.Meta.Name, "CILOCK_LOCAL_ACTION_DIR replaced the downloaded action")
}

func TestParseActionRef_RejectsTraversal(t *testing.T) {
	for _, ref := range []string{
		"acme/js/../../../../outside@" + "1111111111111111111111111111111111111111",
		"acme/js/sub/../../x@v1",
		"acme/js/..@v1",
		"acme/js/./sub@v1",
		"acme/js//sub@v1",
		"acme/js/sub/@v1",
		"acme/js/sub\\..\\x@v1",
		"../js@v1",
		"acme/..@v1",
		"./js@v1",
		"acme/js@../../etc",
		"acme/js@v1/../../x",
		"acme/js@/abs",
	} {
		t.Run(ref, func(t *testing.T) {
			_, _, _, _, err := parseActionRef(ref)
			assert.Error(t, err)
		})
	}
	// Ordinary subpaths still parse.
	_, _, sub, _, err := parseActionRef("github/codeql-action/init@v3")
	require.NoError(t, err)
	assert.Equal(t, "init", sub)
}

// The harness repro: a subpath of ../.. loads an action.yml outside the
// checkout. It must be refused before anything is parsed or run.
func TestResolve_SubpathTraversalRefused(t *testing.T) {
	root := t.TempDir()
	local := filepath.Join(root, "actions")
	writeAction(t, filepath.Join(local, "acme", "js", "1111111111111111111111111111111111111111"), "inside")
	writeAction(t, filepath.Join(root, "outside"), "outside")

	t.Setenv("CILOCK_LOCAL_ACTION_DIR", local)

	resolved, err := Resolve(context.Background(), "acme/js/../../../../outside@1111111111111111111111111111111111111111")
	require.Error(t, err)
	assert.Nil(t, resolved)
}

// A subpath that is a symlink inside the checkout must not lead out of it.
func TestActionSubdir_SymlinkEscapeRefused(t *testing.T) {
	root := t.TempDir()
	checkout := filepath.Join(root, "checkout")
	require.NoError(t, os.MkdirAll(checkout, 0o755))
	writeAction(t, filepath.Join(root, "outside"), "outside")
	require.NoError(t, os.Symlink(filepath.Join(root, "outside"), filepath.Join(checkout, "link")))

	_, err := actionSubdir(checkout, "link")
	require.Error(t, err)

	writeAction(t, filepath.Join(checkout, "real"), "inside")
	dir, err := actionSubdir(checkout, "real")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(checkout, "real"), dir)
}
