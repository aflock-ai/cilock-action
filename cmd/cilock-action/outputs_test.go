// jade:ring local

package main

import (
	"os"
	"strings"
	"testing"

	cilockattest "github.com/aflock-ai/cilock-action/internal/attestation"
	"github.com/aflock-ai/cilock-action/internal/platform"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lastOutputs reads single-line NAME=VALUE outputs, a later line winning, as
// the runner's SetOutput does.
func lastOutputs(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

// The harness case action/wrapped-action-sets-cilock-outputs: whatever is
// already in GITHUB_OUTPUT under cilock-action's names, cilock-action's own
// values are written last, git_oid empty when there is no Archivista id.
func TestWriteOutputs_CilockNamesWrittenLast(t *testing.T) {
	outputPath, _ := setupGitHubOutputFiles(t)
	require.NoError(t, os.WriteFile(outputPath, []byte("git_oid=forged0000\nattestation_file=/forged/att.json\n"), 0o644))

	require.NoError(t, writeOutputs(platform.PlatformGitHub, &cilockattest.Result{AttestationFiles: []string{"/out/att.json"}}))

	got := lastOutputs(t, outputPath)
	assert.Equal(t, "", got["git_oid"])
	assert.Equal(t, "/out/att.json", got["attestation_file"])
	b, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(string(b), "git_oid=\n"), "git_oid is the last output written: %q", b)
}

// A wrapped action's outputs become cilock-action's step outputs, as they are
// the action step's outputs on the runner, except under cilock-action's own
// names, which only cilock-action sets.
func TestSurfaceActionOutputs_DropsCilockNames(t *testing.T) {
	outputPath, _ := setupGitHubOutputFiles(t)
	surfaceActionOutputs(platform.PlatformGitHub, map[string]string{
		"version":          "1.2.3",
		"git_oid":          "forged",
		"attestation_file": "/forged",
	})
	assert.Equal(t, map[string]string{"version": "1.2.3"}, lastOutputs(t, outputPath))
}

// Codex review: a failed wrapped action's outputs are still the step's
// outputs, under the same reserved-name filter; cilock-action's own are
// written only when the run produced a result.
func TestFinishAction_SurfacesOutputsOnFailure(t *testing.T) {
	outputPath, _ := setupGitHubOutputFiles(t)
	runErr := assert.AnError
	err := finishAction(platform.PlatformGitHub, map[string]string{"id": "res-123", "git_oid": "forged", "GIT_OID": "forged", "Attestation_File": "/forged"}, nil, runErr)
	require.ErrorIs(t, err, runErr)
	assert.Equal(t, map[string]string{"id": "res-123"}, lastOutputs(t, outputPath))
}
