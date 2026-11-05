// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package attestation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/stretchr/testify/require"
)

// harnessSecret is the marker the test/harness cases plant. Every value below
// is a distinct suffix of it, so a failure names which channel leaked.
const harnessSecret = "CLAH_SECRET_9f8e7d6c5b4a"

// readEnvelope returns the file bytes and the decoded DSSE payload: the
// payload is base64 on disk, so a substring check on the file alone would
// never see a leak.
func readEnvelope(t *testing.T, path string) (raw, payload []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(raw, &env))
	require.NotEmpty(t, env.Payload)
	return raw, env.Payload
}

func requireAbsent(t *testing.T, raw, payload []byte, secret, what string) {
	t.Helper()
	require.NotContains(t, string(raw), secret, "%s value signed into the envelope", what)
	require.NotContains(t, string(payload), secret, "%s value signed into the predicate", what)
}

// Port of harness case action/inputs-secrets-recorded: a token passed to the
// wrapped action through action-inputs, and an npm token through action-env,
// must not be signed into the github-action or environment predicates.
func TestRunActionDoesNotSignActionInputSecrets(t *testing.T) {
	work := t.TempDir()
	out := t.TempDir()
	keyPath, _ := writeECDSAKey(t, out)
	outfile := filepath.Join(out, "action.json")

	// What the Actions runner exports for cilock-action's own `with:` block.
	inputsJSON := `{"token":"` + harnessSecret + `-tok","greeting":"x"}`
	t.Setenv("INPUT_ACTION-INPUTS", inputsJSON)
	t.Setenv("INPUT_ACTION-ENV", "NPM_TOKEN="+harnessSecret+"-env")
	t.Setenv("INPUT_ACTION_INPUTS", inputsJSON)
	t.Setenv("INPUT_ACTION_ENV", "NPM_TOKEN="+harnessSecret+"-env2")

	inputs := map[string]string{"token": harnessSecret + "-tok", "greeting": "x"}
	cfg := &config.Config{Step: "wrapped", WorkingDir: work, KeyPath: keyPath, OutFile: outfile,
		Attestations: []string{"environment"}}
	_, err := RunAction(context.Background(), cfg, &ActionConfig{Ref: "acme/js@v1", Type: "javascript", Inputs: inputs},
		func(context.Context) (int, error) { return 0, nil })
	require.NoError(t, err)

	raw, payload := readEnvelope(t, outfile)
	requireAbsent(t, raw, payload, harnessSecret, "action-inputs / action-env")
	require.Contains(t, string(payload), `"token":"******"`, "the input name must stay so a policy can check it was given")
	require.Contains(t, string(payload), "INPUT_ACTION-INPUTS", "the env key must stay, only its value is masked")

	// The redaction is of the record, not of what the action receives: this
	// is the map cilock-action's runner hands the wrapped action.
	require.Equal(t, harnessSecret+"-tok", inputs["token"], "redaction mutated the map the runner hands the action")
}

// Port of harness case cmd/secrets-not-recorded: none of the credentials the
// command path's environment carries reaches the environment predicate.
func TestRunDoesNotSignEnvironmentSecrets(t *testing.T) {
	work := t.TempDir()
	out := t.TempDir()
	keyPath, _ := writeECDSAKey(t, out)
	outfile := filepath.Join(out, "cmd.json")

	leaks := map[string]string{
		"MY_API_TOKEN":                   harnessSecret + "1",
		"DB_PASSWORD":                    harnessSecret + "2",
		"ACTIONS_RUNTIME_TOKEN":          harnessSecret + "3",
		"INPUT_ACTION-ENV":               "NPM_TOKEN=" + harnessSecret + "4",
		"INPUT_ACTION-INPUTS":            `{"token":"` + harnessSecret + `5"}`,
		"INPUT_FULCIO_TOKEN":             harnessSecret + "6",
		"TESTIFYSEC_API_KEY":             harnessSecret + "7",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN": harnessSecret + "8",
	}
	for k, v := range leaks {
		t.Setenv(k, v)
	}

	cfg := &config.Config{Step: "cmd", WorkingDir: work, KeyPath: keyPath, OutFile: outfile,
		Attestations: []string{"environment"}}
	_, err := Run(context.Background(), cfg, []string{"/bin/sh", "-c", "echo building"})
	require.NoError(t, err)

	raw, payload := readEnvelope(t, outfile)
	for k, v := range leaks {
		requireAbsent(t, raw, payload, v, k)
	}
}
