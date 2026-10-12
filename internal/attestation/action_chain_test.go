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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	_ "github.com/aflock-ai/rookery/presets/cicd"
	"github.com/stretchr/testify/require"
)

// #12367 reported that evidence from the released Action (v1.0.4) cannot pass
// the verification the docs teach: it recorded command-run/v0.1, and its
// products and materials were only Merkle tree subjects with no file list,
// so neither `cilock verify -f <artifact>` nor an artifactsFrom chain could
// pass. This runs the Action's own Run() for a two-step chain, offline with a
// file key, and checks the envelopes it wrote:
//
//   - both record command-run/v0.2, the version the documented policies
//     require;
//   - the build's product predicate carries an inline leaf for the artifact,
//     with the artifact's digest, and the leaves rebuild the signed root.
//     That leaf is what `cilock verify -f` bridges a file digest to the
//     tree:products subject with (cilock/cli/inclusion_bridge.go);
//   - the chain passes workflow.Verify against a policy that requires
//     command-run/v0.2 and takes build artifactsFrom vendor, found by each
//     step's tree:products subject.
func TestActionEvidencePassesTheDocumentedChainVerification(t *testing.T) {
	work := t.TempDir()
	out := t.TempDir()
	keyPath, verifier := writeECDSAKey(t, out)

	run := func(step, script string) dsse.Envelope {
		t.Helper()
		outfile := filepath.Join(out, step+".json")
		require.NoError(t, os.RemoveAll(outfile))
		cfg := &config.Config{Step: step, WorkingDir: work, KeyPath: keyPath, OutFile: outfile, ProductIncludeGlob: "*"}
		res, err := Run(context.Background(), cfg, []string{"/bin/sh", "-c", script})
		require.NoError(t, err)
		require.Equal(t, []string{outfile}, res.AttestationFiles, "the Action wrote companions this verification does not load")
		var env dsse.Envelope
		raw, err := os.ReadFile(outfile)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &env))
		return env
	}
	vendor := run("vendor", "echo dependency > dep.txt")
	build := run("build", "cat dep.txt > app && echo built >> app")

	for _, env := range []dsse.Envelope{vendor, build} {
		types := collectionTypes(t, env)
		require.Contains(t, types, commandrun.Type, "the Action records %v", types)
		require.NotContains(t, types, commandrun.LegacyV01Type)
	}

	// The file list -f needs: an inline leaf for app, bound to the signed root.
	products := productAttestor(t, build)
	require.NoError(t, products.VerifyInlineLeaves())
	app, err := os.ReadFile(filepath.Join(work, "app"))
	require.NoError(t, err)
	sum := sha256.Sum256(app)
	leaf, ok := products.Products()["app"]
	require.True(t, ok, "the build's products carry no leaf for app, so -f cannot bridge to the tree")
	require.Equal(t, hex.EncodeToString(sum[:]), leaf.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}])

	policyEnv, policyVerifier := signedChainPolicy(t, verifier)
	verify := func(vendor, build dsse.Envelope) error {
		mem := source.NewMemorySource()
		require.NoError(t, mem.LoadEnvelope("vendor", vendor))
		require.NoError(t, mem.LoadEnvelope("build", build))
		// Each step is found by its own tree:products subject: the build's,
		// which -f bridges to, and the vendor's, which a verifier reaches by
		// the build's back-reference. Both are the genuine vendor and build
		// roots, so a failure below can only come from the chain check.
		subjects := []cryptoutil.DigestSet{
			productAttestor(t, build).Subjects()[product.TreeSubjectName],
			productAttestor(t, vendor).Subjects()[product.TreeSubjectName],
		}
		res, err := workflow.Verify(context.Background(), policyEnv, []cryptoutil.Verifier{policyVerifier},
			workflow.VerifyWithCollectionSource(mem),
			workflow.VerifyWithSubjectDigests(subjects))
		if err != nil {
			var why []string
			for name, sr := range res.StepResults {
				if sr.HasErrors() || !sr.HasPassed() {
					why = append(why, name+": "+sr.Error())
				}
			}
			sort.Strings(why)
			return fmt.Errorf("%w: %s", err, strings.Join(why, "; "))
		}
		return nil
	}
	require.NoError(t, verify(vendor, build), "the Action's chain must pass artifactsFrom verification")

	// CONTROL: the artifactsFrom comparison really runs. A build that read a
	// dep.txt the vendor step did not produce must fail the chain, and for
	// that reason rather than for an unmatched subject.
	require.NoError(t, os.WriteFile(filepath.Join(work, "dep.txt"), []byte("swapped\n"), 0o600))
	require.NoError(t, os.Remove(filepath.Join(work, "app")))
	tampered := run("build", "cat dep.txt > app && echo built >> app")
	err = verify(vendor, tampered)
	require.Error(t, err, "a build whose materials the vendor step never produced passed artifactsFrom")
	require.NotContains(t, err.Error(), "not present in any subject")
}

// productAttestor decodes the product predicate from a collection envelope.
func productAttestor(t *testing.T, env dsse.Envelope) *product.Attestor {
	t.Helper()
	var st struct {
		Predicate struct {
			Attestations []struct {
				Type        string          `json:"type"`
				Attestation json.RawMessage `json:"attestation"`
			} `json:"attestations"`
		} `json:"predicate"`
	}
	require.NoError(t, json.Unmarshal(env.Payload, &st))
	for _, a := range st.Predicate.Attestations {
		if a.Type == product.Type {
			p := product.New()
			require.NoError(t, json.Unmarshal(a.Attestation, p))
			return p
		}
	}
	t.Fatalf("no %s in the collection", product.Type)
	return nil
}

func writeECDSAKey(t *testing.T, dir string) (string, cryptoutil.Verifier) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	path := filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	return path, cryptoutil.NewECDSAVerifier(&key.PublicKey, crypto.SHA256)
}

func collectionTypes(t *testing.T, env dsse.Envelope) []string {
	t.Helper()
	var st struct {
		Predicate attestation.Collection `json:"predicate"`
	}
	require.NoError(t, json.Unmarshal(env.Payload, &st))
	var types []string
	for _, a := range st.Predicate.Attestations {
		types = append(types, a.Type)
	}
	return types
}

// signedChainPolicy is the documented two-step policy: both steps require
// command-run/v0.2 from the functionary key, and build takes its artifacts
// from vendor.
func signedChainPolicy(t *testing.T, functionaryVerifier cryptoutil.Verifier) (dsse.Envelope, cryptoutil.Verifier) {
	t.Helper()
	keyID, err := functionaryVerifier.KeyID()
	require.NoError(t, err)
	pub, err := functionaryVerifier.Bytes()
	require.NoError(t, err)
	fn := policy.Functionary{Type: "PublicKey", PublicKeyID: keyID}
	p := policy.Policy{
		PublicKeys: map[string]policy.PublicKey{keyID: {KeyID: keyID, Key: pub}},
		Steps: map[string]policy.Step{
			"vendor": {Name: "vendor", Functionaries: []policy.Functionary{fn}, Attestations: []policy.Attestation{{Type: commandrun.Type}}},
			"build": {Name: "build", Functionaries: []policy.Functionary{fn}, Attestations: []policy.Attestation{{Type: commandrun.Type}},
				ArtifactsFrom: []string{"vendor"}},
		},
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := cryptoutil.NewECDSASigner(key, crypto.SHA256)
	// Expires is set on the wire form so this module needs no direct
	// apimachinery import for metav1.Time.
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	var wire map[string]any
	require.NoError(t, json.Unmarshal(raw, &wire))
	wire["expires"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	body, err := json.Marshal(wire)
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, workflow.Sign(bytes.NewReader(body), policy.PolicyPredicate, &buf, dsse.SignWithSigners(signer)))
	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(buf.Bytes(), &env))
	v, err := signer.Verifier()
	require.NoError(t, err)
	require.False(t, strings.Contains(string(env.Payload), "command-run/v0.1"))
	return env, v
}
