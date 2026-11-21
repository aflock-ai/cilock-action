// jade:ring local
// Copyright 2026 TestifySec, Inc.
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
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fakeVaultToken = "hvs.cilock-action-test-token"

// fakeTransit answers the two Vault Transit calls the hashivault signer makes,
// GET <mount>/keys/<key> and POST <mount>/sign/<key>/<hash>, for one ecdsa-p256
// key, the way Vault does: the signature comes back as vault:v1:<base64 DER>.
// A request without the expected token is refused with 403, as Vault refuses it.
type fakeTransit struct {
	mount string
	name  string
	key   *ecdsa.PrivateKey
	mu    sync.Mutex
	signs int
}

func (f *fakeTransit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != fakeVaultToken {
		vaultError(w, http.StatusForbidden, "permission denied")
		return
	}
	prefix := "/v1/" + f.mount + "/"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == prefix+"keys/"+f.name:
		der, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
		if err != nil {
			vaultError(w, http.StatusInternalServerError, err.Error())
			return
		}
		pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		vaultData(w, map[string]any{
			"name": f.name, "type": "ecdsa-p256", "latest_version": 1,
			"keys": map[string]any{"1": map[string]any{"public_key": pemKey}},
		})
	case (r.Method == http.MethodPost || r.Method == http.MethodPut) && r.URL.Path == prefix+"sign/"+f.name+"/sha2-256":
		var in struct {
			Input     string `json:"input"`
			Prehashed bool   `json:"prehashed"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !in.Prehashed {
			vaultError(w, http.StatusBadRequest, "want a prehashed input")
			return
		}
		digest, err := base64.StdEncoding.DecodeString(in.Input)
		if err != nil || len(digest) != 32 {
			vaultError(w, http.StatusBadRequest, "input is not a sha256 digest")
			return
		}
		sig, err := ecdsa.SignASN1(rand.Reader, f.key, digest)
		if err != nil {
			vaultError(w, http.StatusInternalServerError, err.Error())
			return
		}
		f.mu.Lock()
		f.signs++
		f.mu.Unlock()
		vaultData(w, map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig), "key_version": 1})
	default:
		vaultError(w, http.StatusNotFound, "no handler for "+r.Method+" "+r.URL.Path)
	}
}

func vaultData(w http.ResponseWriter, data map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func vaultError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
}

func newFakeTransit(t *testing.T, mount string) (*fakeTransit, *httptest.Server) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f := &fakeTransit{mount: mount, name: "cilock-signing", key: key}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

// isolateVault clears the Vault client's environment so a developer's own
// VAULT_* settings cannot reach the test, then sets the token the way
// hashicorp/vault-action exports it.
func isolateVault(t *testing.T, token string) {
	t.Helper()
	for _, k := range []string{"VAULT_ADDR", "VAULT_NAMESPACE", "VAULT_CACERT", "VAULT_CAPATH", "VAULT_AGENT_ADDR"} {
		t.Setenv(k, "")
	}
	t.Setenv("VAULT_TOKEN", token)
}

// kms-ref hashivault://<key> builds the Vault Transit signer. The signature
// it puts in the envelope verifies offline under the key's public key, the
// key a policy names as functionary, and not under any other key.
func TestBuildSigners_HashivaultRefSignsWithVaultTransit(t *testing.T) {
	for _, tc := range []struct {
		name, mount string
		viaEnv      bool
	}{
		{name: "vault-url", mount: "transit"},
		{name: "VAULT_ADDR", mount: "transit", viaEnv: true},
		{name: "vault-transit-path", mount: "ci/transit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, srv := newFakeTransit(t, tc.mount)
			isolateVault(t, fakeVaultToken)
			cfg := &config.Config{KMSRef: "hashivault://cilock-signing", VaultURL: srv.URL}
			if tc.viaEnv {
				cfg.VaultURL = ""
				t.Setenv("VAULT_ADDR", srv.URL)
			}
			if tc.mount != "transit" {
				cfg.VaultTransitPath = tc.mount
			}

			signers, err := buildSigners(context.Background(), cfg)
			require.NoError(t, err)
			require.Len(t, signers, 1, "kms-ref with sigstore off must yield exactly the Vault signer")

			env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader([]byte(`{"k":"v"}`)), dsse.SignWithSigners(signers...))
			require.NoError(t, err)
			require.Len(t, env.Signatures, 1)
			assert.False(t, strings.HasPrefix(string(env.Signatures[0].Signature), "vault:"),
				"the envelope must carry the raw signature, not Vault's vault:vN: wire form")

			_, err = env.Verify(dsse.VerifyWithVerifiers(cryptoutil.NewECDSAVerifier(&fake.key.PublicKey, crypto.SHA256)))
			require.NoError(t, err, "the Vault signature must verify offline under the transit public key")

			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			_, err = env.Verify(dsse.VerifyWithVerifiers(cryptoutil.NewECDSAVerifier(&other.PublicKey, crypto.SHA256)))
			require.Error(t, err, "a different key must not verify the Vault signature")

			fake.mu.Lock()
			defer fake.mu.Unlock()
			assert.Equal(t, 1, fake.signs, "signing must go to Vault Transit")
		})
	}
}

// A key the token cannot read, or that does not exist, fails while the signer
// is built, before the wrapped command runs, and the error never carries the
// token.
func TestBuildSigners_HashivaultRefFailsBeforeTheCommand(t *testing.T) {
	for _, tc := range []struct{ name, ref, token string }{
		{name: "no such key", ref: "hashivault://no-such-key", token: fakeVaultToken},
		{name: "token refused", ref: "hashivault://cilock-signing", token: "hvs.WRONG-TOKEN-VALUE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, srv := newFakeTransit(t, "transit")
			isolateVault(t, tc.token)

			signers, err := buildSigners(context.Background(), &config.Config{KMSRef: tc.ref, VaultURL: srv.URL})
			require.Error(t, err)
			assert.Nil(t, signers)
			assert.NotContains(t, err.Error(), tc.token)
			assert.NotContains(t, err.Error(), fakeVaultToken)
			fake.mu.Lock()
			defer fake.mu.Unlock()
			assert.Zero(t, fake.signs)
		})
	}
}
