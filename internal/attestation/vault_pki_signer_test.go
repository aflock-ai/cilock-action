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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakePKI answers POST /v1/<mount>/issue/<role> the way Vault's PKI engine
// does: a fresh key and a leaf certificate signed by an intermediate, the
// chain without the root (the signer asks remove_roots_from_chain). A request
// without the expected token is refused with 403.
type fakePKI struct {
	mount, role string
	root        *x509.Certificate
	inter       *x509.Certificate
	interKey    *ecdsa.PrivateKey
	ttl         time.Duration // the role's ttl, used when the request names none

	mu        sync.Mutex
	issued    []*x509.Certificate
	requests  []map[string]any
	namespace []string
}

func (f *fakePKI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != fakeVaultToken {
		vaultError(w, http.StatusForbidden, "permission denied")
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/v1/"+f.mount+"/issue/"+f.role {
		vaultError(w, http.StatusNotFound, "no handler for "+r.Method+" "+r.URL.Path)
		return
	}
	var req map[string]any
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		vaultError(w, http.StatusBadRequest, err.Error())
		return
	}
	ttl := f.ttl
	if s, ok := req["ttl"].(string); ok {
		d, err := time.ParseDuration(s)
		if err != nil {
			vaultError(w, http.StatusBadRequest, "bad ttl")
			return
		}
		ttl = d
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		vaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: stringField(req, "common_name")},
		NotBefore:    vaultPKINow().Add(-time.Minute),
		NotAfter:     vaultPKINow().Add(ttl), // the clock the signer reads
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.inter, &key.PublicKey, f.interKey)
	if err != nil {
		vaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	leaf, _ := x509.ParseCertificate(der)
	keyDER, _ := x509.MarshalECPrivateKey(key)

	f.mu.Lock()
	f.issued = append(f.issued, leaf)
	f.requests = append(f.requests, req)
	f.namespace = append(f.namespace, r.Header.Get("X-Vault-Namespace"))
	f.mu.Unlock()

	vaultData(w, map[string]any{
		"certificate":      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"issuing_ca":       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.inter.Raw})),
		"ca_chain":         []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.inter.Raw}))},
		"private_key":      string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		"private_key_type": "ec",
	})
}

func stringField(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func (f *fakePKI) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.issued)
}

func newCA(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

func newFakePKI(t *testing.T, mount string) (*fakePKI, *httptest.Server) {
	t.Helper()
	root, rootKey := newCA(t, "Vault PKI Root", nil, nil)
	inter, interKey := newCA(t, "Vault PKI Intermediate", root, rootKey)
	f := &fakePKI{mount: mount, role: "cilock", root: root, inter: inter, interKey: interKey, ttl: time.Hour}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func pkiCfg(url string) *config.Config {
	return &config.Config{VaultURL: url, VaultPKIRole: "cilock"}
}

func signTestEnvelope(t *testing.T, signers []cryptoutil.Signer) dsse.Envelope {
	t.Helper()
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader([]byte(`{"k":"v"}`)), dsse.SignWithSigners(signers...))
	require.NoError(t, err)
	return env
}

// vault-pki-role builds the Vault PKI signer. The envelope carries the
// issued leaf and the intermediate, and verifies offline under the PKI root,
// the root a policy functionary trusts, and under no other root. The issue
// request carries the token, namespace, common name, alt names and ttl.
func TestBuildSigners_VaultPKISignsWithIssuedCertificate(t *testing.T) {
	for _, tc := range []struct {
		name, mount string
		viaEnv      bool
	}{
		{name: "vault-url", mount: "pki"},
		{name: "VAULT_ADDR", mount: "pki", viaEnv: true},
		{name: "vault-pki-path", mount: "ci/pki"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, srv := newFakePKI(t, tc.mount)
			isolateVault(t, fakeVaultToken)
			cfg := pkiCfg(srv.URL)
			if tc.viaEnv {
				cfg.VaultURL = ""
				t.Setenv("VAULT_ADDR", srv.URL)
			}
			if tc.mount != "pki" {
				cfg.VaultPKIPath = tc.mount
			}
			cfg.VaultPKICommonName = "build.ci.example"
			cfg.VaultPKIAltNames = []string{"a.ci.example"}
			cfg.VaultPKITTL = 10 * time.Minute
			cfg.VaultNamespace = "admin/ci"

			signers, err := buildSigners(context.Background(), cfg)
			require.NoError(t, err)
			require.Len(t, signers, 1, "a PKI role with sigstore off must yield exactly the Vault PKI signer")

			env := signTestEnvelope(t, signers)
			require.Len(t, env.Signatures, 1)
			sig := env.Signatures[0]
			require.NotEmpty(t, sig.Certificate, "the envelope must carry the issued certificate")
			require.Len(t, sig.Intermediates, 1, "the envelope must carry the PKI chain")
			leaf, err := cryptoutil.TryParseCertificate(sig.Certificate)
			require.NoError(t, err)
			assert.Equal(t, "build.ci.example", leaf.Subject.CommonName)

			_, err = env.Verify(dsse.VerifyWithRoots(fake.root), dsse.VerifyWithCurrentTimeFallback())
			require.NoError(t, err, "the signature must verify offline under the Vault PKI root")

			other, _ := newCA(t, "Other Root", nil, nil)
			_, err = env.Verify(dsse.VerifyWithRoots(other), dsse.VerifyWithCurrentTimeFallback())
			require.Error(t, err, "a different root must not verify the signature")

			fake.mu.Lock()
			defer fake.mu.Unlock()
			require.Len(t, fake.requests, 1, "a fresh certificate is reused at signing, not issued twice")
			req := fake.requests[0]
			assert.Equal(t, "build.ci.example", req["common_name"])
			assert.Equal(t, []any{"a.ci.example"}, req["alt_names"])
			assert.Equal(t, "600s", req["ttl"], "Vault reads a bare number as seconds; the ttl goes as a duration string")
			assert.Equal(t, "admin/ci", fake.namespace[0])
		})
	}
}

// A role the token cannot use, a role that does not exist, or no token at
// all fails while the signer is built, before the wrapped command runs, and
// the error never carries the token.
func TestBuildSigners_VaultPKIFailsBeforeTheCommand(t *testing.T) {
	for _, tc := range []struct{ name, role, token, want string }{
		{name: "no such role", role: "nope", token: fakeVaultToken, want: "vault pki"},
		{name: "token refused", role: "cilock", token: "hvs.WRONG-TOKEN-VALUE", want: "vault pki"},
		{name: "no token", role: "cilock", token: "", want: "VAULT_TOKEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, srv := newFakePKI(t, "pki")
			isolateVault(t, tc.token)
			cfg := pkiCfg(srv.URL)
			cfg.VaultPKIRole = tc.role

			signers, err := buildSigners(context.Background(), cfg)
			require.Error(t, err)
			assert.Nil(t, signers)
			assert.Contains(t, err.Error(), tc.want)
			if tc.token != "" {
				assert.NotContains(t, err.Error(), tc.token)
			}
			assert.NotContains(t, err.Error(), fakeVaultToken)
			assert.Zero(t, fake.count())
		})
	}
}

// The certificate lives minutes and the wrapped command can outlive it. A
// signature made after the certificate expired carries a timestamp outside
// its validity, which no verifier accepts. So at signing time a certificate
// that is about to expire is replaced by a fresh one, and the envelope
// carries the fresh one.
func TestBuildSigners_VaultPKIReissuesAnExpiringCertificateAtSigning(t *testing.T) {
	fake, srv := newFakePKI(t, "pki")
	isolateVault(t, fakeVaultToken)
	cfg := pkiCfg(srv.URL)
	cfg.VaultPKITTL = 5 * time.Minute

	signers, err := buildSigners(context.Background(), cfg)
	require.NoError(t, err)
	require.Equal(t, 1, fake.count(), "the preflight issues one certificate before the command")

	// The command ran for an hour.
	vaultPKINow = func() time.Time { return time.Now().Add(time.Hour) }
	t.Cleanup(func() { vaultPKINow = time.Now })

	env := signTestEnvelope(t, signers)
	require.Equal(t, 2, fake.count(), "an expired preflight certificate must be replaced at signing")
	leaf, err := cryptoutil.TryParseCertificate(env.Signatures[0].Certificate)
	require.NoError(t, err)
	fake.mu.Lock()
	second := fake.issued[1]
	fake.mu.Unlock()
	assert.True(t, leaf.Equal(second), "the envelope must carry the certificate issued at signing")
}

// A replacement certificate is held to the same margin: when the role issues
// certificates shorter than it, signing fails rather than producing a
// signature whose timestamp falls after the certificate expired.
func TestBuildSigners_VaultPKIRefusesAReplacementTooShortToTimestamp(t *testing.T) {
	fake, srv := newFakePKI(t, "pki")
	isolateVault(t, fakeVaultToken)
	fake.ttl = 30 * time.Second // the role's ttl; the request names none

	signers, err := buildSigners(context.Background(), pkiCfg(srv.URL))
	require.NoError(t, err)
	require.Equal(t, 1, fake.count())

	_, err = dsse.Sign("application/vnd.in-toto+json", bytes.NewReader([]byte(`{"k":"v"}`)), dsse.SignWithSigners(signers...))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "vault-pki-ttl")
	assert.Equal(t, 2, fake.count(), "the short preflight certificate is replaced once, then refused")
}
