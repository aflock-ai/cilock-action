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
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKMS answers the three AWS KMS JSON-1.1 calls the awskms signer makes
// (GetPublicKey, DescribeKey, Sign) with one in-memory P-256 key, and records
// the operations it served.
type fakeKMS struct {
	key *ecdsa.PrivateKey
	// refuse, when set, is the AWS error type every call is answered with,
	// the way KMS answers a missing alias or a role without the permission.
	refuse string
	mu     sync.Mutex
	ops    []string
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
	f.mu.Lock()
	f.ops = append(f.ops, op)
	f.mu.Unlock()

	if f.refuse != "" {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.Header().Set("X-Amzn-ErrorType", f.refuse)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"__type": f.refuse, "message": "refused by the fake KMS"})
		return
	}

	var in struct {
		KeyId       string
		Message     []byte
		MessageType string
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	meta := map[string]any{
		"KeyId": in.KeyId, "KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY",
		"SigningAlgorithms": []string{"ECDSA_SHA_256"},
	}
	var out any
	switch op {
	case "GetPublicKey":
		der, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		meta["PublicKey"] = der
		out = meta
	case "DescribeKey":
		out = map[string]any{"KeyMetadata": meta}
	case "Sign":
		if in.MessageType != "DIGEST" {
			http.Error(w, "want a DIGEST message", http.StatusBadRequest)
			return
		}
		sig, err := ecdsa.SignASN1(rand.Reader, f.key, in.Message)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out = map[string]any{"KeyId": in.KeyId, "Signature": sig, "SigningAlgorithm": "ECDSA_SHA_256"}
	default:
		http.Error(w, "unexpected operation "+op, http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(out)
}

// isolateAWS points the AWS SDK default chain at static test credentials and
// empty shared files, so no developer profile or instance metadata leaks in.
func isolateAWS(t *testing.T, endpoint string) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	for k, v := range map[string]string{
		"AWS_ENDPOINT_URL": endpoint, "AWS_REGION": "us-east-1",
		"AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test", "AWS_SESSION_TOKEN": "",
		"AWS_CONFIG_FILE": empty, "AWS_SHARED_CREDENTIALS_FILE": empty, "AWS_PROFILE": "",
		"AWS_EC2_METADATA_DISABLED": "true",
	} {
		t.Setenv(k, v)
	}
}

// kms-ref builds the AWS KMS signer, reaches the endpoint the SDK default chain
// names (AWS_ENDPOINT_URL, which LocalStack and VPC endpoints use), and its
// signature verifies under the public key KMS hands out, the key a policy
// names as functionary.
func TestBuildSigners_KMSRefSignsWithAWSKMS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	fake := &fakeKMS{key: key}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	isolateAWS(t, srv.URL)

	cfg := &config.Config{KMSRef: "awskms:///alias/cilock-action-test"}
	signers, err := buildSigners(context.Background(), cfg)
	require.NoError(t, err)
	require.Len(t, signers, 1, "kms-ref with sigstore off must yield exactly the KMS signer")
	fake.mu.Lock()
	assert.Equal(t, []string{"GetPublicKey"}, fake.ops, "building the signer must read the key, and only read it, before the command runs")
	fake.mu.Unlock()

	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader([]byte(`{"k":"v"}`)), dsse.SignWithSigners(signers...))
	require.NoError(t, err)

	pemBytes, err := signers[0].(cryptoutil.Verifier).Bytes()
	require.NoError(t, err)
	verifier, err := cryptoutil.NewVerifierFromReader(bytes.NewReader(pemBytes))
	require.NoError(t, err)
	_, err = env.Verify(dsse.VerifyWithVerifiers(verifier))
	require.NoError(t, err, "the KMS signature must verify under the KMS public key")

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = env.Verify(dsse.VerifyWithVerifiers(cryptoutil.NewECDSAVerifier(&other.PublicKey, crypto.SHA256)))
	require.Error(t, err, "a different key must not verify the KMS signature")

	fake.mu.Lock()
	defer fake.mu.Unlock()
	assert.Contains(t, fake.ops, "Sign", "signing must go to the endpoint AWS_ENDPOINT_URL names")
}

// An alias that does not exist, or a role that may not read the key, fails
// while the signer is built, before the wrapped command runs, instead of
// after it at the first Sign call.
func TestBuildSigners_AWSKMSRefFailsBeforeTheCommand(t *testing.T) {
	for _, refuse := range []string{"NotFoundException", "AccessDeniedException", "DisabledException"} {
		t.Run(refuse, func(t *testing.T) {
			fake := &fakeKMS{refuse: refuse}
			srv := httptest.NewServer(fake)
			t.Cleanup(srv.Close)
			isolateAWS(t, srv.URL)

			signers, err := buildSigners(context.Background(), &config.Config{KMSRef: "awskms:///alias/cilock-action-test"})
			require.Error(t, err)
			assert.Nil(t, signers)
			assert.Contains(t, err.Error(), "cannot read its public key")
			assert.Contains(t, err.Error(), refuse)
			fake.mu.Lock()
			defer fake.mu.Unlock()
			assert.Equal(t, []string{"GetPublicKey"}, fake.ops, "a refused key read must stop before any Sign call")
		})
	}
}

// The scheme picks the provider. A ref whose provider this binary does not
// link fails before the wrapped command runs, rather than falling back to
// another signer or to an unsigned envelope.
func TestBuildSigners_KMSRefWithUnlinkedProviderFails(t *testing.T) {
	for _, ref := range []string{
		"gcpkms://projects/p/locations/l/keyRings/r/cryptoKeys/k",
		"azurekms://vault.vault.azure.net/key",
		"alias/no-scheme",
	} {
		t.Run(ref, func(t *testing.T) {
			signers, err := buildSigners(context.Background(), &config.Config{KMSRef: ref})
			require.Error(t, err)
			assert.Nil(t, signers)
			assert.Contains(t, err.Error(), "no kms provider found for key reference")
		})
	}
}

// kms-aws-profile reaches the AWS provider: a profile absent from the shared
// config fails signer construction instead of falling back to the default
// credentials.
func TestBuildSigners_KMSAWSProfileIsApplied(t *testing.T) {
	isolateAWS(t, "http://127.0.0.1:1")
	cfg := &config.Config{KMSRef: "awskms:///alias/cilock-action-test", KMSAWSProfile: "cilock-action-missing-profile"}
	signers, err := buildSigners(context.Background(), cfg)
	require.Error(t, err)
	assert.Nil(t, signers)
	assert.Contains(t, err.Error(), "cilock-action-missing-profile")
}
