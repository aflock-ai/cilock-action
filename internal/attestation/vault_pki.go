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
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/signers/vault"
)

// vaultPKINow is the clock the signing-time freshness check reads; a test
// moves it to stand for a long wrapped command.
var vaultPKINow = time.Now

// vaultPKIMinRemaining is how long a certificate must still be valid at
// signing for the preflight one to be used. Signing and the RFC 3161
// timestamp follow within seconds; a minute is margin for a slow TSA.
const vaultPKIMinRemaining = time.Minute

// vaultPKISigner builds the Vault PKI signer: Vault's PKI engine issues a
// key and a short-lived certificate for cfg.VaultPKIRole. The token is
// VAULT_TOKEN, which hashicorp/vault-action exports after its jwt login; it
// is never an input and never appears in an error.
//
// One certificate is issued now, before the wrapped command, so a refused
// token, a missing role or a common name the role does not allow fails the
// step before the build. The command can outlive that certificate, and a
// signature timestamped after it expired verifies nowhere, so at signing a
// certificate with less than vaultPKIMinRemaining left is replaced by a fresh
// one (the same deferral cilock's CLI applies to Fulcio, keyloader.go).
func vaultPKISigner(ctx context.Context, cfg *config.Config) (cryptoutil.Signer, error) {
	token := os.Getenv("VAULT_TOKEN")
	if token == "" {
		return nil, errors.New("vault pki: VAULT_TOKEN is not set; log in to Vault before this step " +
			"(on GitHub, hashicorp/vault-action with method jwt and exportToken: true)")
	}
	mount := cfg.VaultPKIPath
	if mount == "" {
		mount = "pki"
	}
	namespace := cfg.VaultNamespace
	if namespace == "" {
		namespace = os.Getenv("VAULT_NAMESPACE")
	}
	vsp := vault.New(
		vault.WithUrl(cfg.VaultAddr()),
		vault.WithToken(token),
		vault.WithPkiSecretsEnginePath(mount),
		vault.WithRole(cfg.VaultPKIRole),
		vault.WithCommonName(cfg.VaultPKICommonName),
		vault.WithAltNames(cfg.VaultPKIAltNames),
		vault.WithTtl(cfg.VaultPKITTL),
		vault.WithNamespace(namespace),
	)
	issue := func() (cryptoutil.Signer, error) {
		s, err := vsp.Signer(ctx)
		if err != nil {
			return nil, fmt.Errorf("vault pki: role %q on mount %q: %w", cfg.VaultPKIRole, mount, err)
		}
		if b, ok := s.(cryptoutil.TrustBundler); !ok || b.Certificate() == nil {
			return nil, fmt.Errorf("vault pki: role %q issued no certificate", cfg.VaultPKIRole)
		}
		return s, nil
	}
	first, err := issue()
	if err != nil {
		return nil, err
	}
	return &vaultPKIDeferredSigner{first: first, issue: issue}, nil
}

// vaultPKIDeferredSigner picks its certificate on first use, which dsse.Sign
// makes with Sign before it reads the key ID or the chain, so every method
// sees the same certificate the signature was made with.
type vaultPKIDeferredSigner struct {
	first cryptoutil.Signer
	issue func() (cryptoutil.Signer, error)

	once   sync.Once
	signer cryptoutil.Signer
	err    error
}

func (s *vaultPKIDeferredSigner) resolve() (cryptoutil.Signer, error) {
	s.once.Do(func() {
		cert := s.first.(cryptoutil.TrustBundler).Certificate()
		if cert.NotAfter.Sub(vaultPKINow()) >= vaultPKIMinRemaining {
			s.signer = s.first
			return
		}
		s.signer, s.err = s.issue()
		if s.err != nil {
			return
		}
		// The role's ttl (or max_ttl) may be shorter than the margin. A
		// signature from a certificate that expires before the timestamp
		// verifies nowhere, so refuse rather than sign.
		fresh := s.signer.(cryptoutil.TrustBundler).Certificate()
		if left := fresh.NotAfter.Sub(vaultPKINow()); left < vaultPKIMinRemaining {
			s.signer, s.err = nil, fmt.Errorf("vault pki: the certificate issued at signing is valid for %s more, under the %s needed to sign and timestamp it; raise vault-pki-ttl or the role's ttl", left.Round(time.Second), vaultPKIMinRemaining)
		}
	})
	return s.signer, s.err
}

func (s *vaultPKIDeferredSigner) Sign(r io.Reader) ([]byte, error) {
	resolved, err := s.resolve()
	if err != nil {
		return nil, err
	}
	return resolved.Sign(r)
}

func (s *vaultPKIDeferredSigner) KeyID() (string, error) {
	resolved, err := s.resolve()
	if err != nil {
		return "", err
	}
	return resolved.KeyID()
}

func (s *vaultPKIDeferredSigner) Verifier() (cryptoutil.Verifier, error) {
	resolved, err := s.resolve()
	if err != nil {
		return nil, err
	}
	return resolved.Verifier()
}

func (s *vaultPKIDeferredSigner) bundle() cryptoutil.TrustBundler {
	resolved, err := s.resolve()
	if err != nil {
		return nil
	}
	b, _ := resolved.(cryptoutil.TrustBundler)
	return b
}

func (s *vaultPKIDeferredSigner) Certificate() *x509.Certificate {
	if b := s.bundle(); b != nil {
		return b.Certificate()
	}
	return nil
}

func (s *vaultPKIDeferredSigner) Intermediates() []*x509.Certificate {
	if b := s.bundle(); b != nil {
		return b.Intermediates()
	}
	return nil
}

func (s *vaultPKIDeferredSigner) Roots() []*x509.Certificate {
	if b := s.bundle(); b != nil {
		return b.Roots()
	}
	return nil
}
