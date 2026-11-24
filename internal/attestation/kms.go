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
	"fmt"
	"strings"

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/attestation/signer/kms"

	// The KMS providers this binary links, and the only place they are
	// listed: each registers its ref scheme with kms.AddProvider, and a
	// kms-ref whose scheme none of them registered fails in kmsSigner.
	_ "github.com/aflock-ai/rookery/plugins/signers/kms/aws"
	_ "github.com/aflock-ai/rookery/plugins/signers/vault-transit"
)

// awsKMSProvider is the option-set name the awskms:// provider registers
// (kms-<scheme>), the same name cilock's --signer-kms-aws-* flags carry.
const awsKMSProvider = "kms-aws"

// vaultTransitProvider is the option-set name the hashivault:// provider
// registers, the same name cilock's --signer-kms-hashivault-* flags carry.
const vaultTransitProvider = "kms-hashivault"

// kmsSigner builds the signer for cfg.KMSRef the way the cilock CLI does for
// --signer-kms-ref: one kms.KMSSignerProvider, whose ref scheme selects the
// linked provider. Credentials are the provider's own default chain (for AWS,
// the SDK chain that aws-actions/configure-aws-credentials fills; for Vault,
// VAULT_TOKEN); nothing here reads or holds a secret.
func kmsSigner(ctx context.Context, cfg *config.Config) (cryptoutil.Signer, error) {
	// sha256 is the CLI's --signer-kms-hashType default. kms.New leaves the
	// hash unset, which the AWS provider rejects.
	ksp := kms.New(kms.WithRef(cfg.KMSRef), kms.WithHash("sha256"))
	if cfg.KMSAWSProfile != "" {
		if err := setKMSOption(ksp, awsKMSProvider, "profile", cfg.KMSAWSProfile); err != nil {
			return nil, err
		}
	}
	vault := strings.HasPrefix(cfg.KMSRef, config.VaultTransitScheme)
	if vault {
		// kms.New hands every provider its one shared option set, and applies
		// none of the CLI's flag defaults: set both options on every build so
		// the mount is never empty and no earlier value carries over. An
		// empty addr leaves the client on VAULT_ADDR.
		mount := cfg.VaultTransitPath
		if mount == "" {
			mount = "transit"
		}
		for _, o := range [][2]string{{"addr", cfg.VaultURL}, {"transit-secret-engine-path", mount}} {
			if err := setKMSOption(ksp, vaultTransitProvider, o[0], o[1]); err != nil {
				return nil, err
			}
		}
	}
	s, err := ksp.Signer(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create kms signer: %w", err)
	}
	// Building a KMS signer makes no server call, for AWS or Vault. Read the
	// public key now, so a key that does not exist, or that the credentials
	// cannot read, fails the step before the wrapped command runs rather than
	// after it. Signing reads the same public key first (the AWS signer's
	// getCMK, the Transit signer's key read), so this asks for no permission
	// signing does not already need.
	v, ok := s.(interface{ Bytes() ([]byte, error) })
	if !ok {
		return nil, fmt.Errorf("kms key %s: signer %T cannot read its public key", cfg.KMSRef, s)
	}
	if _, err := v.Bytes(); err != nil {
		return nil, fmt.Errorf("kms key %s: cannot read its public key: %w", cfg.KMSRef, err)
	}
	return s, nil
}

// setKMSOption applies one provider option through the provider's registered
// setter, the path cilock's --signer-kms-<provider>-<option> flags take.
func setKMSOption(ksp *kms.KMSSignerProvider, provider, option, value string) error {
	opts, ok := ksp.Options[provider]
	if !ok {
		return fmt.Errorf("kms option %s-%s: the %s provider is not linked into this binary", provider, option, provider)
	}
	for _, c := range opts.Init() {
		o, ok := c.(*registry.ConfigOption[signer.SignerProvider, string])
		if !ok || o.Name() != option {
			continue
		}
		if _, err := o.Setter()(ksp, value); err != nil {
			return fmt.Errorf("kms option %s-%s: %w", provider, option, err)
		}
		return nil
	}
	return fmt.Errorf("kms option %s-%s: the provider has no such option", provider, option)
}
