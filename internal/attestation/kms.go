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

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/attestation/signer/kms"

	// The KMS providers this binary links, and the only place they are
	// listed: each registers its ref scheme with kms.AddProvider, and a
	// kms-ref whose scheme none of them registered fails in kmsSigner.
	_ "github.com/aflock-ai/rookery/plugins/signers/kms/aws"
)

// awsKMSProvider is the option-set name the awskms:// provider registers
// (kms-<scheme>), the same name cilock's --signer-kms-aws-* flags carry.
const awsKMSProvider = "kms-aws"

// kmsSigner builds the signer for cfg.KMSRef the way the cilock CLI does for
// --signer-kms-ref: one kms.KMSSignerProvider, whose ref scheme selects the
// linked provider. Credentials are the provider's own default chain (for AWS,
// the SDK chain that aws-actions/configure-aws-credentials fills); nothing
// here reads or holds a secret.
func kmsSigner(ctx context.Context, cfg *config.Config) (cryptoutil.Signer, error) {
	// sha256 is the CLI's --signer-kms-hashType default. kms.New leaves the
	// hash unset, which the AWS provider rejects.
	ksp := kms.New(kms.WithRef(cfg.KMSRef), kms.WithHash("sha256"))
	if cfg.KMSAWSProfile != "" {
		if err := setKMSOption(ksp, awsKMSProvider, "profile", cfg.KMSAWSProfile); err != nil {
			return nil, err
		}
	}
	s, err := ksp.Signer(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create kms signer: %w", err)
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
