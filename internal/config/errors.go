// Copyright 2025 The Aflock Authors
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

package config

import "errors"

var (
	ErrNoCommandOrAction              = errors.New("one of 'command', 'argv' or 'action-ref' is required")
	ErrBothCommandAndAction           = errors.New("only one of 'command', 'argv' or 'action-ref' may be specified")
	ErrArgvOneLine                    = errors.New("'argv' takes one argument per line, but it is a single line with spaces in it: put the program and each argument on their own lines, or use 'command' for a shell command")
	ErrNoStep                         = errors.New("'step' is required")
	ErrCommandRunWithAction           = errors.New("'attestations' lists command-run, but with 'action-ref' the github-action attestor records the action and no command-run is recorded; remove command-run, or use 'command'")
	ErrKMSProfileWithoutRef           = errors.New("'kms-aws-profile' is set but 'kms-ref' is not; the profile only applies to the KMS signer, so set 'kms-ref' or remove the profile")
	ErrKMSProfileWithVaultRef         = errors.New("'kms-aws-profile' is set but 'kms-ref' is a hashivault:// reference; the profile only applies to an awskms:// key, so remove it")
	ErrVaultInputWithoutHashivaultRef = errors.New("'vault-url' or 'vault-transit-path' is set but 'kms-ref' is not a hashivault:// reference; vault-transit-path only applies to the Vault Transit signer and vault-url to it or to the Vault PKI signer, so set 'kms-ref: hashivault://<key>' (or 'vault-pki-role' for vault-url) or remove them")
	ErrVaultPKIInputWithoutRole       = errors.New("a 'vault-pki-*' input or 'vault-namespace' is set but 'vault-pki-role' is not; they only shape the certificate the Vault PKI signer requests for that role, so set 'vault-pki-role' or remove them")
	ErrVaultPKIWithoutTimestamp       = errors.New("'vault-pki-role' is set but 'timestamp-servers' is empty; the Vault PKI certificate lives minutes and without an RFC 3161 timestamp the signature stops verifying when it expires, so set 'timestamp-servers'")
	ErrVaultPKITTLTooShort            = errors.New("'vault-pki-ttl' is under 2m; the signer needs a minute left on the certificate to sign and timestamp, so ask for 2m or more")
	ErrVaultPKIWithoutURL             = errors.New("'vault-pki-role' is set but neither 'vault-url' nor VAULT_ADDR is; set 'vault-url' to the Vault address")
	// ErrInsecureEndpoint wraps every refusal of a cleartext or malformed endpoint URL.
	ErrInsecureEndpoint = errors.New("endpoint must be https (http is allowed only for a loopback host)")
)
