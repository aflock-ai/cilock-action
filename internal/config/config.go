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

// Package config defines the platform-agnostic configuration for cilock-action.
package config

import (
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/platformauth"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
)

// Config holds the complete, platform-agnostic configuration for a cilock-action run.
// It is populated by a platform-specific parser (GitHub, GitLab, or CLI).
type Config struct {
	// Core — exactly one of Command, Argv or ActionRef is required
	Command string
	// Argv runs a program directly, with no shell: the recorded command-run
	// cmd is exactly this argv, so attestors that check the program (oci for
	// docker push) and policies see it instead of sh -c.
	Argv      []string
	ActionRef string
	Step      string

	// Action wrapping
	ActionInputs map[string]string // Inputs to pass to the wrapped action
	ActionEnv    map[string]string // Additional env vars for the wrapped action

	// InheritCIOIDCCredentials lets the wrapped command or action inherit the
	// CI OIDC credentials (ACTIONS_ID_TOKEN_REQUEST_*, CI_JOB_JWT*,
	// SIGSTORE_ID_TOKEN, and any CI-issued JWT). Off by default: a step holding
	// them can mint the signer's workflow identity (#9822). Recorded in the
	// attestation as childEnv.ciOidcCredentials = "inherited".
	InheritCIOIDCCredentials bool

	// Binary
	Version         string
	CilockBinaryURL string

	// Attestation
	Attestations []string
	OutFile      string
	WorkingDir   string
	// GitAllowSubdirectory lets the git attestor run when WorkingDir is a
	// subdirectory of the worktree (cilock's --attestor-git-allow-subdirectory).
	// Off by default: the material would cover only that subdirectory.
	GitAllowSubdirectory bool
	Trace                bool
	// ScriptCapture is how much of an executed script is recorded: off,
	// identity (path and digest) or content (also the body). The zero value
	// means identity, commandrun's default; the action's parsers default it to
	// content.
	ScriptCapture commandrun.ScriptCaptureMode
	Hashes        []string
	// Subjects holds raw --subjects values to forward to the cilock binary.
	// Each entry is either a bare name (e.g. "product:<uuid>") or a
	// "name=<alg>:<hex>" pair with an explicit digest. See cilock's
	// parseSubjectFlags for the full grammar.
	Subjects []string

	// Archivista
	EnableArchivista  bool
	ArchivistaServer  string
	ArchivistaHeaders []string

	// Archivista OIDC auth — send GitHub Actions OIDC token as Bearer token
	ArchivistaOIDC     bool   // Enable OIDC auth for Archivista uploads
	ArchivistaAudience string // OIDC audience for the Archivista token (default: archivista server URL)

	// TestifySec platform binding
	PlatformURL string // TestifySec platform URL — source for the login audience + endpoints
	// Product is an optional product UUID selector. Required only for the
	// ambiguous case (a repository mapped to multiple products); the binding
	// failure message tells the user when it is needed.
	Product string
	// PlatformBindingSkip opts a platform-authenticated run out of the
	// fail-closed product-binding gate (an org-level attestation not tied to a
	// product). Fail-closed by default.
	PlatformBindingSkip bool
	// PlatformBinding is the tenant/product resolved at run-entry by
	// ResolvePlatformBinding, threaded to the platform attestor. Nil when not
	// resolved (not authenticated / opted out / endpoint unavailable).
	PlatformBinding *platformauth.Binding

	// Sigstore / Fulcio
	EnableSigstore     bool
	FulcioURL          string
	FulcioOIDCClientID string
	FulcioOIDCIssuer   string
	FulcioToken        string
	FulcioUseHTTP      bool

	// File signer
	KeyPath           string
	CertificatePath   string
	IntermediatePaths []string

	// KMS signer. KMSRef is a key reference URI whose scheme picks the
	// provider: awskms:// (AWS KMS) or hashivault://<key> (Vault Transit); a
	// scheme with no linked provider fails before the command runs.
	// Credentials come from the provider's own default chain, never from an
	// input.
	KMSRef string
	// KMSAWSProfile is the AWS shared-config profile (cilock's
	// --signer-kms-aws-profile). Empty means the SDK default chain.
	KMSAWSProfile string
	// VaultURL is the Vault address for a hashivault:// ref (cilock's
	// --signer-kms-hashivault-addr) and for the Vault PKI signer. Empty means
	// VAULT_ADDR. The token is never configuration: both signers read
	// VAULT_TOKEN, which hashicorp/vault-action exports after its login.
	VaultURL string
	// VaultTransitPath is the Transit mount (cilock's
	// --signer-kms-hashivault-transit-secret-engine-path). Empty means transit.
	VaultTransitPath string

	// Vault PKI signer: Vault's PKI engine issues a short-lived certificate
	// and key per run (rookery's "vault" signer). VaultPKIRole selects it;
	// every other VaultPKI* field and VaultNamespace shape that request and
	// is refused without it.
	VaultPKIRole string
	// VaultPKIPath is the PKI mount. Empty means pki.
	VaultPKIPath       string
	VaultPKICommonName string
	VaultPKIAltNames   []string
	// VaultPKITTL is the certificate lifetime asked for. Zero means the
	// role's ttl.
	VaultPKITTL time.Duration
	// VaultNamespace is the Vault Enterprise namespace for the PKI request.
	// Empty means VAULT_NAMESPACE.
	VaultNamespace string

	// Timestamps
	TimestampServers []string
	// TimestampAllowHTTP lets a TimestampServers URL use plain http:// on a
	// public host (cilock's --timestamp-allow-http), for TSAs such as
	// DigiCert's that answer RFC 3161 on HTTP only. Off by default.
	TimestampAllowHTTP bool

	// Environment filtering
	EnvAddSensitiveKey     []string
	EnvFilterSensitiveVars bool

	// Product/Material globs
	ProductIncludeGlob string
	ProductExcludeGlob string
}

// Validate checks that the configuration is minimally valid.
func (c *Config) Validate() error {
	modes := 0
	for _, set := range []bool{c.Command != "", len(c.Argv) > 0, c.ActionRef != ""} {
		if set {
			modes++
		}
	}
	if modes == 0 {
		return ErrNoCommandOrAction
	}
	if modes > 1 {
		return ErrBothCommandAndAction
	}
	// `argv: docker push app:1` on one line would exec a program named
	// "docker push app:1" and fail as not found. A program path with a space
	// and no arguments is the rare case this refuses; command covers it.
	if len(c.Argv) == 1 && strings.ContainsAny(c.Argv[0], " \t") {
		return ErrArgvOneLine
	}
	if c.Step == "" {
		return ErrNoStep
	}
	if c.ActionRef != "" && slices.Contains(c.Attestations, "command-run") {
		return ErrCommandRunWithAction
	}
	if c.KMSAWSProfile != "" && c.KMSRef == "" {
		return ErrKMSProfileWithoutRef
	}
	if c.KMSAWSProfile != "" && strings.HasPrefix(c.KMSRef, VaultTransitScheme) {
		return ErrKMSProfileWithVaultRef
	}
	if err := c.validateVaultPKI(); err != nil {
		return err
	}
	transit := strings.HasPrefix(c.KMSRef, VaultTransitScheme)
	if c.VaultTransitPath != "" && !transit {
		return ErrVaultInputWithoutHashivaultRef
	}
	if c.VaultURL != "" && !transit && c.VaultPKIRole == "" {
		return ErrVaultInputWithoutHashivaultRef
	}
	return c.validateEndpoints()
}

// validateVaultPKI refuses a PKI input that would apply to nothing, and a
// PKI signer that could not produce evidence which still verifies once its
// certificate has expired.
func (c *Config) validateVaultPKI() error {
	if c.VaultPKIRole == "" {
		if c.VaultPKIPath != "" || c.VaultPKICommonName != "" || len(c.VaultPKIAltNames) > 0 ||
			c.VaultPKITTL != 0 || c.VaultNamespace != "" {
			return ErrVaultPKIInputWithoutRole
		}
		return nil
	}
	// A signature carries no time of its own: without an RFC 3161 timestamp
	// rookery checks the certificate against the wall clock only when the
	// verifier opts in (attestation/dsse/verify.go, ErrNoTimestamp), so the
	// envelope stops verifying when the certificate expires, minutes later.
	if len(c.TimestampServers) == 0 {
		return ErrVaultPKIWithoutTimestamp
	}
	// The signer replaces a certificate with under a minute left at signing
	// (attestation/vault_pki.go); a ttl this short leaves no room to sign.
	if c.VaultPKITTL != 0 && c.VaultPKITTL < MinVaultPKITTL {
		return ErrVaultPKITTLTooShort
	}
	if c.VaultAddr() == "" {
		return ErrVaultPKIWithoutURL
	}
	return nil
}

// VaultAddr is the address both Vault signers ask: vault-url, else
// VAULT_ADDR, the variable hashicorp/vault-action and the Vault CLI read.
func (c *Config) VaultAddr() string {
	if c.VaultURL != "" {
		return c.VaultURL
	}
	return os.Getenv("VAULT_ADDR")
}

// MinVaultPKITTL is the shortest vault-pki-ttl accepted: twice the minute
// the signer needs left on a certificate to sign and timestamp with it.
const MinVaultPKITTL = 2 * time.Minute

// VaultTransitScheme is the kms-ref scheme of the Vault Transit signer.
const VaultTransitScheme = "hashivault://"
