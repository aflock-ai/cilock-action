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

package platform

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"

	"github.com/aflock-ai/cilock-action/internal/config"
)

// GitHub default values matching the action.yml spec.
const (
	DefaultPlatformURL        = "https://platform.testifysec.com"
	DefaultAttestations       = "environment git github"
	DefaultHashes             = "sha256"
	DefaultFulcioOIDCClientID = "sigstore"
	DefaultFulcioOIDCIssuer   = "https://token.actions.githubusercontent.com"
	DefaultProductIncludeGlob = "*"
)

// Default service URLs derived from DefaultPlatformURL (for test assertions).
// Default service URLs derived from DefaultPlatformURL.
// Fulcio REST is at /api/v2/ on the platform (getCertHTTP appends /api/v2/signingCert).
// TSA is at /api/v1/timestamp on the platform.
// Archivista is at /archivista on the platform.
var (
	DefaultArchivistaServer = DefaultPlatformURL + "/archivista"
	DefaultFulcioURL        = DefaultPlatformURL
	DefaultTimestampServer  = DefaultPlatformURL + "/api/v1/timestamp"
)

// derivePlatformURL reads the platform-url input and derives service URLs.
func derivePlatformURL() (archivista, fulcio, tsa string) {
	platformURL := ghInputDefault("PLATFORM_URL", DefaultPlatformURL)
	platformURL = strings.TrimRight(platformURL, "/")
	return platformURL + "/archivista",
		platformURL, // Fulcio REST at /api/v2/ is on the platform root
		platformURL + "/api/v1/timestamp"
}

// ParseGitHub populates a Config from GitHub Actions INPUT_* environment variables.
func ParseGitHub() (*config.Config, error) {
	c := &config.Config{
		// Core
		Command:   ghInput("COMMAND"),
		Argv:      parseArgvLines(ghInput("ARGV")),
		ActionRef: ghInput("ACTION_REF"),
		Step:      ghInput("STEP"),

		InheritCIOIDCCredentials: ghInputBool("INHERIT_CI_OIDC_CREDENTIALS"),

		// Binary
		Version:         ghInput("VERSION"),
		CilockBinaryURL: ghInput("CILOCK_BINARY_URL"),

		// Attestation
		OutFile:              ghInput("OUTFILE"),
		WorkingDir:           ghInput("WORKINGDIR"),
		GitAllowSubdirectory: ghInputBool("GIT_ALLOW_SUBDIRECTORY"),
		Trace:                ghInputBool("TRACE"),

		// Archivista (derived from platform-url unless explicitly overridden)
		EnableArchivista: ghInputBoolDefault("ENABLE_ARCHIVISTA", true),

		// Sigstore
		EnableSigstore:     ghInputBoolDefault("ENABLE_SIGSTORE", true),
		FulcioOIDCClientID: ghInputDefault("FULCIO_OIDC_CLIENT_ID", DefaultFulcioOIDCClientID),
		FulcioOIDCIssuer:   ghInputDefault("FULCIO_OIDC_ISSUER", DefaultFulcioOIDCIssuer),
		FulcioToken:        ghInput("FULCIO_TOKEN"),
		FulcioUseHTTP:      ghInputBool("FULCIO_USE_HTTP"),

		// File signer
		KeyPath:         ghInput("KEY"),
		CertificatePath: ghInput("CERTIFICATE"),

		// KMS signer (AWS KMS or Vault Transit)
		KMSRef:           ghInput("KMS_REF"),
		KMSAWSProfile:    ghInput("KMS_AWS_PROFILE"),
		VaultURL:         ghInput("VAULT_URL"),
		VaultTransitPath: ghInput("VAULT_TRANSIT_PATH"),

		// Vault PKI signer
		VaultPKIRole:       ghInput("VAULT_PKI_ROLE"),
		VaultPKIPath:       ghInput("VAULT_PKI_PATH"),
		VaultPKICommonName: ghInput("VAULT_PKI_COMMON_NAME"),
		VaultPKIAltNames:   splitAttestations(ghInput("VAULT_PKI_ALT_NAMES")),
		VaultNamespace:     ghInput("VAULT_NAMESPACE"),

		// Environment filtering
		EnvFilterSensitiveVars: ghInputBool("ENV_FILTER_SENSITIVE_VARS"),

		// Product/Material
		ProductIncludeGlob: ghInputDefault("PRODUCT_INCLUDE_GLOB", DefaultProductIncludeGlob),
		ProductExcludeGlob: ghInput("PRODUCT_EXCLUDE_GLOB"),
	}

	// An explicitly empty platform-url is not "use the default". A workflow
	// that passes `platform-url: ${{ vars.X }}` with X unset hands the Action
	// "", and the default would send signing, timestamping and upload to the
	// hosted platform the operator meant to replace (#12367). An omitted
	// input never reaches here empty: the runner fills in action.yml's default.
	if ghInputSetEmpty("PLATFORM_URL") {
		return nil, fmt.Errorf("platform-url is set but empty (an unset variable?); refusing to default to %s. "+
			"Set it to your platform's URL, or remove the input to use the hosted platform deliberately", DefaultPlatformURL)
	}
	// The same holds for the two switches that default to on: an empty value
	// meant true, so an unset variable meant to say "off" uploaded or signed.
	for _, name := range []string{"ENABLE_ARCHIVISTA", "ENABLE_SIGSTORE"} {
		if ghInputSetEmpty(name) {
			return nil, fmt.Errorf("%s is set but empty (an unset variable?); refusing to default to true. "+
				"Set it to true or false", strings.ToLower(strings.ReplaceAll(name, "_", "-")))
		}
	}

	// Derive service URLs from platform-url (archivista, fulcio, tsa)
	defaultArchivista, defaultFulcio, defaultTSA := derivePlatformURL()
	c.ArchivistaServer = ghInputDefault("ARCHIVISTA_SERVER", defaultArchivista)
	c.FulcioURL = ghInputDefault("FULCIO_URL", defaultFulcio)

	// Platform binding: the platform URL (source for the login audience), an
	// optional product selector, and the fail-closed opt-out.
	c.PlatformURL = strings.TrimRight(ghInputDefault("PLATFORM_URL", DefaultPlatformURL), "/")
	c.Product = ghInput("PRODUCT")
	// `platform-binding: skip` opts out of the fail-closed product-binding gate.
	c.PlatformBindingSkip = strings.EqualFold(ghInput("PLATFORM_BINDING"), "skip")

	// Attestations — separated by spaces or commas. The CLI's flag takes a
	// comma list, and docs copied from it into the Action failed with
	// `unknown attestor "environment,git"` (#12367).
	attestStr := ghInputDefault("ATTESTATIONS", DefaultAttestations)
	if attestStr != "" {
		c.Attestations = splitAttestations(attestStr)
	}

	// Hashes — space-separated
	hashStr := ghInputDefault("HASHES", DefaultHashes)
	if hashStr != "" {
		c.Hashes = strings.Fields(hashStr)
	}

	// Subjects — one per line. Subject names may contain colons and other
	// whitespace-adjacent characters (e.g. "aws:account:123"), so we split
	// on newlines rather than fields.
	if v := ghInput("SUBJECTS"); v != "" {
		for _, line := range strings.Split(v, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			c.Subjects = append(c.Subjects, line)
		}
	}

	// Timestamp servers — space-separated
	tsStr := ghInputDefault("TIMESTAMP_SERVERS", defaultTSA)
	if tsStr != "" {
		c.TimestampServers = strings.Fields(tsStr)
	}

	// timestamp-allow-http loosens a security default, so only true or false:
	// a typo must not read as off and surface later as "must use HTTPS".
	allowHTTP, err := strictBool("timestamp-allow-http", ghInput("TIMESTAMP_ALLOW_HTTP"))
	if err != nil {
		return nil, err
	}
	c.TimestampAllowHTTP = allowHTTP

	if c.VaultPKITTL, err = parseVaultPKITTL("vault-pki-ttl", ghInput("VAULT_PKI_TTL")); err != nil {
		return nil, err
	}

	// Intermediates — comma-separated
	if v := ghInput("INTERMEDIATES"); v != "" {
		c.IntermediatePaths = strings.Split(v, ",")
	}

	// cilock-args: the Action runs CI/lock in process and applies none of
	// them, so a flag here was silently dropped (#12367). Refuse instead.
	if v := ghInput("CILOCK_ARGS"); v != "" {
		return nil, unsupportedCilockArgs("cilock-args", v)
	}

	// The Vault token is read from VAULT_TOKEN, never taken as an input.
	if ghInput("VAULT_TOKEN") != "" {
		return nil, vaultTokenInput("vault-token")
	}

	// Inputs action.yml declares that nothing applies: the Action links no
	// GCP KMS provider, no SBOM/SLSA export and no rookery-builder. Refused,
	// as cilock-args is, so a workflow that asked for one is not handed a
	// different signature without a word.
	for _, in := range []string{"KMS_GCP_CREDENTIALS_FILE",
		"BUILDER_MANIFEST", "BUILDER_PRESET"} {
		if ghInput(in) != "" {
			return nil, unappliedInput(strings.ToLower(strings.ReplaceAll(in, "_", "-")))
		}
	}
	// The exports default to "false" in action.yml; only a request is refused.
	for _, in := range []string{"ATTESTOR_SBOM_EXPORT", "ATTESTOR_SLSA_EXPORT"} {
		if ghInputBool(in) {
			return nil, unappliedInput(strings.ToLower(strings.ReplaceAll(in, "_", "-")))
		}
	}

	// env-add-sensitive-key — comma-separated
	if v := ghInput("ENV_ADD_SENSITIVE_KEY"); v != "" {
		c.EnvAddSensitiveKey = strings.Split(v, ",")
	}

	// Archivista auth: auto-detect OIDC when running in GitHub Actions.
	// Same pattern as Fulcio — if the OIDC token endpoint is available, use it.
	// No configuration required from the customer. Override with ARCHIVISTA_OIDC=false to disable.
	oidcAvailable := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL") != ""
	c.ArchivistaOIDC = ghInputBoolDefault("ARCHIVISTA_OIDC", oidcAvailable)
	// Default audience = archivista server URL (which may have been overridden by INPUT_ARCHIVISTA_SERVER)
	c.ArchivistaAudience = ghInputDefault("ARCHIVISTA_AUDIENCE", c.ArchivistaServer)

	// Fall back to static API key if OIDC is not available or disabled
	if apiKey := os.Getenv("TESTIFYSEC_API_KEY"); apiKey != "" && !c.ArchivistaOIDC {
		c.ArchivistaHeaders = append(c.ArchivistaHeaders, fmt.Sprintf("Authorization: Bearer %s", apiKey))
	}

	// Action inputs — JSON or YAML map
	if v := ghInput("ACTION_INPUTS"); v != "" {
		m, err := parseActionInputs(v)
		if err != nil {
			return nil, fmt.Errorf("failed to parse action-inputs: %w", err)
		}
		c.ActionInputs = m
	}

	// Action env — KEY=VALUE per line
	if v := ghInput("ACTION_ENV"); v != "" {
		c.ActionEnv = parseKeyValueLines(v)
	}

	mode, err := parseScriptCapture(ghInputDefault("SCRIPT_CAPTURE", DefaultScriptCapture))
	if err != nil {
		return nil, err
	}
	c.ScriptCapture = mode

	return c, nil
}

// DefaultScriptCapture is the action's script-capture default. It differs from
// the cilock CLI's (identity) on purpose: see
// docs/design/cilock-action-script-capture.md.
const DefaultScriptCapture = "content"

// parseScriptCapture parses the script-capture input with commandrun's own
// parser, so a typo fails the step instead of silently meaning identity.
func parseScriptCapture(v string) (commandrun.ScriptCaptureMode, error) {
	mode, err := commandrun.ParseScriptCaptureMode(v)
	if err != nil {
		return "", fmt.Errorf("invalid script-capture input: %w", err)
	}
	return mode, nil
}

// ghInputLookup is the Action's one presence-aware read of an input. GitHub
// Actions sets INPUT_<NAME> with the name uppercased and its hyphens kept, so
// "action-ref" arrives as INPUT_ACTION-REF. Both the underscore and the hyphen
// spelling are read. value is the first non-empty one (trimmed). present says
// whether either spelling exists at all, even empty, which is how an explicitly
// empty input is told apart from an omitted one.
func ghInputLookup(name string) (value string, present bool) {
	keys := []string{"INPUT_" + name}
	if hyphenated := strings.ReplaceAll(name, "_", "-"); hyphenated != name {
		keys = append(keys, "INPUT_"+hyphenated)
	}
	for _, key := range keys {
		v, ok := os.LookupEnv(key)
		present = present || ok
		if v = strings.TrimSpace(v); v != "" {
			return v, true
		}
	}
	return "", present
}

// ghInput reads a GitHub Actions input from INPUT_<NAME>.
func ghInput(name string) string {
	v, _ := ghInputLookup(name)
	return v
}

// ghInputSetEmpty reports whether the input was given but every spelling of it
// is empty after trimming.
func ghInputSetEmpty(name string) bool {
	v, present := ghInputLookup(name)
	return present && v == ""
}

// splitAttestations splits an attestor list on commas and any whitespace,
// CRLF included, as strings.Fields did before commas were accepted.
func splitAttestations(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// unsupportedCilockArgs is the refusal for raw CI/lock flags the Action would
// otherwise drop without a word. It does not repeat the value: raw arguments
// can carry credentials, and a step log is no place for them.
func unsupportedCilockArgs(input, _ string) error {
	return fmt.Errorf("%s is not supported: the Action runs CI/lock in process and does not apply raw flags, "+
		"so its value would be ignored. Use the matching Action input (for example product-include-glob or trace), "+
		"or run the cilock CLI for flags the Action does not expose", input)
}

// parseVaultPKITTL reads the PKI certificate lifetime as a Go duration
// ("10m"). Empty means the role's ttl. A value that does not parse, a bare
// number, or one that is not positive is refused: read as "use the role's
// ttl", it would hand the run a certificate of a lifetime nobody asked for.
func parseVaultPKITTL(input, v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a duration such as 10m: %w", input, v, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s: %q must be positive", input, v)
	}
	return d, nil
}

// unappliedInput is the refusal for an input the Action accepts but has
// nothing to apply it with. Like unsupportedCilockArgs it never repeats the
// value, which for a vault-token is a credential.
func unappliedInput(input string) error {
	return fmt.Errorf("%s is not supported: the Action signs with Fulcio, a key file, an AWS KMS or Vault Transit kms-ref, or a Vault PKI role only and has "+
		"no GCP KMS, SBOM/SLSA export or rookery-builder support, so its value would be ignored. "+
		"Use the cilock CLI with a binary built for that signer or export", input)
}

// vaultTokenInput is the refusal for a Vault token passed as an input. The
// signer reads VAULT_TOKEN from the environment, where hashicorp/vault-action
// exports it after its login; an input would put the credential in the
// workflow file. Like unappliedInput it never repeats the value.
func vaultTokenInput(input string) error {
	return fmt.Errorf("%s is not supported: the Vault signers read their token from the VAULT_TOKEN "+
		"environment variable, never from an input. Log in to Vault before this step (on GitHub, hashicorp/vault-action "+
		"with method jwt and exportToken: true) and remove %s", input, input)
}

// ghInputDefault reads a GitHub Actions input with a default value.
func ghInputDefault(name, defaultVal string) string {
	if v := ghInput(name); v != "" {
		return v
	}
	return defaultVal
}

// ghInputBool reads a GitHub Actions input as a boolean (true/false string).
func ghInputBool(name string) bool {
	return strings.EqualFold(ghInput(name), "true")
}

// strictBool parses an opt-in switch: "" is false, true or false in any case,
// anything else is refused with the input's name.
func strictBool(name, v string) (bool, error) {
	switch {
	case v == "", strings.EqualFold(v, "false"):
		return false, nil
	case strings.EqualFold(v, "true"):
		return true, nil
	}
	return false, fmt.Errorf("%s must be true or false, got %q", name, v)
}

// ghInputBoolDefault reads a GitHub Actions input as a boolean with a default.
func ghInputBoolDefault(name string, defaultVal bool) bool {
	v := ghInput(name)
	if v == "" {
		return defaultVal
	}
	return strings.EqualFold(v, "true")
}

// parseActionInputs parses a JSON map of action inputs.
func parseActionInputs(s string) (map[string]string, error) {
	m := make(map[string]string)
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil, err
	}
	return m, nil
}

// parseArgvLines reads one argument per line, the shape of a YAML block
// scalar. Surrounding whitespace and a trailing CR are dropped and blank lines
// skipped, so an argument cannot be empty or begin or end with a space; inner
// spaces are kept.
func parseArgvLines(s string) []string {
	var argv []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			argv = append(argv, line)
		}
	}
	return argv
}

// parseKeyValueLines parses KEY=VALUE pairs separated by newlines.
func parseKeyValueLines(s string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			m[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return m
}
