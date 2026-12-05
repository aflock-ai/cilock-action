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
	"fmt"
	"os"
	"strings"

	"github.com/aflock-ai/cilock-action/internal/config"
)

// ParseGitLab populates a Config from GitLab CI CILOCK_* environment variables.
func ParseGitLab() (*config.Config, error) {
	c := &config.Config{
		// Core
		Command:   glEnv("COMMAND"),
		Argv:      parseArgvLines(glEnv("ARGV")),
		ActionRef: glEnv("ACTION_REF"),
		Step:      glEnv("STEP"),

		InheritCIOIDCCredentials: glEnvBool("INHERIT_CI_OIDC_CREDENTIALS"),

		// Attestation
		OutFile:              glEnv("OUTFILE"),
		WorkingDir:           glEnv("WORKINGDIR"),
		GitAllowSubdirectory: glEnvBool("GIT_ALLOW_SUBDIRECTORY"),
		Trace:                glEnvBool("TRACE"),

		// Archivista (derived from platform-url)
		EnableArchivista: glEnvBoolDefault("ENABLE_ARCHIVISTA", true),

		// Sigstore
		EnableSigstore:     glEnvBoolDefault("ENABLE_SIGSTORE", false), // GitLab doesn't have native OIDC for sigstore by default
		FulcioOIDCClientID: glEnvDefault("FULCIO_OIDC_CLIENT_ID", DefaultFulcioOIDCClientID),
		FulcioOIDCIssuer:   glEnv("FULCIO_OIDC_ISSUER"),
		FulcioToken:        glEnv("FULCIO_TOKEN"),

		// File signer
		KeyPath:         glEnv("KEY"),
		CertificatePath: glEnv("CERTIFICATE"),

		// KMS signer (AWS KMS or Vault Transit)
		KMSRef:           glEnv("KMS_REF"),
		KMSAWSProfile:    glEnv("KMS_AWS_PROFILE"),
		VaultURL:         glEnv("VAULT_URL"),
		VaultTransitPath: glEnv("VAULT_TRANSIT_PATH"),

		// Vault PKI signer
		VaultPKIRole:       glEnv("VAULT_PKI_ROLE"),
		VaultPKIPath:       glEnv("VAULT_PKI_PATH"),
		VaultPKICommonName: glEnv("VAULT_PKI_COMMON_NAME"),
		VaultPKIAltNames:   splitAttestations(glEnv("VAULT_PKI_ALT_NAMES")),
		VaultNamespace:     glEnv("VAULT_NAMESPACE"),

		// Environment filtering
		EnvFilterSensitiveVars: glEnvBool("ENV_FILTER_SENSITIVE_VARS"),

		// Product/Material
		ProductIncludeGlob: glEnvDefault("PRODUCT_INCLUDE_GLOB", DefaultProductIncludeGlob),
		ProductExcludeGlob: glEnv("PRODUCT_EXCLUDE_GLOB"),
	}

	// `CILOCK_PLATFORM_URL: $X` with X unset expands to "". That is not an
	// opt-out: the default sent signing, timestamping and upload to the hosted
	// platform, and an empty CILOCK_ENABLE_ARCHIVISTA meant true (#12367).
	for _, name := range []string{"PLATFORM_URL", "ENABLE_ARCHIVISTA"} {
		if v, ok := os.LookupEnv("CILOCK_" + name); ok && strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("CILOCK_%s is set but empty (an unset variable?); refusing to use its default. "+
				"Set a value, or remove the variable to take the default deliberately", name)
		}
	}

	// Derive service URLs from platform-url
	glPlatformURL := glEnvDefault("PLATFORM_URL", DefaultPlatformURL)
	glPlatformURL = strings.TrimRight(glPlatformURL, "/")
	c.ArchivistaServer = glEnvDefault("ARCHIVISTA_SERVER", glPlatformURL+"/archivista")
	c.FulcioURL = glEnvDefault("FULCIO_URL", glPlatformURL)

	// Platform binding: platform URL + optional product selector + opt-out.
	c.PlatformURL = glPlatformURL
	c.Product = glEnv("PRODUCT")
	c.PlatformBindingSkip = strings.EqualFold(glEnv("PLATFORM_BINDING"), "skip")

	// Attestations
	attestStr := glEnvDefault("ATTESTATIONS", "environment git gitlab")
	if attestStr != "" {
		c.Attestations = splitAttestations(attestStr)
	}

	// Hashes
	hashStr := glEnvDefault("HASHES", DefaultHashes)
	if hashStr != "" {
		c.Hashes = strings.Fields(hashStr)
	}

	// Subjects — one per line. Subject names may contain colons (e.g.
	// "product:<uuid>") so we can't just split on fields.
	if v := glEnv("SUBJECTS"); v != "" {
		for _, line := range strings.Split(v, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			c.Subjects = append(c.Subjects, line)
		}
	}

	// Timestamp servers
	tsStr := glEnvDefault("TIMESTAMP_SERVERS", glPlatformURL+"/api/v1/timestamp")
	if tsStr != "" {
		c.TimestampServers = strings.Fields(tsStr)
	}

	allowHTTP, err := strictBool("CILOCK_TIMESTAMP_ALLOW_HTTP", glEnv("TIMESTAMP_ALLOW_HTTP"))
	if err != nil {
		return nil, err
	}
	c.TimestampAllowHTTP = allowHTTP

	if c.VaultPKITTL, err = parseVaultPKITTL("CILOCK_VAULT_PKI_TTL", glEnv("VAULT_PKI_TTL")); err != nil {
		return nil, err
	}

	// Intermediates
	if v := glEnv("INTERMEDIATES"); v != "" {
		c.IntermediatePaths = strings.Split(v, ",")
	}

	// Additional args: applied by nothing, so refused rather than dropped (#12367).
	if v := glEnv("ARGS"); v != "" {
		return nil, unsupportedCilockArgs("CILOCK_ARGS", v)
	}

	// The Vault token comes from VAULT_TOKEN, and GCP KMS reaches no signer
	// here either (see ParseGitHub).
	if glEnv("VAULT_TOKEN") != "" {
		return nil, vaultTokenInput("CILOCK_VAULT_TOKEN")
	}
	for _, in := range []string{"KMS_GCP_CREDENTIALS_FILE"} {
		if glEnv(in) != "" {
			return nil, unappliedInput("CILOCK_" + in)
		}
	}

	// Sensitive keys
	if v := glEnv("ENV_ADD_SENSITIVE_KEY"); v != "" {
		c.EnvAddSensitiveKey = strings.Split(v, ",")
	}

	// API key auto-injection
	if apiKey := os.Getenv("TESTIFYSEC_API_KEY"); apiKey != "" {
		c.ArchivistaHeaders = append(c.ArchivistaHeaders, fmt.Sprintf("Authorization: Token %s", apiKey))
	}

	mode, err := parseScriptCapture(glEnvDefault("SCRIPT_CAPTURE", DefaultScriptCapture))
	if err != nil {
		return nil, err
	}
	c.ScriptCapture = mode

	return c, nil
}

func glEnv(name string) string {
	return strings.TrimSpace(os.Getenv("CILOCK_" + name))
}

func glEnvDefault(name, defaultVal string) string {
	if v := glEnv(name); v != "" {
		return v
	}
	return defaultVal
}

func glEnvBool(name string) bool {
	return strings.EqualFold(glEnv(name), "true")
}

func glEnvBoolDefault(name string, defaultVal bool) bool {
	v := glEnv(name)
	if v == "" {
		return defaultVal
	}
	return strings.EqualFold(v, "true")
}
