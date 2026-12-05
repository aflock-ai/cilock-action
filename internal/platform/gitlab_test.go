package platform

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clearAllGitLabInputs ensures no CILOCK_* vars leak between tests.
func clearAllGitLabInputs(t *testing.T) {
	t.Helper()
	inputs := []string{
		"CILOCK_COMMAND", "CILOCK_ARGV", "CILOCK_ACTION_REF", "CILOCK_STEP",
		"CILOCK_OUTFILE", "CILOCK_WORKINGDIR", "CILOCK_TRACE",
		"CILOCK_ATTESTATIONS", "CILOCK_HASHES", "CILOCK_SUBJECTS",
		"CILOCK_PLATFORM_URL", "CILOCK_ENABLE_ARCHIVISTA", "CILOCK_ARCHIVISTA_SERVER",
		"CILOCK_ENABLE_SIGSTORE", "CILOCK_FULCIO_URL",
		"CILOCK_FULCIO_OIDC_CLIENT_ID", "CILOCK_FULCIO_OIDC_ISSUER",
		"CILOCK_FULCIO_TOKEN",
		"CILOCK_KEY", "CILOCK_CERTIFICATE", "CILOCK_INTERMEDIATES",
		"CILOCK_KMS_REF", "CILOCK_KMS_AWS_PROFILE", "CILOCK_KMS_GCP_CREDENTIALS_FILE",
		"CILOCK_VAULT_URL", "CILOCK_VAULT_TOKEN", "CILOCK_VAULT_TRANSIT_PATH",
		"CILOCK_VAULT_PKI_ROLE", "CILOCK_VAULT_PKI_PATH", "CILOCK_VAULT_PKI_COMMON_NAME",
		"CILOCK_VAULT_PKI_ALT_NAMES", "CILOCK_VAULT_PKI_TTL", "CILOCK_VAULT_NAMESPACE",
		"CILOCK_TIMESTAMP_SERVERS",
		"CILOCK_ENV_FILTER_SENSITIVE_VARS", "CILOCK_ENV_ADD_SENSITIVE_KEY",
		"CILOCK_ARGS",
		"CILOCK_PRODUCT_INCLUDE_GLOB", "CILOCK_PRODUCT_EXCLUDE_GLOB",
		"TESTIFYSEC_API_KEY",
	}
	// Absent, not empty: an explicitly empty variable is refused for some
	// inputs (#12367).
	for _, key := range inputs {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
}

func TestParseGitLab_MinimalCommand(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_COMMAND", "go test ./...")
	t.Setenv("CILOCK_STEP", "test")

	cfg, err := ParseGitLab()
	require.NoError(t, err)

	assert.Equal(t, "go test ./...", cfg.Command)
	assert.Equal(t, "", cfg.ActionRef)
	assert.Equal(t, "test", cfg.Step)
}

func TestParseGitLab_Defaults(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")

	cfg, err := ParseGitLab()
	require.NoError(t, err)

	assert.Equal(t, DefaultArchivistaServer, cfg.ArchivistaServer)
	assert.Equal(t, DefaultFulcioURL, cfg.FulcioURL)
	assert.Equal(t, DefaultProductIncludeGlob, cfg.ProductIncludeGlob)
	assert.True(t, cfg.EnableArchivista, "archivista should default to true")

	// Default attestations for GitLab include "gitlab" not "github"
	assert.Equal(t, []string{"environment", "git", "gitlab"}, cfg.Attestations)

	// Default hashes
	assert.Equal(t, []string{"sha256"}, cfg.Hashes)

	// Default timestamp servers
	assert.Equal(t, []string{DefaultTimestampServer}, cfg.TimestampServers)
}

func TestParseGitLab_SigstoreDefaultsFalse(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")

	cfg, err := ParseGitLab()
	require.NoError(t, err)

	// GitLab doesn't have native OIDC for sigstore, so defaults to false
	assert.False(t, cfg.EnableSigstore, "sigstore should default to false on GitLab")
}

// CILOCK_ARGV parses exactly like INPUT_ARGV (parity with TestParseGitHub_Argv).
func TestParseGitLab_Argv(t *testing.T) {
	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_STEP", "push")
	t.Setenv("CILOCK_ARGV", "crane\n  copy \n\nsrc:1\r\ndst:1\n")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, []string{"crane", "copy", "src:1", "dst:1"}, cfg.Argv)
	assert.Empty(t, cfg.Command)
}

func TestParseGitLab_Subjects(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")
	// Newline-separated, with blank lines to ensure trimming. Parity with
	// TestParseGitHub_Subjects — CILOCK_SUBJECTS must behave identically.
	t.Setenv("CILOCK_SUBJECTS",
		"product:62ee1b9d-aaaa-bbbb-cccc-dddddddddddd\n"+
			"\n"+
			"aws:account:123456789012\n"+
			"binary=sha256:deadbeef\n")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, []string{
		"product:62ee1b9d-aaaa-bbbb-cccc-dddddddddddd",
		"aws:account:123456789012",
		"binary=sha256:deadbeef",
	}, cfg.Subjects)
}

func TestParseGitLab_Subjects_Empty(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Empty(t, cfg.Subjects, "subjects must default to empty when CILOCK_SUBJECTS is unset")
}

func TestParseGitLab_CustomAttestations(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")
	t.Setenv("CILOCK_ATTESTATIONS", "environment git slsa")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, []string{"environment", "git", "slsa"}, cfg.Attestations)
}

func TestParseGitLab_BooleanParsing(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")
	t.Setenv("CILOCK_TRACE", "true")
	t.Setenv("CILOCK_ENV_FILTER_SENSITIVE_VARS", "TRUE")
	t.Setenv("CILOCK_ENABLE_SIGSTORE", "True")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.True(t, cfg.Trace)
	assert.True(t, cfg.EnvFilterSensitiveVars)
	assert.True(t, cfg.EnableSigstore, "case-insensitive 'True' should enable sigstore")
}

func TestParseGitLab_Intermediates(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")
	t.Setenv("CILOCK_INTERMEDIATES", "cert1.pem,cert2.pem,cert3.pem")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, []string{"cert1.pem", "cert2.pem", "cert3.pem"}, cfg.IntermediatePaths)
}

func TestParseGitLab_SensitiveKeys(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")
	t.Setenv("CILOCK_ENV_ADD_SENSITIVE_KEY", "AWS_SECRET,GITHUB_TOKEN")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, []string{"AWS_SECRET", "GITHUB_TOKEN"}, cfg.EnvAddSensitiveKey)
}

func TestParseGitLab_APIKeyInjection(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")
	t.Setenv("TESTIFYSEC_API_KEY", "my-secret-key")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	require.Len(t, cfg.ArchivistaHeaders, 1)
	assert.Equal(t, "Authorization: Token my-secret-key", cfg.ArchivistaHeaders[0])
}

func TestParseGitLab_AllSignerFields(t *testing.T) {
	clearAllGitLabInputs(t)

	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_COMMAND", "echo hi")
	t.Setenv("CILOCK_KEY", "/path/to/key.pem")
	t.Setenv("CILOCK_CERTIFICATE", "/path/to/cert.pem")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, "/path/to/key.pem", cfg.KeyPath)
	assert.Equal(t, "/path/to/cert.pem", cfg.CertificatePath)
}

// The GitLab half of TestParseGitHub_KMSInputsReachTheConfig.
func TestParseGitLab_KMSInputsReachTheConfig(t *testing.T) {
	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_STEP", "build")
	t.Setenv("CILOCK_COMMAND", "make")
	t.Setenv("CILOCK_KMS_REF", "awskms:///alias/release-signing")
	t.Setenv("CILOCK_KMS_AWS_PROFILE", "ci")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, "awskms:///alias/release-signing", cfg.KMSRef)
	assert.Equal(t, "ci", cfg.KMSAWSProfile)
}

// The GitLab half of TestParseGitHub_VaultTransitInputsReachTheConfig.
func TestParseGitLab_VaultTransitInputsReachTheConfig(t *testing.T) {
	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_STEP", "build")
	t.Setenv("CILOCK_COMMAND", "make")
	t.Setenv("CILOCK_KMS_REF", "hashivault://cilock-signing")
	t.Setenv("CILOCK_VAULT_URL", "https://vault.example:8200")
	t.Setenv("CILOCK_VAULT_TRANSIT_PATH", "ci/transit")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, "hashivault://cilock-signing", cfg.KMSRef)
	assert.Equal(t, "https://vault.example:8200", cfg.VaultURL)
	assert.Equal(t, "ci/transit", cfg.VaultTransitPath)
}

// The GitLab half of TestParseGitHub_VaultTokenInputIsRefused: the token
// comes from VAULT_TOKEN, never from a CILOCK_ variable.
func TestParseGitLab_VaultTokenVariableIsRefused(t *testing.T) {
	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_STEP", "build")
	t.Setenv("CILOCK_COMMAND", "make")
	t.Setenv("CILOCK_KMS_REF", "hashivault://cilock-signing")
	t.Setenv("CILOCK_VAULT_TOKEN", "hvs.SECRET-TOKEN-VALUE")

	cfg, err := ParseGitLab()
	require.Error(t, err)
	assert.Nil(t, cfg)
	assert.Contains(t, err.Error(), "CILOCK_VAULT_TOKEN is not supported")
	assert.Contains(t, err.Error(), "VAULT_TOKEN")
	assert.NotContains(t, err.Error(), "SECRET-TOKEN-VALUE")
}

// The GitLab half of TestParseGitHub_UnappliedInputsAreRefusedNotDropped:
// the template's GCP KMS variables reach no signer.
func TestParseGitLab_UnappliedSignerInputsAreRefusedNotDropped(t *testing.T) {
	for _, tc := range []struct{ env, value string }{
		{"CILOCK_KMS_GCP_CREDENTIALS_FILE", "/SECRET/creds.json"},
	} {
		t.Run(tc.env, func(t *testing.T) {
			clearAllGitLabInputs(t)
			t.Setenv("CILOCK_STEP", "test")
			t.Setenv("CILOCK_COMMAND", "echo hi")
			t.Setenv(tc.env, tc.value)

			cfg, err := ParseGitLab()
			require.Error(t, err)
			assert.Nil(t, cfg)
			assert.Contains(t, err.Error(), tc.env+" is not supported")
			assert.NotContains(t, err.Error(), tc.value)
		})
	}
}

// #12367, the GitLab half: CILOCK_ARGS is refused rather than dropped, and the
// attestor list splits on commas as well as spaces.
func TestParseGitLab_ArgsRefusedAndCommaAttestations(t *testing.T) {
	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_COMMAND", "go test ./...")
	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_ARGS", "--trace")
	cfg, err := ParseGitLab()
	require.Error(t, err)
	assert.Nil(t, cfg)
	assert.Contains(t, err.Error(), "CILOCK_ARGS is not supported")

	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_COMMAND", "go test ./...")
	t.Setenv("CILOCK_STEP", "test")
	t.Setenv("CILOCK_ATTESTATIONS", "environment,git gitlab")
	cfg, err = ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, []string{"environment", "git", "gitlab"}, cfg.Attestations)
}

// #12367, the GitLab half: `CILOCK_PLATFORM_URL: $X` with X unset expands to
// "", which meant the hosted platform, and an empty CILOCK_ENABLE_ARCHIVISTA
// meant true. Neither is an opt-out, so both are refused.
func TestParseGitLab_EmptyPlatformURLAndArchivistaAreRefused(t *testing.T) {
	for _, key := range []string{"CILOCK_PLATFORM_URL", "CILOCK_ENABLE_ARCHIVISTA"} {
		t.Run(key, func(t *testing.T) {
			clearAllGitLabInputs(t)
			t.Setenv("CILOCK_COMMAND", "go test ./...")
			t.Setenv("CILOCK_STEP", "test")
			t.Setenv(key, "  ")
			cfg, err := ParseGitLab()
			require.Error(t, err)
			assert.Nil(t, cfg)
			assert.Contains(t, err.Error(), key+" is set but empty")
		})
	}

	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_COMMAND", "go test ./...")
	t.Setenv("CILOCK_STEP", "test")
	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, DefaultPlatformURL, cfg.PlatformURL, "an absent variable keeps the default")
	assert.True(t, cfg.EnableArchivista, "an absent variable keeps the default")
}

// TestParseGitLab_PlatformURLDerivesEndpoints (#13099): a job that names only
// CILOCK_PLATFORM_URL uploads to, timestamps against and signs with that
// platform, never the hosted default.
func TestParseGitLab_PlatformURLDerivesEndpoints(t *testing.T) {
	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_STEP", "build")
	t.Setenv("CILOCK_COMMAND", "make")
	t.Setenv("CILOCK_PLATFORM_URL", "https://testifysec.corp.example/")

	cfg, err := ParseGitLab()
	require.NoError(t, err)

	assert.Equal(t, "https://testifysec.corp.example", cfg.PlatformURL)
	assert.Equal(t, "https://testifysec.corp.example/archivista", cfg.ArchivistaServer)
	assert.Equal(t, []string{"https://testifysec.corp.example/api/v1/timestamp"}, cfg.TimestampServers)
	assert.Equal(t, "https://testifysec.corp.example", cfg.FulcioURL)
}
