package platform

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/cilock-action/internal/config"
)

// clearAllGitHubInputs ensures no INPUT_* vars leak between tests.
func clearAllGitHubInputs(t *testing.T) {
	t.Helper()
	inputs := []string{
		"INPUT_COMMAND", "INPUT_ARGV", "INPUT_ACTION_REF", "INPUT_STEP",
		"INPUT_VERSION", "INPUT_CILOCK_BINARY_URL",
		"INPUT_OUTFILE", "INPUT_WORKINGDIR", "INPUT_TRACE",
		"INPUT_ATTESTATIONS", "INPUT_HASHES", "INPUT_SUBJECTS",
		"INPUT_ENABLE_ARCHIVISTA", "INPUT_ARCHIVISTA_SERVER",
		"INPUT_ENABLE_SIGSTORE", "INPUT_FULCIO_URL",
		"INPUT_FULCIO_OIDC_CLIENT_ID", "INPUT_FULCIO_OIDC_ISSUER",
		"INPUT_KEY", "INPUT_CERTIFICATE", "INPUT_INTERMEDIATES",
		"INPUT_KMS_REF", "INPUT_KMS_AWS_PROFILE", "INPUT_KMS_GCP_CREDENTIALS_FILE",
		"INPUT_VAULT_URL", "INPUT_VAULT_TOKEN", "INPUT_VAULT_TRANSIT_PATH",
		"INPUT_VAULT_PKI_ROLE", "INPUT_VAULT_PKI_PATH", "INPUT_VAULT_PKI_COMMON_NAME",
		"INPUT_VAULT_PKI_ALT_NAMES", "INPUT_VAULT_PKI_TTL", "INPUT_VAULT_NAMESPACE",
		"INPUT_TIMESTAMP_SERVERS",
		"INPUT_ENV_FILTER_SENSITIVE_VARS", "INPUT_ENV_ADD_SENSITIVE_KEY",
		"INPUT_CILOCK_ARGS",
		"INPUT_PRODUCT_INCLUDE_GLOB", "INPUT_PRODUCT_EXCLUDE_GLOB",
		"INPUT_ATTESTOR_SBOM_EXPORT", "INPUT_ATTESTOR_SLSA_EXPORT",
		"INPUT_BUILDER_MANIFEST", "INPUT_BUILDER_PRESET",
		"INPUT_ACTION_INPUTS", "INPUT_ACTION_ENV",
		"INPUT_ACTION-REF", // hyphenated variant
		"INPUT_FULCIO_TOKEN",
		"TESTIFYSEC_API_KEY",
		// Archivista OIDC defaults on when the job can mint a token, which
		// drops the API-key header (#15822's merge queue).
		"INPUT_ARCHIVISTA_OIDC", "INPUT_ARCHIVISTA-OIDC", "INPUT_ARCHIVISTA_AUDIENCE",
		"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
	}
	// Absent, not empty: an explicitly empty input is refused for some inputs
	// (#12367), and an omitted one with a default never arrives empty.
	for _, key := range inputs {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
}

// The tests run inside GitHub Actions jobs, and a job granted id-token: write
// carries ACTIONS_ID_TOKEN_REQUEST_URL and _TOKEN. ParseGitHub reads the URL to
// turn Archivista OIDC on by default, which drops the API-key header, so a test
// that expects the header failed only on such a runner (merge queue of #15822).
// clearAllGitHubInputs must leave the process as a job without those.
func TestClearAllGitHubInputsClearsTheRunnersOIDCRequest(t *testing.T) {
	for _, k := range []string{"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "INPUT_ARCHIVISTA_OIDC", "INPUT_ARCHIVISTA-OIDC", "INPUT_ARCHIVISTA_AUDIENCE"} {
		t.Setenv(k, "set-by-the-runner")
	}
	clearAllGitHubInputs(t)
	for _, k := range []string{"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "INPUT_ARCHIVISTA_OIDC", "INPUT_ARCHIVISTA-OIDC", "INPUT_ARCHIVISTA_AUDIENCE"} {
		if v, ok := os.LookupEnv(k); ok {
			t.Errorf("%s=%q survived clearAllGitHubInputs", k, v)
		}
	}
}

func TestParseGitHub_MinimalCommand(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_COMMAND", "go test ./...")
	t.Setenv("INPUT_STEP", "test")

	cfg, err := ParseGitHub()
	require.NoError(t, err)

	assert.Equal(t, "go test ./...", cfg.Command)
	assert.Equal(t, "", cfg.ActionRef)
	assert.Equal(t, "test", cfg.Step)
}

func TestParseGitHub_Defaults(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")

	cfg, err := ParseGitHub()
	require.NoError(t, err)

	// Check defaults are applied
	assert.Equal(t, DefaultArchivistaServer, cfg.ArchivistaServer)
	assert.Equal(t, DefaultFulcioURL, cfg.FulcioURL)
	assert.Equal(t, DefaultFulcioOIDCClientID, cfg.FulcioOIDCClientID)
	assert.Equal(t, DefaultFulcioOIDCIssuer, cfg.FulcioOIDCIssuer)
	assert.Equal(t, DefaultProductIncludeGlob, cfg.ProductIncludeGlob)
	assert.True(t, cfg.EnableArchivista, "archivista should default to true")
	assert.True(t, cfg.EnableSigstore, "sigstore should default to true")

	// Default attestations
	assert.Equal(t, []string{"environment", "git", "github"}, cfg.Attestations)

	// Default hashes
	assert.Equal(t, []string{"sha256"}, cfg.Hashes)

	// Default timestamp servers
	assert.Equal(t, []string{DefaultTimestampServer}, cfg.TimestampServers)
}

func TestParseGitHub_CustomAttestations(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_ATTESTATIONS", "environment git slsa")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, []string{"environment", "git", "slsa"}, cfg.Attestations)
}

func TestParseGitHub_Subjects(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	// Newline-separated, with blank lines to ensure trimming.
	t.Setenv("INPUT_SUBJECTS",
		"product:62ee1b9d-aaaa-bbbb-cccc-dddddddddddd\n"+
			"\n"+
			"aws:account:123456789012\n"+
			"binary=sha256:deadbeef\n")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, []string{
		"product:62ee1b9d-aaaa-bbbb-cccc-dddddddddddd",
		"aws:account:123456789012",
		"binary=sha256:deadbeef",
	}, cfg.Subjects)
}

// One argument per line; an argument keeps its inner spaces, and the
// indentation, CRLF endings and blank lines of a YAML block scalar are dropped.
func TestParseGitHub_Argv(t *testing.T) {
	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "push")
	t.Setenv("INPUT_ARGV", "buildah\n  push \n\n--digestfile\r\nhello world\n")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, []string{"buildah", "push", "--digestfile", "hello world"}, cfg.Argv)
	assert.Empty(t, cfg.Command)
}

// An argv of only blank lines is no argv at all, so validation reports that
// nothing was given to run rather than exec'ing an empty program name.
func TestParseGitHub_ArgvBlankIsUnset(t *testing.T) {
	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "push")
	t.Setenv("INPUT_ARGV", "  \n\r\n\t\n")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Nil(t, cfg.Argv)
	assert.ErrorIs(t, cfg.Validate(), config.ErrNoCommandOrAction)
}

func TestParseGitHub_Subjects_Empty(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Empty(t, cfg.Subjects, "subjects must default to empty when not set")
}

func TestParseGitHub_BooleanInputs(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_TRACE", "true")
	t.Setenv("INPUT_ENV_FILTER_SENSITIVE_VARS", "TRUE")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.True(t, cfg.Trace)
	assert.True(t, cfg.EnvFilterSensitiveVars)
}

func TestParseGitHub_BoolDefaultsOverride(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_ENABLE_ARCHIVISTA", "false")
	t.Setenv("INPUT_ENABLE_SIGSTORE", "false")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.False(t, cfg.EnableArchivista)
	assert.False(t, cfg.EnableSigstore)
}

func TestParseGitHub_Intermediates(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_INTERMEDIATES", "cert1.pem,cert2.pem,cert3.pem")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, []string{"cert1.pem", "cert2.pem", "cert3.pem"}, cfg.IntermediatePaths)
}

// #12367: the Action runs CI/lock in process and applies no raw flag, so
// cilock-args was parsed and silently dropped (--attestor-product-include-glob,
// --trace, --material-manifest, ...). It is refused instead, naming what would
// have been ignored.
func TestParseGitHub_CilockArgsAreRefusedNotDropped(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_CILOCK_ARGS", `--attestor-product-include-glob "bin/*" --vault-token s.SECRET`)

	cfg, err := ParseGitHub()
	require.Error(t, err)
	assert.Nil(t, cfg)
	assert.Contains(t, err.Error(), "cilock-args is not supported")
	// Raw arguments can carry credentials; the refusal never repeats them.
	assert.NotContains(t, err.Error(), "s.SECRET")
	assert.NotContains(t, err.Error(), "bin/*")
}

// An explicitly empty spelling does not mask a non-empty one: the input was
// given, with a value, under the other spelling.
func TestParseGitHub_EmptySpellingDoesNotMaskTheOther(t *testing.T) {
	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_PLATFORM_URL", "")
	t.Setenv("INPUT_PLATFORM-URL", "https://judge.example.com")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, "https://judge.example.com", cfg.PlatformURL)
}

// #12367: `platform-url: ${{ vars.X }}` with X unset reaches the Action as an
// empty input, which defaulted to the hosted platform. An empty value is
// refused; an absent one still takes the default.
func TestParseGitHub_EmptyPlatformURLIsRefused(t *testing.T) {
	for _, key := range []string{"INPUT_PLATFORM_URL", "INPUT_PLATFORM-URL"} {
		t.Run(key, func(t *testing.T) {
			clearAllGitHubInputs(t)
			t.Setenv("INPUT_STEP", "test")
			t.Setenv("INPUT_COMMAND", "echo hi")
			t.Setenv(key, "  ")

			cfg, err := ParseGitHub()
			require.Error(t, err)
			assert.Nil(t, cfg)
			assert.Contains(t, err.Error(), "platform-url is set but empty")
		})
	}

	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, DefaultPlatformURL, cfg.PlatformURL, "an absent input keeps the default")
}

// #12367: an explicitly empty enable-archivista or enable-sigstore (an unset
// `${{ vars.X }}`) meant true, so the operator's "off" became an upload or a
// keyless signing call. action.yml defaults both to "true", so an omitted
// input never arrives empty; an empty one is refused.
func TestParseGitHub_EmptyEnableInputsAreRefused(t *testing.T) {
	for _, tc := range []struct{ key, input string }{
		{"INPUT_ENABLE_ARCHIVISTA", "enable-archivista"},
		{"INPUT_ENABLE-ARCHIVISTA", "enable-archivista"},
		{"INPUT_ENABLE_SIGSTORE", "enable-sigstore"},
		{"INPUT_ENABLE-SIGSTORE", "enable-sigstore"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			clearAllGitHubInputs(t)
			t.Setenv("INPUT_STEP", "test")
			t.Setenv("INPUT_COMMAND", "echo hi")
			t.Setenv(tc.key, " ")

			cfg, err := ParseGitHub()
			require.Error(t, err)
			assert.Nil(t, cfg)
			assert.Contains(t, err.Error(), tc.input+" is set but empty")
		})
	}

	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_ENABLE-ARCHIVISTA", "false")
	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.False(t, cfg.EnableArchivista, "an explicit false still turns upload off")
	assert.True(t, cfg.EnableSigstore, "an absent input keeps the default")
}

// #12367: the CLI's --attestations takes a comma list, and `environment,git`
// copied into the Action failed as one unknown attestor.
func TestParseGitHub_AttestationsSplitOnCommasAndSpaces(t *testing.T) {
	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	// CRLF and tabs, as a YAML block scalar or a Windows-edited workflow
	// delivers them, still separate attestors as strings.Fields did.
	t.Setenv("INPUT_ATTESTATIONS", "environment,git\r\ngithub,\t sbom")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, []string{"environment", "git", "github", "sbom"}, cfg.Attestations)
}

func TestParseGitHub_EnvAddSensitiveKey(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_ENV_ADD_SENSITIVE_KEY", "AWS_SECRET,GITHUB_TOKEN")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, []string{"AWS_SECRET", "GITHUB_TOKEN"}, cfg.EnvAddSensitiveKey)
}

func TestParseGitHub_APIKeyAutoInject(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("TESTIFYSEC_API_KEY", "my-secret-key")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	require.Len(t, cfg.ArchivistaHeaders, 1)
	assert.Equal(t, "Authorization: Bearer my-secret-key", cfg.ArchivistaHeaders[0])
}

func TestParseGitHub_NoAPIKey(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Empty(t, cfg.ArchivistaHeaders)
}

func TestParseGitHub_ActionInputsJSON(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_ACTION_REF", "actions/checkout@v4")
	t.Setenv("INPUT_ACTION_INPUTS", `{"fetch-depth": "0", "token": "abc123"}`)

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	require.NotNil(t, cfg.ActionInputs)
	assert.Equal(t, "0", cfg.ActionInputs["fetch-depth"])
	assert.Equal(t, "abc123", cfg.ActionInputs["token"])
}

func TestParseGitHub_ActionInputsInvalidJSON(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_ACTION_REF", "actions/checkout@v4")
	t.Setenv("INPUT_ACTION_INPUTS", "not valid json")

	_, err := ParseGitHub()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse action-inputs")
}

func TestParseGitHub_ActionEnv(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_ACTION_ENV", "FOO=bar\nBAZ=qux")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	require.NotNil(t, cfg.ActionEnv)
	assert.Equal(t, "bar", cfg.ActionEnv["FOO"])
	assert.Equal(t, "qux", cfg.ActionEnv["BAZ"])
}

func TestParseGitHub_ActionEnvWithEmptyLines(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_ACTION_ENV", "FOO=bar\n\n\nBAZ=qux\n")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	require.NotNil(t, cfg.ActionEnv)
	assert.Len(t, cfg.ActionEnv, 2)
	assert.Equal(t, "bar", cfg.ActionEnv["FOO"])
	assert.Equal(t, "qux", cfg.ActionEnv["BAZ"])
}

func TestParseGitHub_WhitespaceTrimmingOnInputs(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "  test  ")
	t.Setenv("INPUT_COMMAND", "  echo hi  ")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, "test", cfg.Step)
	assert.Equal(t, "echo hi", cfg.Command)
}

func TestParseGitHub_AllSignerFields(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_KEY", "/path/to/key.pem")
	t.Setenv("INPUT_CERTIFICATE", "/path/to/cert.pem")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, "/path/to/key.pem", cfg.KeyPath)
	assert.Equal(t, "/path/to/cert.pem", cfg.CertificatePath)
}

func TestParseGitHub_MultipleHashes(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_HASHES", "sha256 sha512 md5")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, []string{"sha256", "sha512", "md5"}, cfg.Hashes)
}

func TestParseGitHub_MultipleTimestampServers(t *testing.T) {
	clearAllGitHubInputs(t)

	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_TIMESTAMP_SERVERS", "https://tsa1.example.com https://tsa2.example.com")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, []string{"https://tsa1.example.com", "https://tsa2.example.com"}, cfg.TimestampServers)
}

func TestGhInput_HyphenatedInputNames(t *testing.T) {
	clearAllGitHubInputs(t)
	// GitHub Actions preserves hyphens in input names:
	// "action-ref" → INPUT_ACTION-REF (not INPUT_ACTION_REF)
	// ghInput should try both variants.

	// Set hyphenated version (as GitHub Actions does)
	t.Setenv("INPUT_ACTION-REF", "actions/setup-node@v4")

	result := ghInput("ACTION_REF")
	assert.Equal(t, "actions/setup-node@v4", result, "should find INPUT_ACTION-REF when queried as ACTION_REF")
}

func TestGhInput_UnderscorePreferred(t *testing.T) {
	clearAllGitHubInputs(t)
	// When both variants exist, underscore is tried first
	t.Setenv("INPUT_ACTION_REF", "underscore-value")
	t.Setenv("INPUT_ACTION-REF", "hyphen-value")

	result := ghInput("ACTION_REF")
	assert.Equal(t, "underscore-value", result, "underscore variant should take precedence")
}

func TestGhInput_NoUnderscoreSkipsHyphenLookup(t *testing.T) {
	clearAllGitHubInputs(t)
	// When name has no underscores, hyphenated lookup is skipped (same key)
	t.Setenv("INPUT_COMMAND", "echo hi")

	result := ghInput("COMMAND")
	assert.Equal(t, "echo hi", result)

	// Unset should return empty
	t.Setenv("INPUT_COMMAND", "")
	result = ghInput("COMMAND")
	assert.Equal(t, "", result)
}

// kms-ref and kms-aws-profile reach the config for the KMS signer. The ref
// is taken whatever its scheme: the signer picks the provider from it.
func TestParseGitHub_KMSInputsReachTheConfig(t *testing.T) {
	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "build")
	t.Setenv("INPUT_COMMAND", "make")
	t.Setenv("INPUT_KMS_REF", "awskms:///alias/release-signing")
	t.Setenv("INPUT_KMS_AWS_PROFILE", "ci")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, "awskms:///alias/release-signing", cfg.KMSRef)
	assert.Equal(t, "ci", cfg.KMSAWSProfile)
}

// kms-ref, vault-url and vault-transit-path reach the config for the Vault
// Transit signer. The ref is taken whatever its scheme: the signer picks the
// provider from it, and refuses a scheme this binary does not link.
func TestParseGitHub_VaultTransitInputsReachTheConfig(t *testing.T) {
	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "build")
	t.Setenv("INPUT_COMMAND", "make")
	t.Setenv("INPUT_KMS_REF", "hashivault://cilock-signing")
	t.Setenv("INPUT_VAULT_URL", "https://vault.example:8200")
	t.Setenv("INPUT_VAULT_TRANSIT_PATH", "ci/transit")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, "hashivault://cilock-signing", cfg.KMSRef)
	assert.Equal(t, "https://vault.example:8200", cfg.VaultURL)
	assert.Equal(t, "ci/transit", cfg.VaultTransitPath)
}

// The Vault token is never an input: it would sit in the workflow file or a
// with: block. hashicorp/vault-action exports VAULT_TOKEN after its OIDC
// login, and the signer reads it from there. The refusal says so and never
// repeats the value.
func TestParseGitHub_VaultTokenInputIsRefused(t *testing.T) {
	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "build")
	t.Setenv("INPUT_COMMAND", "make")
	t.Setenv("INPUT_KMS_REF", "hashivault://cilock-signing")
	t.Setenv("INPUT_VAULT_TOKEN", "hvs.SECRET-TOKEN-VALUE")

	cfg, err := ParseGitHub()
	require.Error(t, err)
	assert.Nil(t, cfg)
	assert.Contains(t, err.Error(), "vault-token is not supported")
	assert.Contains(t, err.Error(), "VAULT_TOKEN")
	assert.Contains(t, err.Error(), "hashicorp/vault-action")
	assert.NotContains(t, err.Error(), "SECRET-TOKEN-VALUE")
}

// The Action links no GCP KMS provider, no SBOM or SLSA export and no
// rookery-builder, so these inputs would be parsed and then applied by
// nothing. Each is refused, naming the input and never its value. The same
// mechanism as cilock-args.
func TestParseGitHub_UnappliedInputsAreRefusedNotDropped(t *testing.T) {
	for _, tc := range []struct{ env, input, value string }{
		{"INPUT_KMS_GCP_CREDENTIALS_FILE", "kms-gcp-credentials-file", "/SECRET/creds.json"},
		{"INPUT_BUILDER_MANIFEST", "builder-manifest", "SECRET-builder.yaml"},
		{"INPUT_BUILDER_PRESET", "builder-preset", "SECRETpreset"},
		{"INPUT_ATTESTOR_SBOM_EXPORT", "attestor-sbom-export", "true"},
		{"INPUT_ATTESTOR_SLSA_EXPORT", "attestor-slsa-export", "TRUE"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			clearAllGitHubInputs(t)
			t.Setenv("INPUT_STEP", "test")
			t.Setenv("INPUT_COMMAND", "echo hi")
			t.Setenv(tc.env, tc.value)

			cfg, err := ParseGitHub()
			require.Error(t, err)
			assert.Nil(t, cfg)
			assert.Contains(t, err.Error(), tc.input+" is not supported")
			if tc.value != "true" && tc.value != "TRUE" {
				assert.NotContains(t, err.Error(), tc.value)
			}
		})
	}
}

// action.yml defaults both export inputs to "false", so the runner hands
// every run INPUT_ATTESTOR_*_EXPORT=false. That is the absence of a request,
// not a request, and must parse.
func TestParseGitHub_ExportInputsAtTheirDefaultParse(t *testing.T) {
	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "test")
	t.Setenv("INPUT_COMMAND", "echo hi")
	t.Setenv("INPUT_ATTESTOR_SBOM_EXPORT", "false")
	t.Setenv("INPUT_ATTESTOR_SLSA_EXPORT", "false")

	_, err := ParseGitHub()
	require.NoError(t, err)
}
