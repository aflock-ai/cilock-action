// jade:ring local
package platform

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vault-pki-* inputs and vault-namespace reach the config for the Vault
// PKI signer. Alt names split on commas and whitespace, as attestations do.
func TestParseGitHub_VaultPKIInputsReachTheConfig(t *testing.T) {
	clearAllGitHubInputs(t)
	t.Setenv("INPUT_STEP", "build")
	t.Setenv("INPUT_COMMAND", "make")
	t.Setenv("INPUT_VAULT_URL", "https://vault.example:8200")
	t.Setenv("INPUT_VAULT_PKI_ROLE", "cilock")
	t.Setenv("INPUT_VAULT_PKI_PATH", "ci/pki")
	t.Setenv("INPUT_VAULT_PKI_COMMON_NAME", "build.ci.example")
	t.Setenv("INPUT_VAULT_PKI_ALT_NAMES", "a.ci.example, b.ci.example\nc.ci.example")
	t.Setenv("INPUT_VAULT_PKI_TTL", "10m")
	t.Setenv("INPUT_VAULT_NAMESPACE", "admin/ci")

	cfg, err := ParseGitHub()
	require.NoError(t, err)
	assert.Equal(t, "https://vault.example:8200", cfg.VaultURL)
	assert.Equal(t, "cilock", cfg.VaultPKIRole)
	assert.Equal(t, "ci/pki", cfg.VaultPKIPath)
	assert.Equal(t, "build.ci.example", cfg.VaultPKICommonName)
	assert.Equal(t, []string{"a.ci.example", "b.ci.example", "c.ci.example"}, cfg.VaultPKIAltNames)
	assert.Equal(t, 10*time.Minute, cfg.VaultPKITTL)
	assert.Equal(t, "admin/ci", cfg.VaultNamespace)
}

func TestParseGitLab_VaultPKIInputsReachTheConfig(t *testing.T) {
	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_STEP", "build")
	t.Setenv("CILOCK_COMMAND", "make")
	t.Setenv("CILOCK_VAULT_URL", "https://vault.example:8200")
	t.Setenv("CILOCK_VAULT_PKI_ROLE", "cilock")
	t.Setenv("CILOCK_VAULT_PKI_PATH", "ci/pki")
	t.Setenv("CILOCK_VAULT_PKI_COMMON_NAME", "build.ci.example")
	t.Setenv("CILOCK_VAULT_PKI_ALT_NAMES", "a.ci.example,b.ci.example")
	t.Setenv("CILOCK_VAULT_PKI_TTL", "15m")
	t.Setenv("CILOCK_VAULT_NAMESPACE", "admin/ci")

	cfg, err := ParseGitLab()
	require.NoError(t, err)
	assert.Equal(t, "cilock", cfg.VaultPKIRole)
	assert.Equal(t, "ci/pki", cfg.VaultPKIPath)
	assert.Equal(t, "build.ci.example", cfg.VaultPKICommonName)
	assert.Equal(t, []string{"a.ci.example", "b.ci.example"}, cfg.VaultPKIAltNames)
	assert.Equal(t, 15*time.Minute, cfg.VaultPKITTL)
	assert.Equal(t, "admin/ci", cfg.VaultNamespace)
}

// A ttl that does not parse, or is not positive, is refused rather than
// read as "use the role's ttl".
func TestParseGitHub_VaultPKITTLRefused(t *testing.T) {
	for _, v := range []string{"ten minutes", "600", "-5m", "0s"} {
		t.Run(v, func(t *testing.T) {
			clearAllGitHubInputs(t)
			t.Setenv("INPUT_STEP", "build")
			t.Setenv("INPUT_COMMAND", "make")
			t.Setenv("INPUT_VAULT_PKI_ROLE", "cilock")
			t.Setenv("INPUT_VAULT_PKI_TTL", v)

			cfg, err := ParseGitHub()
			require.Error(t, err)
			assert.Nil(t, cfg)
			assert.Contains(t, err.Error(), "vault-pki-ttl")
		})
	}
}

func TestParseGitLab_VaultPKITTLRefused(t *testing.T) {
	clearAllGitLabInputs(t)
	t.Setenv("CILOCK_STEP", "build")
	t.Setenv("CILOCK_COMMAND", "make")
	t.Setenv("CILOCK_VAULT_PKI_ROLE", "cilock")
	t.Setenv("CILOCK_VAULT_PKI_TTL", "forever")

	cfg, err := ParseGitLab()
	require.Error(t, err)
	assert.Nil(t, cfg)
	assert.Contains(t, err.Error(), "CILOCK_VAULT_PKI_TTL")
}
