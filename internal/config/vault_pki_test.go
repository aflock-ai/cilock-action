// jade:ring local
package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pkiConfig is a valid Vault PKI configuration: a role, an address and a
// timestamp server.
func pkiConfig() *Config {
	return &Config{
		Command: "make", Step: "build",
		VaultPKIRole:     "cilock",
		VaultURL:         "https://vault.example:8200",
		TimestampServers: []string{"https://tsa.example/tsr"},
	}
}

func TestValidate_VaultPKIAccepted(t *testing.T) {
	t.Setenv("VAULT_ADDR", "")
	require.NoError(t, pkiConfig().Validate())

	c := pkiConfig()
	c.VaultPKIPath = "ci/pki"
	c.VaultPKICommonName = "build.ci.example"
	c.VaultPKIAltNames = []string{"a.ci.example", "b.ci.example"}
	c.VaultPKITTL = 10 * time.Minute
	c.VaultNamespace = "admin/ci"
	require.NoError(t, c.Validate())

	// vault-url falls back to VAULT_ADDR, the address vault-action exports.
	t.Setenv("VAULT_ADDR", "https://vault.example:8200")
	c = pkiConfig()
	c.VaultURL = ""
	require.NoError(t, c.Validate())

	// PKI beside a Transit key on the same Vault is two signers, both applied.
	c = pkiConfig()
	c.KMSRef = "hashivault://release-signing"
	c.VaultTransitPath = "transit"
	require.NoError(t, c.Validate())
}

// Every PKI input but the role shapes a certificate only the role issues.
// Without the role they would apply to nothing, so they are refused.
func TestValidate_VaultPKIInputsNeedRole(t *testing.T) {
	for name, set := range map[string]func(*Config){
		"vault-pki-path":        func(c *Config) { c.VaultPKIPath = "pki" },
		"vault-pki-common-name": func(c *Config) { c.VaultPKICommonName = "ci.example" },
		"vault-pki-alt-names":   func(c *Config) { c.VaultPKIAltNames = []string{"ci.example"} },
		"vault-pki-ttl":         func(c *Config) { c.VaultPKITTL = time.Minute },
		"vault-namespace":       func(c *Config) { c.VaultNamespace = "admin" },
	} {
		t.Run(name, func(t *testing.T) {
			c := pkiConfig()
			c.VaultPKIRole = ""
			set(c)
			err := c.Validate()
			require.ErrorIs(t, err, ErrVaultPKIInputWithoutRole)
			assert.Contains(t, err.Error(), "vault-pki-role")
		})
	}
}

// vault-url now also addresses the PKI signer, so it is accepted with a role
// and no hashivault:// ref; vault-transit-path still needs the Transit ref.
func TestValidate_VaultURLWithPKIRoleOnly(t *testing.T) {
	c := pkiConfig()
	require.NoError(t, c.Validate())

	c.VaultTransitPath = "transit"
	require.ErrorIs(t, c.Validate(), ErrVaultInputWithoutHashivaultRef)

	c = &Config{Command: "make", Step: "build", VaultURL: "https://vault.example"}
	require.ErrorIs(t, c.Validate(), ErrVaultInputWithoutHashivaultRef)
}

// The PKI certificate lives minutes. A signature carries no time of its own,
// so without an RFC 3161 timestamp the verifier can only check the
// certificate against the wall clock, which rookery refuses by default
// (attestation/dsse/verify.go, ErrNoTimestamp), and the envelope stops
// verifying once the certificate expires. Refused before the command runs.
func TestValidate_VaultPKIRequiresTimestampServer(t *testing.T) {
	c := pkiConfig()
	c.TimestampServers = nil
	err := c.Validate()
	require.ErrorIs(t, err, ErrVaultPKIWithoutTimestamp)
	assert.Contains(t, err.Error(), "timestamp-servers")
}

// No vault-url and no VAULT_ADDR: the signer has nowhere to ask, refused
// before the command instead of failing it later.
func TestValidate_VaultPKIRequiresAddress(t *testing.T) {
	t.Setenv("VAULT_ADDR", "")
	c := pkiConfig()
	c.VaultURL = ""
	require.ErrorIs(t, c.Validate(), ErrVaultPKIWithoutURL)
}

// The Vault token travels to vault-url, so cleartext to a public host is
// refused, from the input or from VAULT_ADDR, as for the Transit signer.
func TestValidate_VaultPKIAddressMustBeHTTPS(t *testing.T) {
	t.Setenv("VAULT_ADDR", "")
	c := pkiConfig()
	c.VaultURL = "http://vault.example:8200"
	require.ErrorIs(t, c.Validate(), ErrInsecureEndpoint)

	t.Setenv("VAULT_ADDR", "http://vault.example:8200")
	c.VaultURL = ""
	require.ErrorIs(t, c.Validate(), ErrInsecureEndpoint)

	t.Setenv("VAULT_ADDR", "")
	c.VaultURL = "http://127.0.0.1:8200"
	require.NoError(t, c.Validate(), "loopback http stays allowed, as for every endpoint")
}

// A ttl under two minutes leaves the signer no certificate it may sign with.
func TestValidate_VaultPKITTLTooShort(t *testing.T) {
	c := pkiConfig()
	c.VaultPKITTL = 90 * time.Second
	require.ErrorIs(t, c.Validate(), ErrVaultPKITTLTooShort)
	c.VaultPKITTL = MinVaultPKITTL
	require.NoError(t, c.Validate())
}
