// jade:ring local

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func endpointCfg(mutate func(*Config)) *Config {
	c := &Config{Command: "true", Step: "s", EnableArchivista: true, EnableSigstore: true}
	mutate(c)
	return c
}

// Every endpoint the action sends a token or trust decision to must be https,
// or http on loopback only. The OIDC bearer (Archivista) and the sigstore-audience
// token (Fulcio) are replayable by an on-path observer of cleartext.
func TestValidate_EndpointsRequireHTTPS(t *testing.T) {
	fields := map[string]func(*Config, string){
		"platform-url":       func(c *Config, v string) { c.PlatformURL = v },
		"archivista-server":  func(c *Config, v string) { c.ArchivistaServer = v },
		"fulcio-url":         func(c *Config, v string) { c.FulcioURL = v },
		"fulcio-oidc-issuer": func(c *Config, v string) { c.FulcioOIDCIssuer = v },
	}
	refused := []string{
		"http://archivista.example.com",
		"HTTP://archivista.example.com",
		"http://10.0.0.5:8080",
		"http://localhost.evil.com",
		"http://127.0.0.1.evil.com",
		"http://evil.com/#@localhost",
		"http://localhost@evil.com",
		"ftp://example.com",
		"example.com/archivista",
		"//example.com",
		"https://",
		"https:///archivista",
		"file:///etc/passwd",
		" http://example.com",
		"http://[fe80::1%25x.localhost]:8080",
		"http://[::1%25eth0]:8080",
		"http://[2001:db8::1]",
	}
	allowed := []string{
		"https://platform.testifysec.com/archivista",
		"HTTPS://platform.testifysec.com",
		"http://localhost:8080",
		"http://127.0.0.1:8082/archivista",
		"http://127.1.2.3",
		"http://[::1]:8080",
		"http://app.localhost",
	}
	for name, set := range fields {
		for _, u := range refused {
			t.Run("refuse/"+name+"/"+u, func(t *testing.T) {
				err := endpointCfg(func(c *Config) { set(c, u) }).Validate()
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrInsecureEndpoint)
				assert.Contains(t, err.Error(), name)
			})
		}
		for _, u := range allowed {
			t.Run("allow/"+name+"/"+u, func(t *testing.T) {
				require.NoError(t, endpointCfg(func(c *Config) { set(c, u) }).Validate())
			})
		}
	}
}

func TestValidate_EndpointsUnsetOrUnusedAreNotChecked(t *testing.T) {
	require.NoError(t, endpointCfg(func(*Config) {}).Validate())
	// A disabled service's URL is never contacted, so it cannot leak a token.
	require.NoError(t, endpointCfg(func(c *Config) {
		c.EnableArchivista, c.ArchivistaServer = false, "http://a.example.com"
		c.EnableSigstore, c.FulcioURL, c.FulcioOIDCIssuer = false, "http://f.example.com", "http://i.example.com"
	}).Validate())
}

func TestValidate_VaultURLRequiresHTTPS(t *testing.T) {
	vault := func(u string) *Config {
		return endpointCfg(func(c *Config) { c.KMSRef = VaultTransitScheme + "k"; c.VaultURL = u })
	}
	err := vault("http://vault.example.com:8200").Validate()
	require.ErrorIs(t, err, ErrInsecureEndpoint)
	assert.Contains(t, err.Error(), "vault-url")
	require.NoError(t, vault("https://vault.example.com:8200").Validate())
	require.NoError(t, vault("http://127.0.0.1:8200").Validate())

	// The signer falls back to VAULT_ADDR when vault-url is unset.
	t.Setenv("VAULT_ADDR", "http://vault.example.com:8200")
	require.ErrorIs(t, vault("").Validate(), ErrInsecureEndpoint)
	// ...but only when a hashivault ref will use it.
	require.NoError(t, endpointCfg(func(*Config) {}).Validate())
}
