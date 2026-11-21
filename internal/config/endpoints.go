package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// requireSecureEndpoint refuses an endpoint URL that would carry a token or a
// trust decision over cleartext. https:// is allowed for any host and http://
// only for loopback (local standalone/dev), the same rule as the cilock CLI's
// config.RequireSecurePlatformURL and platformauth's guard. Those live in
// other modules (one internal), so the rule is restated here; the three are
// held equal by their tests. The URL is not trimmed: padding fails the parse,
// so a value the HTTP client would read differently than this check is refused.
func requireSecureEndpoint(input, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: '%s' does not parse as a URL", ErrInsecureEndpoint, input)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%w: '%s' has no host (got scheme %q)", ErrInsecureEndpoint, input, u.Scheme)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
	}
	// The value is not echoed: a URL can carry credentials or a token.
	return fmt.Errorf("%w: '%s' uses %q for host %q; use https", ErrInsecureEndpoint, input, u.Scheme, u.Hostname())
}

// isLoopbackHost reports whether host is "localhost", a .localhost name or a
// loopback IP (127.0.0.0/8, ::1).
func isLoopbackHost(host string) bool {
	// An IP literal is judged by the address alone: a scoped IPv6 literal
	// (fe80::1%x.localhost) must not pass on the suffix of its zone.
	if strings.ContainsAny(host, ":%") {
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// validateEndpoints checks every URL the action sends a token to or takes
// trust material from, before any token is minted. A service that is switched
// off is never contacted, so its URL is not checked. The timestamp servers
// have their own check (timestamp.ValidateTSAURL, with timestamp-allow-http).
func (c *Config) validateEndpoints() error {
	type endpoint struct{ input, value string }
	eps := []endpoint{{"platform-url", c.PlatformURL}}
	if c.EnableArchivista {
		eps = append(eps, endpoint{"archivista-server", c.ArchivistaServer})
	}
	if c.EnableSigstore {
		eps = append(eps,
			endpoint{"fulcio-url", c.FulcioURL},
			endpoint{"fulcio-oidc-issuer", c.FulcioOIDCIssuer})
	}
	if strings.HasPrefix(c.KMSRef, VaultTransitScheme) {
		vault := c.VaultURL
		if vault == "" {
			vault = os.Getenv("VAULT_ADDR") // the signer's fallback
		}
		eps = append(eps, endpoint{"vault-url", vault})
	}
	for _, e := range eps {
		if e.value == "" {
			continue
		}
		if err := requireSecureEndpoint(e.input, e.value); err != nil {
			return err
		}
	}
	return nil
}
