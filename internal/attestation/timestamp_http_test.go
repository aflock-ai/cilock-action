// jade:ring local

package attestation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/cilock-action/internal/config"
)

// DigiCert's public TSA answers RFC 3161 on plain HTTP only (#17177). This
// host name stands in for it; publicHTTPTSA routes it to an in-process fake.
const digicertLikeTSA = "http://timestamp.digicert.example/"

// publicHTTPTSA serves RFC 3161 over plain HTTP and points every outbound
// connection of http.DefaultTransport at itself, so a request to a public
// http:// host reaches it without the network. tamper, when set, rewrites
// the signed response on its way back, as an on-path attacker would.
func publicHTTPTSA(t *testing.T, tamper func(req *timestamp.Request, resp []byte) []byte) func() []string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fake-http-tsa"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	var mu sync.Mutex
	var hosts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.Host)
		mu.Unlock()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req, err := timestamp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := (&timestamp.Timestamp{
			HashAlgorithm:     req.HashAlgorithm,
			HashedMessage:     req.HashedMessage,
			Nonce:             req.Nonce,
			Time:              time.Now().UTC(),
			Accuracy:          time.Second,
			SerialNumber:      big.NewInt(time.Now().UnixNano()),
			Policy:            asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
			AddTSACertificate: true,
		}).CreateResponseWithOpts(leaf, key, crypto.SHA256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if tamper != nil {
			resp = tamper(req, resp)
		}
		_, _ = w.Write(resp)
	}))
	t.Cleanup(srv.Close)

	orig := http.DefaultTransport
	http.DefaultTransport = &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	t.Cleanup(func() { http.DefaultTransport = orig })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), hosts...)
	}
}

// The default stays HTTPS-only: a plain-HTTP TSA on a public host is refused
// when the timestampers are built, before the command runs, and the error
// names the input that opts in. Local and private hosts keep the HTTP
// allowance rookery already gives them.
func TestBuildTimestampers_DefaultRefusesPublicHTTPTSA(t *testing.T) {
	_, err := buildTimestampers(&config.Config{TimestampServers: []string{digicertLikeTSA}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "timestamp-allow-http")
	assert.Contains(t, err.Error(), "timestamp.digicert.example")

	ts, err := buildTimestampers(&config.Config{TimestampServers: []string{"http://127.0.0.1:3000/api/v1/timestamp"}})
	require.NoError(t, err)
	assert.Len(t, ts, 1)
}

// With timestamp-allow-http the same server is used, and the token it signs
// comes back from the timestamper.
func TestBuildTimestampers_AllowHTTPOptInGetsToken(t *testing.T) {
	hosts := publicHTTPTSA(t, nil)

	ts, err := buildTimestampers(&config.Config{TimestampServers: []string{digicertLikeTSA}, TimestampAllowHTTP: true})
	require.NoError(t, err)
	require.Len(t, ts, 1)

	tok, err := ts[0].Timestamp(context.Background(), bytes.NewReader([]byte("signed envelope bytes")))
	require.NoError(t, err)
	assert.NotEmpty(t, tok)
	assert.Equal(t, []string{"timestamp.digicert.example"}, hosts())
}

// Only the transport is loosened. A response rewritten in transit no longer
// carries a valid CMS signature over the TSTInfo, and it is refused over HTTP
// exactly as it would be over HTTPS.
func TestBuildTimestampers_AllowHTTPRejectsTamperedResponse(t *testing.T) {
	hosts := publicHTTPTSA(t, func(req *timestamp.Request, resp []byte) []byte {
		// Flip a byte of the imprint inside the signed TSTInfo. (Runs on the
		// server goroutine, so no require here: an unaltered response would
		// be accepted and fail the assertions below.)
		i := bytes.Index(resp, req.HashedMessage)
		if i < 0 {
			return resp
		}
		out := bytes.Clone(resp)
		out[i] ^= 0xff
		return out
	})

	ts, err := buildTimestampers(&config.Config{TimestampServers: []string{digicertLikeTSA}, TimestampAllowHTTP: true})
	require.NoError(t, err)
	require.Len(t, ts, 1)

	tok, err := ts[0].Timestamp(context.Background(), bytes.NewReader([]byte("signed envelope bytes")))
	require.Error(t, err)
	assert.Nil(t, tok)
	assert.NotContains(t, err.Error(), "must use HTTPS", "refused for the scheme, not for the tampering")
	assert.Len(t, hosts(), 1, "the request reached the TSA and the answer was refused")
}
