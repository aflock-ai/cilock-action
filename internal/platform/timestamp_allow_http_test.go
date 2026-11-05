// jade:ring local

package platform

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// timestamp-allow-http lets a plain-HTTP TSA such as DigiCert's be used
// (#17177). It loosens a security default, so it is off unless set, and a
// value that is neither true nor false is refused rather than read as off:
// `timestamp-allow-http: yes` failing later with "must use HTTPS" would send
// the operator hunting in the wrong place.
func TestParseGitHub_TimestampAllowHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, value string // value "-" leaves the input unset
		want        bool
		wantErr     bool
	}{
		{"unset defaults to false", "-", false, false},
		{"false", "false", false, false},
		{"true", "true", true, false},
		{"TRUE", "TRUE", true, false},
		{"yes is refused", "yes", false, true},
		{"1 is refused", "1", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearAllGitHubInputs(t)
			for _, k := range []string{"INPUT_TIMESTAMP_ALLOW_HTTP", "INPUT_TIMESTAMP-ALLOW-HTTP"} {
				t.Setenv(k, "")
				require.NoError(t, os.Unsetenv(k))
			}
			t.Setenv("INPUT_STEP", "test")
			t.Setenv("INPUT_COMMAND", "echo hi")
			if tc.value != "-" {
				t.Setenv("INPUT_TIMESTAMP_ALLOW_HTTP", tc.value)
			}

			cfg, err := ParseGitHub()
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "timestamp-allow-http")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.TimestampAllowHTTP)
		})
	}
}

func TestParseGitLab_TimestampAllowHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        bool
		wantErr     bool
	}{
		{"unset defaults to false", "-", false, false},
		{"true", "true", true, false},
		{"yes is refused", "yes", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearAllGitLabInputs(t)
			t.Setenv("CILOCK_TIMESTAMP_ALLOW_HTTP", "")
			require.NoError(t, os.Unsetenv("CILOCK_TIMESTAMP_ALLOW_HTTP"))
			t.Setenv("CILOCK_STEP", "test")
			t.Setenv("CILOCK_COMMAND", "echo hi")
			if tc.value != "-" {
				t.Setenv("CILOCK_TIMESTAMP_ALLOW_HTTP", tc.value)
			}

			cfg, err := ParseGitLab()
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "CILOCK_TIMESTAMP_ALLOW_HTTP")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.TimestampAllowHTTP)
		})
	}
}
