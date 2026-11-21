package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidate_CommandOnly(t *testing.T) {
	c := &Config{
		Command: "go test ./...",
		Step:    "test",
	}
	require.NoError(t, c.Validate())
}

func TestValidate_ActionRefOnly(t *testing.T) {
	c := &Config{
		ActionRef: "actions/checkout@v4",
		Step:      "checkout",
	}
	require.NoError(t, c.Validate())
}

func TestValidate_NoCommandOrAction(t *testing.T) {
	c := &Config{
		Step: "test",
	}
	err := c.Validate()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNoCommandOrAction)
}

func TestValidate_BothCommandAndAction(t *testing.T) {
	c := &Config{
		Command:   "go test ./...",
		ActionRef: "actions/checkout@v4",
		Step:      "test",
	}
	err := c.Validate()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBothCommandAndAction)
}

func TestValidate_ArgvAlone(t *testing.T) {
	c := &Config{Argv: []string{"docker", "push", "example/app:1"}, Step: "push"}
	require.NoError(t, c.Validate())
}

// Exactly one way to say what runs: argv with command or with action-ref is
// refused rather than one of them being silently dropped.
func TestValidate_ArgvWithAnotherMode(t *testing.T) {
	for name, c := range map[string]*Config{
		"argv and command":    {Argv: []string{"true"}, Command: "true", Step: "s"},
		"argv and action-ref": {Argv: []string{"true"}, ActionRef: "actions/checkout@v4", Step: "s"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, c.Validate(), ErrBothCommandAndAction)
		})
	}
}

// `argv: docker push app:1` written on one line is refused with a message that
// says how to fix it, instead of failing later as "executable file not found".
// A one-line argv without spaces (a program with no arguments) is fine.
func TestValidate_ArgvOnOneLine(t *testing.T) {
	err := (&Config{Argv: []string{"docker push app:1"}, Step: "s"}).Validate()
	require.ErrorIs(t, err, ErrArgvOneLine)
	assert.Contains(t, err.Error(), "one argument per line")

	for _, argv := range [][]string{{"make"}, {"./build.sh"}, {"docker", "push", "app:1"}} {
		assert.NoError(t, (&Config{Argv: argv, Step: "s"}).Validate(), "%q", argv)
	}
}

func TestValidate_NoStep(t *testing.T) {
	c := &Config{
		Command: "go test ./...",
	}
	err := c.Validate()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNoStep)
}

func TestValidate_EmptyCommandAndAction(t *testing.T) {
	c := &Config{
		Command:   "",
		ActionRef: "",
		Step:      "test",
	}
	err := c.Validate()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNoCommandOrAction)
}

func TestValidate_EmptyStep(t *testing.T) {
	c := &Config{
		Command: "echo hello",
		Step:    "",
	}
	err := c.Validate()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNoStep)
}

func TestValidate_AllFieldsPopulated(t *testing.T) {
	// Even with tons of optional fields set, validation only cares about
	// Command/ActionRef and Step.
	c := &Config{
		Command:          "make build",
		Step:             "build",
		Attestations:     []string{"environment", "git"},
		OutFile:          "attestation.json",
		EnableArchivista: true,
		ArchivistaServer: "https://example.com",
		Trace:            true,
		Hashes:           []string{"sha256", "sha512"},
	}
	require.NoError(t, c.Validate())
}

// #12367: with action-ref the github-action attestor records the action and no
// command-run is added, so a listed command-run was dropped without a word and
// a policy requiring it failed later, at verify. It is refused up front.
func TestValidate_ActionRefRefusesCommandRun(t *testing.T) {
	c := &Config{ActionRef: "actions/checkout@v4", Step: "checkout", Attestations: []string{"environment", "command-run"}}
	require.ErrorIs(t, c.Validate(), ErrCommandRunWithAction)

	// With a command, command-run is recorded anyway, so listing it is fine.
	c = &Config{Command: "go test ./...", Step: "test", Attestations: []string{"command-run"}}
	require.NoError(t, c.Validate())
}

// kms-aws-profile only shapes the KMS signer, which kms-ref selects. Set
// alone it would apply to nothing, so it is refused rather than dropped.
func TestValidate_KMSAWSProfileNeedsKMSRef(t *testing.T) {
	c := &Config{Command: "make", Step: "build", KMSAWSProfile: "ci"}
	require.ErrorIs(t, c.Validate(), ErrKMSProfileWithoutRef)

	c = &Config{Command: "make", Step: "build", KMSAWSProfile: "ci", KMSRef: "awskms:///alias/release-signing"}
	require.NoError(t, c.Validate())
}

// vault-url and vault-transit-path only shape the Vault Transit signer, which
// a hashivault:// kms-ref selects. Without one they would apply to nothing,
// so they are refused rather than dropped.
func TestValidate_VaultInputsNeedHashivaultRef(t *testing.T) {
	for _, c := range []*Config{
		{Command: "make", Step: "build", VaultURL: "https://vault.example"},
		{Command: "make", Step: "build", VaultTransitPath: "ci/transit"},
		{Command: "make", Step: "build", VaultURL: "https://vault.example", KMSRef: "awskms:///alias/release-signing"},
	} {
		require.ErrorIs(t, c.Validate(), ErrVaultInputWithoutHashivaultRef)
	}

	c := &Config{Command: "make", Step: "build", VaultURL: "https://vault.example", VaultTransitPath: "ci/transit", KMSRef: "hashivault://release-signing"}
	require.NoError(t, c.Validate())
}

// An AWS profile left over from a migration must not pass silently beside a
// Vault ref, where it would apply to nothing.
func TestValidate_AWSProfileRefusedWithHashivaultRef(t *testing.T) {
	c := &Config{Command: "make", Step: "build", KMSAWSProfile: "release", KMSRef: "hashivault://release-signing"}
	require.ErrorIs(t, c.Validate(), ErrKMSProfileWithVaultRef)
}
