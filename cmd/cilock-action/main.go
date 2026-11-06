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

// cilock-action is the Go binary for the cilock GitHub Action / GitLab CI template.
// It wraps commands and other GitHub Actions with rookery attestation.
package main

import (
	"context"
	"crypto"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/githubaction"

	// Import cicd preset plugins (includes github-action attestor)
	_ "github.com/aflock-ai/rookery/presets/cicd"

	// Additional attestors not in the cicd preset, enabled for the
	// prod-realistic benchmark dataset (test-results, govulncheck, go-build).
	_ "github.com/aflock-ai/rookery/plugins/attestors/go-build"
	_ "github.com/aflock-ai/rookery/plugins/attestors/govulncheck"
	_ "github.com/aflock-ai/rookery/plugins/attestors/maven"
	_ "github.com/aflock-ai/rookery/plugins/attestors/test-results"

	"github.com/aflock-ai/cilock-action/internal/actions"
	cilockattest "github.com/aflock-ai/cilock-action/internal/attestation"
	"github.com/aflock-ai/cilock-action/internal/bypass"
	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/cilock-action/internal/platform"
	"github.com/aflock-ai/cilock-action/internal/scriptguard"
)

// Set by ldflags at build time.
var version = "dev"

func main() {
	// Register legacy witness aliases for backward compatibility
	attestation.RegisterLegacyAliases()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "::error::cilock-action: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	plat := platform.Detect()
	fmt.Fprintf(os.Stderr, "cilock-action %s (platform: %s)\n", version, plat)

	// Parse config based on platform
	cfg, err := parseConfig(plat)
	if err != nil {
		return fmt.Errorf("failed to parse config: %w", err)
	}

	// Check bypass mode
	if bypass.IsEnabled() {
		code, err := bypass.Run(cfg)
		if err != nil {
			return err
		}
		if code != 0 {
			os.Exit(code)
		}
		return nil
	}

	// Validate config
	if err := cfg.Validate(); err != nil {
		return err
	}

	// Fail-closed product-binding gate: when platform-authenticated, resolve the
	// repository's product and HARD FAIL before the wrapped command/action runs
	// if it maps to zero or multiple products, so no un-linkable evidence is
	// produced. Not-authenticated / opted-out / endpoint-unavailable proceed.
	if err := cilockattest.ResolvePlatformBinding(cfg); err != nil {
		return err
	}

	// Determine execution mode: command or action
	if cfg.ActionRef != "" {
		return runAction(ctx, cfg, plat)
	}
	return runCommand(ctx, cfg, plat)
}

// runCommand wraps a shell command with attestation.
func runCommand(ctx context.Context, cfg *config.Config, plat platform.Platform) error {
	// cfg.Command is the action's own `command:` input (action.yml: "Shell command
	// to run"), read from INPUT_COMMAND / CILOCK_COMMAND by platform.ParseGitHub /
	// platform.ParseGitLab. Running it through a shell is the contract, and there
	// is no escaping to add here: config.Config.Command is a single opaque string
	// that nothing in this module parses — outside this line it is only tested for
	// emptiness (Config.Validate, bypass.Run) and re-used in bypass.Run's identical
	// `sh -c` argv — so this code cannot separate an intended fragment from an
	// injected one. Exec'ing the string literally instead would break the ordinary
	// case: the GitHub parser's own test fixture is "go test ./...". The boundary
	// that matters is the workflow supplying `command:` — a caller that
	// interpolates untrusted context (a PR title, a branch name) into that input
	// has an injection there, and only there can it be fixed.
	command := []string{"sh", "-c", cfg.Command}
	// The `argv:` input runs the program with no shell in between, so the
	// recorded cmd is the program itself.
	if len(cfg.Argv) > 0 {
		command = cfg.Argv
	}

	result, err := cilockattest.Run(ctx, cfg, command)
	if err != nil {
		return err
	}

	return writeOutputs(plat, result)
}

// runAction downloads, wraps, and executes a GitHub Action with attestation.
// Uses the github-action attestor which executes the action during the
// attestation execute phase (between material and product collection).
func runAction(ctx context.Context, cfg *config.Config, plat platform.Platform) error {
	// Resolve the action (download + parse action.yml)
	resolved, err := actions.Resolve(ctx, cfg.ActionRef)
	if err != nil {
		return fmt.Errorf("failed to resolve action %s: %w", cfg.ActionRef, err)
	}

	// Create action runner. The recorder captures composite run: steps at the
	// configured depth and guards their bodies before any of them runs.
	runner := actions.NewRunner(cfg.ActionInputs, cfg.ActionEnv)
	runner.InheritCIOIDC = cfg.InheritCIOIDCCredentials
	recorder := &actions.StepRecorder{Mode: string(cfg.ScriptCapture), Guard: scriptguard.Check}
	runner.Recorder = recorder

	// Check if the action ref is pinned to a full commit SHA
	pinned := isRefPinned(cfg.ActionRef)
	if !pinned {
		fmt.Fprintf(os.Stderr, "::warning::cilock-action: action ref %q is not pinned to a commit SHA — consider using owner/repo@FULL_SHA for supply chain security\n", cfg.ActionRef)
	}

	// Configure the github-action attestor with action metadata
	actionCfg := &cilockattest.ActionConfig{
		Ref:       resolved.Ref,
		Type:      resolved.Meta.Runs.Type().String(),
		Name:      resolved.Meta.Name,
		Dir:       resolved.Dir,
		Inputs:    cfg.ActionInputs,
		RefPinned: pinned,
		// The digest of the action.yml bytes the runner parsed; empty for a
		// docker:// ref, which has none.
		ActionYAMLSHA256: resolved.Meta.SourceSHA256,
		StepsFn: func() []githubaction.RunStep {
			return runSteps(recorder.Steps)
		},
		DockerConfigFn: func() *githubaction.DockerContainerConfig {
			if runner.DockerCfg == nil {
				return nil
			}
			return &githubaction.DockerContainerConfig{
				Image:      runner.DockerCfg.Image,
				Network:    runner.DockerCfg.Network,
				Workspace:  runner.DockerCfg.Workspace,
				Entrypoint: runner.DockerCfg.Entrypoint,
				EnvCount:   runner.DockerCfg.EnvCount,
				Args:       runner.DockerCfg.Args,
			}
		},
		ChildEnvFn: runner.ChildEnv,
	}

	// Run attestation with the action execution happening during the execute phase.
	// The github-action attestor calls runner.Execute() between material and product
	// collection, so file-system side effects are captured properly.
	result, err := cilockattest.RunAction(ctx, cfg, actionCfg, func(execCtx context.Context) (int, error) {
		if execErr := runner.Execute(execCtx, resolved); execErr != nil {
			return 1, execErr
		}
		return 0, nil
	})
	return finishAction(plat, runner.Outputs, result, err)
}

// finishAction sets the step's outputs: the wrapped action's, also when it
// failed (on the runner a failed step's outputs stand), then cilock-action's
// own, last, when the run produced a result.
func finishAction(plat platform.Platform, actionOutputs map[string]string, result *cilockattest.Result, err error) error {
	surfaceActionOutputs(plat, actionOutputs)
	if err != nil {
		return err
	}
	return writeOutputs(plat, result)
}

// cilockOutputs are cilock-action's own outputs, which only it sets.
var cilockOutputs = map[string]bool{"git_oid": true, "attestation_file": true}

// surfaceActionOutputs makes the wrapped action's outputs cilock-action's step
// outputs, as they are the action step's outputs on the runner. A name
// cilock-action uses itself is dropped with a warning; writeOutputs runs
// after this and writes those last regardless. An output the platform cannot
// carry (a GitLab dotenv value with a line break) is dropped with a warning.
func surfaceActionOutputs(plat platform.Platform, outputs map[string]string) {
	names := slices.Sorted(maps.Keys(outputs))
	for _, name := range names {
		if cilockOutputs[strings.ToLower(name)] { // output names are case-insensitive
			fmt.Fprintf(os.Stderr, "::warning::cilock-action: the wrapped action set output %q, which is cilock-action's own; it is not used\n", name)
			continue
		}
		if err := platform.SetOutput(plat, name, outputs[name]); err != nil {
			fmt.Fprintf(os.Stderr, "::warning::cilock-action: wrapped action output %q not set: %v\n", name, err)
		}
	}
}

// runSteps converts the runner's step records to the github-action predicate's.
func runSteps(records []actions.StepRecord) []githubaction.RunStep {
	if len(records) == 0 {
		return nil
	}
	steps := make([]githubaction.RunStep, 0, len(records))
	for _, r := range records {
		s := githubaction.RunStep{
			Index:            r.Index,
			Name:             r.Name,
			Action:           r.Action,
			Shell:            r.Shell,
			WorkingDirectory: r.WorkingDirectory,
			Script:           r.Script,
			ExitCode:         r.ExitCode,
			Skipped:          r.Skipped,
		}
		if r.SHA256 != "" {
			s.Digest = cryptoutil.DigestSet{{Hash: crypto.SHA256}: r.SHA256}
		}
		steps = append(steps, s)
	}
	return steps
}

func writeOutputs(plat platform.Platform, result *cilockattest.Result) error {
	if result == nil {
		return nil
	}

	// cilock-action's own outputs are written last and always, empty when
	// there is nothing to report, so a value anything else put in the output
	// file under these names never survives: the runner keeps the last write.
	attestationFile, gitOID := "", ""
	if len(result.AttestationFiles) > 0 {
		attestationFile = result.AttestationFiles[0]
	}
	if len(result.GitOIDs) > 0 {
		gitOID = result.GitOIDs[0]
	}
	if err := platform.SetOutput(plat, "attestation_file", attestationFile); err != nil {
		return fmt.Errorf("failed to set attestation_file output: %w", err)
	}
	if err := platform.SetOutput(plat, "git_oid", gitOID); err != nil {
		return fmt.Errorf("failed to set git_oid output: %w", err)
	}

	// Write summary
	summary := buildSummary(result)
	if err := platform.WriteSummary(plat, summary); err != nil {
		fmt.Fprintf(os.Stderr, "::warning::failed to write summary: %v\n", err)
	}

	return nil
}

func buildSummary(result *cilockattest.Result) string {
	var sb strings.Builder
	sb.WriteString("### cilock-action Attestation\n\n")

	if len(result.GitOIDs) > 0 {
		sb.WriteString("| GitOID | Link |\n")
		sb.WriteString("|--------|------|\n")
		for _, oid := range result.GitOIDs {
			short := oid
			if len(short) > 12 {
				short = short[:12] + "..."
			}
			sb.WriteString(fmt.Sprintf("| `%s` | [View](https://web.platform.testifysec.com/attestations/%s) |\n", short, oid))
		}
	}

	if len(result.AttestationFiles) > 0 {
		sb.WriteString("\n**Attestation files:**\n")
		for _, f := range result.AttestationFiles {
			sb.WriteString(fmt.Sprintf("- `%s`\n", f))
		}
	}

	return sb.String()
}

// isRefPinned checks if an action ref is pinned to a full 40-character commit SHA.
// e.g., "actions/checkout@692973e3d937129bcbf40652eb9f2f61becf3332" is pinned,
// but "actions/checkout@v4" is not.
func isRefPinned(ref string) bool {
	atIdx := strings.LastIndex(ref, "@")
	if atIdx < 0 {
		return false
	}
	sha := ref[atIdx+1:]
	if len(sha) != 40 {
		return false
	}
	_, err := hex.DecodeString(sha)
	return err == nil
}

func parseConfig(plat platform.Platform) (*config.Config, error) {
	switch plat {
	case platform.PlatformGitHub:
		return platform.ParseGitHub()
	case platform.PlatformGitLab:
		return platform.ParseGitLab()
	default:
		return nil, fmt.Errorf("CLI mode not yet implemented — use GitHub Actions or GitLab CI")
	}
}
