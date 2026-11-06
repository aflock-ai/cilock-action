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

package actions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/aflock-ai/cilock-action/internal/scriptguard"
)

// Script capture modes, matching commandrun's ScriptCaptureMode values.
const (
	CaptureOff      = "off"
	CaptureIdentity = "identity"
	CaptureContent  = "content"
)

// StepRecord is what was recorded about one composite `run:` step.
type StepRecord struct {
	Index            int
	Name             string
	Action           string // nested action ref; empty for the wrapped action's own steps
	Shell            string
	WorkingDirectory string
	SHA256           string // hex digest of the bytes handed to the interpreter
	Script           string // the declared script, before ${{ }} substitution, under content capture only; the same bytes as SHA256 only for a step with no expressions and no shell prelude (pwsh, powershell)
	ExitCode         int
	Skipped          bool
}

// StepRecorder collects StepRecords across a composite action and any
// composite actions it nests, and holds the guard that vets bodies before they
// are embedded.
type StepRecorder struct {
	// Mode is off, identity or content. Empty means identity.
	Mode string
	// Guard, when set and Mode is content, vets each body that will be
	// embedded: every body that would run, before the first step, and
	// each body again just before its step runs.
	Guard func(step, body string, env []string) error
	Steps []StepRecord
}

// redactedMarker replaces a recorded text field the guard matched. It opens
// the field, so a reader can tell a redaction from text that merely says so.
const redactedMarker = "[redacted by the script-capture guard]"

func (rec *StepRecorder) embedsBodies() bool { return rec != nil && rec.Mode == CaptureContent }

func (rec *StepRecorder) record(r StepRecord) {
	if rec != nil {
		rec.Steps = append(rec.Steps, r)
	}
}

// scrub returns text as it will be recorded: unchanged, or redactedMarker when
// the guard finds a credential in it. Every author-supplied text field of a
// record (name, shell template, working directory, nested action ref) goes
// through it in every capture mode, because the record is signed into the
// attestation whatever the mode. A match redacts rather than refuses: the
// author did not ask for this text to be embedded. With no Guard configured
// the default guard applies, so a record is never written unvetted.
func (rec *StepRecorder) scrub(text string, env []string) string {
	if rec == nil || text == "" {
		return text
	}
	check := rec.Guard
	if check == nil {
		check = scriptguard.Check
	}
	if check("", text, env) != nil {
		return redactedMarker
	}
	return text
}

// stepRecord is the record of a run: step before it runs: its position and
// its author-supplied text, each field scrubbed.
func (r *Runner) stepRecord(i int, p plannedStep, env []string) StepRecord {
	return StepRecord{
		Index:            i,
		Name:             r.Recorder.scrub(p.name, env),
		Action:           r.Recorder.scrub(r.actionRef, env),
		Shell:            r.Recorder.scrub(effectiveShell(p.step.Shell), env),
		WorkingDirectory: r.Recorder.scrub(p.declared.WorkingDirectory, env),
	}
}

type plannedStep struct {
	step     CompositeStep // as it runs: ${{ }} substituted
	declared CompositeStep // as action.yml declares it; what the record carries
	name     string
}

// runComposite executes a composite GitHub Action by running its steps
// sequentially. As on the runner, each step's if: and ${{ }} expressions are
// evaluated just before it runs, against the env as the earlier steps' file
// commands left it (see filecmd.go) and their outputs.
func (r *Runner) runComposite(ctx context.Context, meta *ActionMetadata, actionDir string) error {
	base, ec0, err := r.actionEnv(meta, actionDir)
	if err != nil {
		return err
	}
	protected := r.stepOverrides(meta, ec0.inputs)
	steps := map[string]map[string]string{}
	current := func() ([]string, exprContext) {
		env := r.root().job.apply(base, protected)
		ec := ec0
		ec.env, ec.steps = env, steps
		return env, ec
	}
	stepName := func(i int, step CompositeStep) string {
		if step.Name != "" {
			return step.Name
		}
		return fmt.Sprintf("step-%d", i+1)
	}
	// The guard sees cilock's whole environment, not only the action's: the
	// CI OIDC credentials withheld from the action are still secrets a record
	// must not carry into the attestation.
	guard := func(name, body string, env []string) error {
		if !r.Recorder.embedsBodies() || r.Recorder.Guard == nil {
			return nil
		}
		return r.Recorder.Guard(name, body, env)
	}

	// Before anything runs, take every step that would run in the env the
	// action starts with: refuse an expression cilock-action cannot evaluate,
	// and vet the body, so neither stops the action after its first steps
	// ran. A step's file commands can change what runs, so each step is
	// evaluated and vetted again just before it runs; this pass only refuses
	// early. (An unevaluable expression in a step a GITHUB_ENV write would
	// have skipped is refused here too; the runner would have skipped it.)
	// Every step's expressions (a uses: step's with: and env: too) and the
	// declared outputs: values; only a run: step has a body to vet.
	for name, o := range meta.Outputs {
		if _, err := ec0.substitute(o.Value); err != nil {
			return fmt.Errorf("output %q: %w", name, err)
		}
	}
	for i, step := range meta.Runs.Steps {
		if step.If != "" {
			if run, _ := evaluateSimpleCondition(step.If, ec0); !run {
				continue
			}
		}
		sub, err := substituteStep(step, ec0)
		if err != nil {
			return fmt.Errorf("step %q: %w", stepName(i, step), err)
		}
		if step.Uses != "" || step.Run == "" {
			continue
		}
		if err := guard(stepName(i, step), step.Run, mergeStepEnv(slices.Concat(os.Environ(), base), sub.Env)); err != nil {
			return err
		}
	}

	// The action's outputs are its declared outputs: values, evaluated after
	// the steps, as the runner's ProcessOutputs does, also when a step
	// failed: an output an earlier step wrote (a resource id for a cleanup
	// step) survives the failure.
	setOutputs := func() error {
		_, ec := current()
		r.Outputs = make(map[string]string, len(meta.Outputs))
		var errs []error
		for name, o := range meta.Outputs {
			v, err := ec.substitute(o.Value)
			if err != nil {
				errs = append(errs, fmt.Errorf("output %q: %w", name, err))
				continue
			}
			r.Outputs[name] = v
		}
		return errors.Join(errs...)
	}

	// Every way the steps end, a failed step, a refused expression or body,
	// finalizes the outputs.
	runSteps := func() error {
		for i, declared := range meta.Runs.Steps {
			p := plannedStep{step: declared, declared: declared, name: stepName(i, declared)}
			env, ec := current()
			guardEnv := slices.Concat(os.Environ(), env)
			isRun := declared.Uses == "" && declared.Run != ""

			if declared.If != "" {
				run, warning := evaluateSimpleCondition(declared.If, ec)
				if warning != "" {
					fmt.Fprintf(r.Stderr, "::warning::cilock-action: %s\n", warning)
				}
				if !run {
					if isRun {
						rec := r.stepRecord(i, p, mergeStepEnv(guardEnv, declared.Env))
						rec.Skipped = true
						r.Recorder.record(rec)
					}
					continue
				}
			}
			step, err := substituteStep(declared, ec)
			if err != nil {
				return fmt.Errorf("step %q: %w", p.name, err)
			}
			p.step = step
			if isRun {
				// The guard vets what will be embedded: the declared script.
				if err := guard(p.name, declared.Run, mergeStepEnv(guardEnv, step.Env)); err != nil {
					return err
				}
			}

			fmt.Fprintf(r.Stderr, "::group::%s\n", p.name)

			var outputs map[string]string
			if step.Uses != "" {
				outputs, err = r.runCompositeUses(ctx, step)
			} else if isRun {
				// One byte slice is digested and handed to the shell. The record
				// embeds the declared script, never these bytes: substitution may
				// have put a secret (${{ github.token }}, a secret input) in them.
				body := scriptContents(step.Shell, step.Run)
				var code int
				var res stepResult
				code, res, err = r.execRunStepWithFiles(ctx, step, body, env)
				outputs = res.outputs
				rec := r.stepRecord(i, p, mergeStepEnv(guardEnv, step.Env))
				rec.ExitCode = code
				if r.Recorder != nil && r.Recorder.Mode != CaptureOff {
					sum := sha256.Sum256(body)
					rec.SHA256 = hex.EncodeToString(sum[:])
					if r.Recorder.embedsBodies() {
						rec.Script = p.declared.Run
					}
				}
				r.Recorder.record(rec)
			}
			if step.ID != "" {
				lower := make(map[string]string, len(outputs))
				for k, v := range outputs {
					lower[strings.ToLower(k)] = v
				}
				steps[strings.ToLower(step.ID)] = lower
			}

			fmt.Fprintf(r.Stderr, "::endgroup::\n")

			if err != nil {
				return fmt.Errorf("step %q failed: %w", p.name, err)
			}
		}
		return nil
	}
	if err := runSteps(); err != nil {
		return errors.Join(err, setOutputs())
	}
	return setOutputs()
}

// execRunStepWithFiles runs a run: step with its own file-command files and
// applies what it wrote to them. A malformed file fails the step.
func (r *Runner) execRunStepWithFiles(ctx context.Context, step CompositeStep, body []byte, env []string) (int, stepResult, error) {
	files, err := newStepFiles()
	if err != nil {
		return -1, stepResult{}, err
	}
	defer files.remove()
	// The step's own env: is merged first, then GITHUB_PATH is prepended to
	// that PATH, then the file-command variables are set over it all.
	env = r.root().job.withPath(mergeStepEnv(env, step.Env))
	step.Env = files.vars(files.dir)
	code, runErr := r.execRunStep(ctx, step, body, env)
	res, fileErr := r.processStepFiles(files)
	return code, res, errors.Join(runErr, fileErr)
}

// stepOverrides reports the names a GITHUB_ENV write does not replace: those
// buildActionEnv set over the process env. On the runner the env a step sets
// for an action (here action-env, or the step's env: for a nested action),
// the action's own runs.env, its inputs and GITHUB_ACTION_PATH are step
// overrides, laid over the job env. inputs is the action's resolved inputs
// (exprContext.inputs); any other INPUT_ name is an ordinary variable.
func (r *Runner) stepOverrides(meta *ActionMetadata, inputs map[string]string) func(string) bool {
	set := map[string]bool{envNameKey("GITHUB_ACTION_PATH"): true}
	for name := range inputs {
		set[envNameKey(inputEnvKey(name))] = true
	}
	for name := range meta.Runs.Env {
		set[envNameKey(name)] = true
	}
	for name := range r.ExtraEnv {
		set[envNameKey(name)] = true
	}
	return func(name string) bool { return set[envNameKey(name)] }
}

// substituteStep returns step with the ${{ }} expressions in its env, run,
// working-directory and with evaluated, as the runner does before the step
// starts. Its env is evaluated first and is in the env context of the rest.
//
// Substitution into run: is textual, exactly as GitHub's runner does it, so an
// input value holding $(...) is shell inside that step. That is deliberate,
// and TestRunComposite_SubstitutionIsTextualLikeGitHub is its specification:
//   - the values come from action-inputs, a with: value in the wrapping
//     workflow's own YAML, so whoever sets them already controls arbitrary
//     run: steps in that job; untrusted text only arrives if that author
//     writes it in (${{ github.event.* }}), the hazard GitHub documents for
//     native with: -> ${{ inputs.x }};
//   - the step runs after the CI credential scrub (actionEnv), so an injected
//     command holds less than it would under the native runner;
//   - the step record carries the declared script (and working-directory),
//     never the substituted text, which may hold a secret; the executed
//     bytes, an injection included, are bound by the record's digest.
//
// Escaping here instead would need per-shell quoting rules and would break
// composite actions that quote ${{ inputs.x }} themselves.
func substituteStep(step CompositeStep, ec exprContext) (CompositeStep, error) {
	var err error
	if step.Env, err = substituteMap(step.Env, ec, "env"); err != nil {
		return step, err
	}
	ec.env = mergeStepEnv(ec.env, step.Env)
	if step.Run, err = ec.substitute(step.Run); err != nil {
		return step, fmt.Errorf("run: %w", err)
	}
	if step.WorkingDirectory, err = ec.substitute(step.WorkingDirectory); err != nil {
		return step, fmt.Errorf("working-directory: %w", err)
	}
	if step.With, err = substituteMap(step.With, ec, "with"); err != nil {
		return step, err
	}
	return step, nil
}

func substituteMap(m map[string]string, ec exprContext, field string) (map[string]string, error) {
	if m == nil {
		return nil, nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		sv, err := ec.substitute(v)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", field, k, err)
		}
		out[k] = sv
	}
	return out, nil
}

// mergeStepEnv overlays a step's env: on a copy of the action env.
func mergeStepEnv(env []string, stepEnv map[string]string) []string {
	merged := slices.Clone(env)
	for k, v := range stepEnv {
		merged = setEnvVar(merged, k, v)
	}
	return merged
}

func effectiveShell(shell string) string {
	if shell == "" {
		return "bash"
	}
	return shell
}

// runCompositeUses handles a composite step that uses another action.
func (r *Runner) runCompositeUses(ctx context.Context, step CompositeStep) (map[string]string, error) {
	if r.depth >= maxCompositeDepth {
		return nil, fmt.Errorf("composite action nesting depth exceeded maximum of %d", maxCompositeDepth)
	}

	// Resolve and run the nested action
	resolved, err := Resolve(ctx, step.Uses)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve nested action %s: %w", step.Uses, err)
	}

	// Create a sub-runner with step's inputs
	subRunner := r.newSubRunner(step.With, step.Env)
	// Nested run: steps are recorded (and guarded) too, attributed to the
	// nested action. Its guard pass runs when the nested action starts.
	subRunner.Recorder = r.Recorder
	subRunner.actionRef = step.Uses

	err = subRunner.Execute(ctx, resolved)
	return subRunner.Outputs, err
}

// runCompositeRun handles a composite step that runs a shell command.
func (r *Runner) runCompositeRun(ctx context.Context, step CompositeStep, env []string) error {
	_, err := r.execRunStep(ctx, step, scriptContents(step.Shell, step.Run), env)
	return err
}

// execRunStep hands body to the step's shell and returns the exit code: the
// process's status, or -1 when it did not start or was killed by a signal.
func (r *Runner) execRunStep(ctx context.Context, step CompositeStep, body []byte, env []string) (int, error) {
	argv, cleanup, err := shellArgv(step.Shell, body)
	if err != nil {
		return -1, err
	}
	defer cleanup()

	shellCmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: runs the wrapped action's own declared shell
	shellCmd.Env = mergeStepEnv(env, step.Env)
	if step.WorkingDirectory != "" {
		shellCmd.Dir = step.WorkingDirectory
	}
	shellCmd.Stdout = r.Stdout
	shellCmd.Stderr = r.Stderr
	// The shell runs a script file, so a cancelled step's children (a sleep,
	// a deploy) would outlive a kill of the shell alone. Cancellation kills
	// the step's whole process group. No WaitDelay: it would also fail a
	// step that exited 0 leaving a background child holding its output.
	killProcessGroupOnCancel(shellCmd)

	if err := shellCmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), err
		}
		return -1, err
	}
	return 0, nil
}

// builtinShells are GitHub's commands for the shell keywords it knows
// (jobs.<job_id>.steps[*].shell), {0} being the script file. A step with no
// shell gets `bash -e {0}`; an explicit bash adds pipefail and skips the rc
// files.
var builtinShells = map[string][]string{
	"":           {"bash", "-e", "{0}"},
	"bash":       {"bash", "--noprofile", "--norc", "-eo", "pipefail", "{0}"},
	"sh":         {"sh", "-e", "{0}"},
	"pwsh":       {"pwsh", "-command", ". '{0}'"},
	"powershell": {"powershell", "-command", ". '{0}'"},
	"python":     {"python", "{0}"},
}

// scriptContents is the script file GitHub's runner writes for run under
// shell (ScriptHandlerHelpers.FixUpScriptContents), keyed like it on the
// shell's first word. pwsh and powershell get a prelude that makes a cmdlet
// error stop the script and an epilogue that exits with the last native
// command's code; without it a failing last line exits 0. cmd would get
// "@echo off" but is not a supported shell here.
func scriptContents(shell, run string) []byte {
	nl := "\n"
	if runtime.GOOS == "windows" {
		nl = "\r\n"
	}
	program, _, _ := strings.Cut(shell, " ")
	switch program {
	case "pwsh", "powershell":
		return []byte("$ErrorActionPreference = 'stop'" + nl + run + nl +
			`if ((Test-Path -LiteralPath variable:\LASTEXITCODE)) { exit $LASTEXITCODE }`)
	}
	return []byte(run)
}

// shellArgv writes body once to a 0600 temp file whose extension matches the
// shell, and returns the shell's argv with every {0} replaced by that path:
// GitHub's command for a known shell keyword, else the custom template split
// on blanks. The caller's digest is over the same body slice written here;
// the file is never re-read.
func shellArgv(shell string, body []byte) ([]string, func(), error) {
	fields, builtin := builtinShells[shell]
	if !builtin {
		fields = strings.Fields(shell)
		if !strings.Contains(shell, "{0}") || len(fields) == 0 {
			return nil, nil, fmt.Errorf("shell %q is not a supported shell and has no {0} placeholder for the script path", shell)
		}
	}

	f, err := os.CreateTemp(os.Getenv("RUNNER_TEMP"), "cilock-step-*"+scriptExtension(fields[0]))
	if err != nil {
		return nil, nil, fmt.Errorf("create step script: %w", err)
	}
	path := f.Name()
	cleanup := func() { _ = os.Remove(path) }
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		cleanup()
		return nil, nil, fmt.Errorf("write step script: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("write step script: %w", err)
	}

	argv := make([]string, len(fields))
	for i, field := range fields {
		argv[i] = strings.ReplaceAll(field, "{0}", path)
	}
	return argv, cleanup, nil
}

// scriptExtension picks the temp script's extension from the shell program:
// some interpreters (pwsh, cmd) refuse a file without theirs.
func scriptExtension(program string) string {
	base := strings.ToLower(filepath.Base(program))
	switch {
	case strings.HasPrefix(base, "python"):
		return ".py"
	case base == "pwsh" || base == "powershell":
		return ".ps1"
	case base == "cmd":
		return ".cmd"
	case base == "node":
		return ".js"
	default:
		return ".sh"
	}
}

// evaluateSimpleCondition handles basic if conditions from composite action steps.
// Returns (result, warning). Warning is non-empty if the expression couldn't be fully evaluated.
// Supports: always(), success(), failure(), true/false, env.*, and
// ${{ inputs.X == 'value' }} / ${{ inputs.X != 'value' }} expressions.
func evaluateSimpleCondition(condition string, ec exprContext) (bool, string) {
	condition = strings.TrimSpace(condition)

	// Strip ${{ }} wrapper if present
	if strings.HasPrefix(condition, "${{") && strings.HasSuffix(condition, "}}") {
		condition = strings.TrimSpace(condition[3 : len(condition)-2])
	}

	// Always/never
	if strings.EqualFold(condition, "always()") {
		return true, ""
	}
	if strings.EqualFold(condition, "false") {
		return false, ""
	}
	if strings.EqualFold(condition, "true") {
		return true, ""
	}

	// Check for success()/failure() — in our context, previous steps succeeded
	if strings.EqualFold(condition, "success()") {
		return true, ""
	}
	if strings.EqualFold(condition, "failure()") {
		return false, ""
	}

	// Comparison expressions must be evaluated BEFORE bare env.* checks,
	// otherwise env.X == 'value' gets intercepted by the env existence check.
	for _, op := range []string{"!=", "=="} {
		if strings.Contains(condition, op) {
			parts := strings.SplitN(condition, op, 2)
			if len(parts) == 2 {
				lhs := strings.TrimSpace(parts[0])
				rhs := strings.TrimSpace(parts[1])

				lhsVal, lhsUnsupported := resolveContextRef(lhs, ec)
				rhsVal, rhsUnsupported := resolveContextRef(rhs, ec)

				// Unsupported context refs (e.g. github.*) resolve to their raw
				// string, making any comparison meaningless. Short-circuit to
				// false so the step is safely skipped.
				if lhsUnsupported || rhsUnsupported {
					warning := fmt.Sprintf("condition %q uses unsupported context reference — step will be skipped (only inputs.*, env.*, github.*/runner.* fields the runner exports, and literals are supported)", condition)
					return false, warning
				}

				// GitHub compares strings ignoring case.
				if op == "==" {
					return strings.EqualFold(lhsVal, rhsVal), ""
				}
				return !strings.EqualFold(lhsVal, rhsVal), ""
			}
		}
	}

	// Bare env.* existence check (no comparison operator)
	if strings.Contains(condition, "env.") {
		parts := strings.SplitN(condition, "env.", 2)
		if len(parts) == 2 {
			varName := strings.TrimSpace(parts[1])
			varName = strings.Trim(varName, "\"' })")
			return ec.getenv(varName) != "", ""
		}
	}

	// Default: skip unrecognized expressions (fail-safe)
	return false, fmt.Sprintf("unrecognized condition %q — skipping step (only always(), success(), failure(), true, false, env.*, inputs.* comparisons are supported)", condition)
}

// resolveContextRef resolves one operand of an expression: a string literal,
// a boolean or number, or a context reference read from ec. unsupported is
// true for a reference ec cannot evaluate, and the raw ref is returned.
func resolveContextRef(ref string, ec exprContext) (string, bool) {
	ref = strings.TrimSpace(ref)

	if lit, ok := stringLiteral(ref); ok {
		return lit, false
	}

	// Boolean literals — return as-is (these are valid expression values,
	// not unresolvable context references)
	lower := strings.ToLower(ref)
	if lower == "true" || lower == "false" {
		return lower, false
	}
	if lower == "null" {
		return "", false
	}

	// Numeric literals — return as-is
	if _, err := strconv.ParseFloat(ref, 64); err == nil {
		return ref, false
	}

	if v, ok := ec.lookup(ref); ok {
		return v, false
	}
	return ref, true
}
