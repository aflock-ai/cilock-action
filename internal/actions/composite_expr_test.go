// jade:ring local

package actions

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testExprContext is an expression context over the process env with the
// given inputs.
func testExprContext(inputs map[string]string) exprContext {
	ec := exprContext{inputs: map[string]string{}, env: os.Environ()}
	for k, v := range inputs {
		ec.inputs[strings.ToLower(k)] = v
	}
	return ec
}

func skipWithoutBash(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("bash steps")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not on PATH")
	}
}

func inputRunner(inputs map[string]string) *Runner {
	r := NewRunner(inputs, nil)
	r.Stdout, r.Stderr = &strings.Builder{}, &strings.Builder{}
	return r
}

// The harness repro (action/composite-if-uses-action-inputs): if: read
// cilock-action's own INPUT_* instead of the wrapped action's inputs, and
// ${{ inputs.msg }} in a run: body reached bash unsubstituted.
func TestRunComposite_IfAndRunReadActionInputs(t *testing.T) {
	skipWithoutBash(t)
	dir := t.TempDir()
	meta := &ActionMetadata{
		Inputs: map[string]ActionInput{"dry-run": {Default: "false"}, "msg": {Default: "dflt"}},
		Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
			{Name: "deploy", If: "inputs.dry-run != 'true'", Run: `echo deployed > "$DEPLOY_MARKER"`, Shell: "bash"},
			{Name: "expr", Run: `echo "msg=${{ inputs.msg }}" > "$EXPR_OUT"`, Shell: "bash"},
		}},
	}
	for _, tc := range []struct {
		inputs   map[string]string
		deployed bool
		wantExpr string
	}{
		{map[string]string{"dry-run": "true", "msg": "hello"}, false, "msg=hello"},
		{nil, true, "msg=dflt"},
	} {
		marker, out := filepath.Join(dir, "deployed"), filepath.Join(dir, "expr")
		_ = os.Remove(marker)
		t.Setenv("DEPLOY_MARKER", marker)
		t.Setenv("EXPR_OUT", out)
		// cilock-action's own input of the same name must not leak in.
		t.Setenv("INPUT_DRY-RUN", "true")
		t.Setenv("INPUT_MSG", "wrapper")

		require.NoError(t, inputRunner(tc.inputs).runComposite(context.Background(), meta, dir))
		_, err := os.Stat(marker)
		assert.Equal(t, tc.deployed, err == nil, "inputs %v: deploy step ran", tc.inputs)
		got, err := os.ReadFile(out)
		require.NoError(t, err)
		assert.Equal(t, tc.wantExpr, strings.TrimSpace(string(got)))
	}
}

// GitHub substitutes ${{ }} into a run: body as text before the shell sees
// it, so an input carrying shell syntax is shell syntax (the documented
// script-injection hazard). cilock-action must behave the same, neither
// quoting the value (changing what working actions do) nor re-expanding a
// ${{ }} that arrives inside a value.
func TestRunComposite_SubstitutionIsTextualLikeGitHub(t *testing.T) {
	skipWithoutBash(t)
	dir := t.TempDir()
	injected := filepath.Join(dir, "injected")
	out := filepath.Join(dir, "out")
	t.Setenv("CILOCK_TEST_SECRET", "s3cr3t")
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{Run: `echo "${{ inputs.title }}" > ` + out, Shell: "bash"},
		{Run: `printf '%s' '${{ inputs.nested }}' >> ` + out, Shell: "bash"},
	}}}
	inputs := map[string]string{
		"title":  "$(touch " + injected + ")",
		"nested": "${{ env.CILOCK_TEST_SECRET }}",
	}
	require.NoError(t, inputRunner(inputs).runComposite(context.Background(), meta, dir))

	assert.FileExists(t, injected, "the value is shell syntax, as on GitHub")
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, "\n${{ env.CILOCK_TEST_SECRET }}", string(got), "a ${{ }} inside a value is not evaluated again")
}

// An expression cilock-action cannot evaluate is refused before any step
// runs, never handed to the shell as literal text.
func TestRunComposite_UnevaluableExpressionRefusedBeforeAnyStep(t *testing.T) {
	skipWithoutBash(t)
	for _, body := range []string{"echo ${{ needs.x.outputs.y }}", "echo ${{\n  needs.x.outputs.y\n}}"} {
		dir := t.TempDir()
		first := filepath.Join(dir, "first")
		meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
			{Name: "first", Run: "touch " + first, Shell: "bash"},
			{Name: "second", Run: body, Shell: "bash"},
		}}}
		err := inputRunner(nil).runComposite(context.Background(), meta, dir)
		require.Error(t, err, body)
		assert.Contains(t, err.Error(), "needs.x.outputs.y")
		assert.NoFileExists(t, first, body)
	}
}

func TestExprContext_Substitute(t *testing.T) {
	ec := exprContext{
		inputs:     map[string]string{"msg": "hi", "empty": "", "f": "false", "zero": "0"},
		env:        []string{"GITHUB_SHA=abc", "RUNNER_OS=Linux", "FOO=bar", "GITHUB_TOKEN=tok"},
		actionPath: "/a/p",
	}
	for in, want := range map[string]string{
		"${{ inputs.msg }}":                  "hi",
		"${{inputs.MSG}}":                    "hi",
		"${{ inputs.empty || 'fallback' }}":  "fallback",
		"${{ inputs.empty || env.FOO }}":     "bar",
		"${{ 'a || b' }}":                    "a || b",
		"${{ 'it''s' }}":                     "it's",
		"${{ false || 'fallback' }}":         "fallback",
		"${{ 0 || 'fallback' }}":             "fallback",
		"${{ null || 'fallback' }}":          "fallback",
		"${{ 'false' || 'fallback' }}":       "false",
		"${{ inputs.f || 'fallback' }}":      "false",
		"${{ inputs.zero || 'fallback' }}":   "0",
		"${{ github.action_path }}/run.sh":   "/a/p/run.sh",
		"${{ github.sha }}-${{ runner.os }}": "abc-Linux",
		"${{ github.token }}":                "tok",
		"no expressions":                     "no expressions",
	} {
		got, err := ec.substitute(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"${{ 'a' == 'b' }}", "${{ 'a' && 'b' }}", "${{ 'a'.b }}", "${{\n  needs.x.outputs.y\n}}", "${{ inputs.msg == 'hi' }}", "${{ !inputs.msg }}", "${{ inputs.a.b }}", "${{ steps.a.outcome }}", "${{ steps.a.outputs.b.c }}", "${{ matrix.os }}", "${{ github.event.number }}", "${{ secrets.X }}"} {
		_, err := ec.substitute(in)
		assert.Error(t, err, in)
	}
	_, err := exprContext{}.substitute("${{ github.token }}")
	assert.Error(t, err, "no GITHUB_TOKEN: github.token cannot be evaluated")
}

// The harness repro (action/js-hyphenated-input-delivered): inputs were
// exported as INPUT_FETCH_DEPTH, which @actions/core never reads, and
// cilock-action's own INPUT_* (step, key) reached the wrapped action.
func TestBuildActionEnv_InputsAsTheRunnerExportsThem(t *testing.T) {
	t.Setenv("INPUT_STEP", "build")
	t.Setenv("INPUT_KEY", "/path/to/signing.key")
	meta := &ActionMetadata{Inputs: map[string]ActionInput{
		"fetch-depth": {Default: "1"},
		"my input":    {Default: "spaced"},
		"key":         {},
	}}
	env := mustBuildEnv(t, meta, "", map[string]string{"fetch-depth": "0"}, nil)

	v, ok := findEnvVar(env, "INPUT_FETCH-DEPTH")
	assert.True(t, ok)
	assert.Equal(t, "0", v)
	v, _ = findEnvVar(env, "INPUT_MY_INPUT")
	assert.Equal(t, "spaced", v)
	for _, leaked := range []string{"INPUT_STEP", "INPUT_KEY", "INPUT_FETCH_DEPTH"} {
		_, ok := findEnvVar(env, leaked)
		assert.False(t, ok, "%s in the wrapped action's env", leaked)
	}
}

// actions/checkout's token default is ${{ github.token }}. It is evaluated,
// or refused when cilock-action cannot know the value, never exported as
// the literal expression.
func TestBuildActionEnv_DefaultExpressionsEvaluatedOrRefused(t *testing.T) {
	meta := &ActionMetadata{Inputs: map[string]ActionInput{
		"token":      {Default: "${{ github.token }}"},
		"repository": {Default: "${{ github.repository }}"},
	}}
	t.Setenv("GITHUB_REPOSITORY", "acme/app")
	t.Setenv("GITHUB_TOKEN", "")

	_, err := BuildActionEnv(meta, "", nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"token"`)

	env := mustBuildEnv(t, meta, "", map[string]string{"token": "given"}, nil)
	v, _ := findEnvVar(env, "INPUT_TOKEN")
	assert.Equal(t, "given", v, "an input that is given never evaluates its default")
	v, _ = findEnvVar(env, "INPUT_REPOSITORY")
	assert.Equal(t, "acme/app", v)

	t.Setenv("GITHUB_TOKEN", "ghs_job")
	env = mustBuildEnv(t, meta, "", nil, nil)
	v, _ = findEnvVar(env, "INPUT_TOKEN")
	assert.Equal(t, "ghs_job", v)
	for _, e := range env {
		assert.NotContains(t, e, "${{", "literal expression exported")
	}
}

// The same repro end to end through node and the exact getInput rule.
func TestRunJavaScript_GetInputSeesHyphenatedInput(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not on PATH")
	}
	dir := t.TempDir()
	dump := filepath.Join(dir, "dump.json")
	js := `const fs=require('fs');
function getInput(n){return (process.env['INPUT_'+n.replace(/ /g,'_').toUpperCase()]||'').trim();}
fs.writeFileSync(process.env.DUMP, JSON.stringify({fd:getInput('fetch-depth'), step:getInput('step')}));`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.js"), []byte(js), 0o644))
	t.Setenv("DUMP", dump)
	t.Setenv("INPUT_STEP", "wrapper-step")
	meta := &ActionMetadata{Inputs: map[string]ActionInput{"fetch-depth": {Default: "1"}},
		Runs: ActionRuns{Using: "node20", Main: "index.js"}}
	require.NoError(t, inputRunner(map[string]string{"fetch-depth": "0"}).runJavaScript(context.Background(), meta, dir))

	var got map[string]string
	b, err := os.ReadFile(dump)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, map[string]string{"fd": "0", "step": ""}, got)
}

// The harness repro (action/composite-bash-pipefail): shell: bash ran
// `bash -e -c`, so `false | cat` passed. GitHub runs
// `bash --noprofile --norc -eo pipefail {0}`.
func TestRunComposite_BashIsPipefailLikeGitHub(t *testing.T) {
	skipWithoutBash(t)
	dir := t.TempDir()
	after := filepath.Join(dir, "after")
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{Name: "pipefail", Run: "false | cat\necho after > " + after, Shell: "bash"},
	}}}
	err := inputRunner(nil).runComposite(context.Background(), meta, dir)
	require.Error(t, err)
	assert.NoFileExists(t, after)
}

func TestShellArgv_GitHubDefaults(t *testing.T) {
	t.Setenv("RUNNER_TEMP", t.TempDir())
	for shell, want := range map[string]string{
		"":           "bash -e {0}",
		"bash":       "bash --noprofile --norc -eo pipefail {0}",
		"sh":         "sh -e {0}",
		"pwsh":       "pwsh -command . '{0}'",
		"powershell": "powershell -command . '{0}'",
		"python":     "python {0}",
		"perl {0}":   "perl {0}",
	} {
		argv, cleanup, err := shellArgv(shell, []byte("body"))
		require.NoError(t, err, shell)
		path := argv[len(argv)-1]
		if strings.HasPrefix(path, ". '") {
			path = strings.TrimSuffix(strings.TrimPrefix(path, ". '"), "'")
		}
		b, err := os.ReadFile(path)
		require.NoError(t, err, shell)
		assert.Equal(t, "body", string(b))
		assert.Equal(t, want, strings.ReplaceAll(strings.Join(argv, " "), path, "{0}"), shell)
		cleanup()
	}
}

// Codex review: an action-yml default copying a withheld CI OIDC credential
// (by name, or by value through any env alias) must not reach the action.
func TestActionEnv_ExpressionsCannotCopyWithheldOIDC(t *testing.T) {
	const tok = "oidc-request-token-value"
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", tok)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.example/req")
	meta := &ActionMetadata{
		Inputs: map[string]ActionInput{"t": {Default: "${{ env.ACTIONS_ID_TOKEN_REQUEST_TOKEN }}"}},
		Runs:   ActionRuns{Env: map[string]string{"COPY": "${{ env.ACTIONS_ID_TOKEN_REQUEST_TOKEN }}"}},
	}
	env, ec, err := inputRunner(nil).actionEnv(meta, t.TempDir())
	require.NoError(t, err)
	for _, e := range env {
		assert.NotContains(t, e, tok)
	}
	assert.NotContains(t, ec.inputs["t"], tok)
	got, err := ec.substitute("${{ env.ACTIONS_ID_TOKEN_REQUEST_TOKEN }}")
	require.NoError(t, err)
	assert.Empty(t, got)
}

// Codex review: cancelling a step must stop the commands it started, not
// only its shell. The child's side effect would land after cancellation.
func TestRunComposite_CancellationKillsStepChildren(t *testing.T) {
	skipWithoutBash(t)
	if runtime.GOOS == "windows" {
		t.Skip("process groups")
	}
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	late := filepath.Join(dir, "late")
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{Run: "(touch " + ready + "; sleep 0.5; touch " + late + ") &\nsleep 30", Shell: "bash"},
	}}}
	// Cancel only once the child is running, so the test cannot pass by
	// cancelling before bash started it. The child would touch late 500ms
	// after ready: waiting 1s after the cancel puts the check well past the
	// moment a surviving child writes.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- inputRunner(nil).runComposite(ctx, meta, dir) }()
	require.Eventually(t, func() bool { _, err := os.Stat(ready); return err == nil }, 5*time.Second, 5*time.Millisecond,
		"the step's child never started")
	cancel()
	require.Error(t, <-done)
	time.Sleep(time.Second)
	assert.NoFileExists(t, late, "a child of the cancelled step kept running")
}

// Codex review: a step that exits 0 while a background child still holds
// its output succeeds, as before; only cancellation kills.
func TestRunComposite_BackgroundChildDoesNotFailStep(t *testing.T) {
	skipWithoutBash(t)
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{Run: "sleep 3 &\necho started", Shell: "bash"},
	}}}
	require.NoError(t, inputRunner(nil).runComposite(context.Background(), meta, t.TempDir()))
}

// Codex review: an input the caller supplies whose value is a withheld
// credential (a CI-issued JWT, or the value of a scrubbed variable) must
// not reach the action through ${{ inputs.* }} either.
func TestActionEnv_SuppliedCredentialInputWithheldFromExpressions(t *testing.T) {
	const reqTok = "oidc-request-token-value"
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", reqTok)
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://token.actions.githubusercontent.com"}`))
	jwt := "eyJhbGciOiJSUzI1NiJ9." + payload + ".c2ln"
	r := inputRunner(map[string]string{"jwt": jwt, "copy": reqTok, "plain": "ok"})
	env, ec, err := r.actionEnv(&ActionMetadata{}, t.TempDir())
	require.NoError(t, err)
	for _, e := range env {
		assert.NotContains(t, e, jwt)
		assert.NotContains(t, e, reqTok)
	}
	for _, expr := range []string{"${{ inputs.jwt }}", "${{ inputs.copy }}"} {
		got, err := ec.substitute(expr)
		require.NoError(t, err)
		assert.Empty(t, got, expr)
	}
	got, _ := ec.substitute("${{ inputs.plain }}")
	assert.Equal(t, "ok", got)
}

// Codex review: a runs.env entry overwriting INPUT_JWT before the scrub ran
// left the JWT in inputs, for ${{ inputs.jwt }} and docker runs.args.
func TestActionEnv_RunsEnvOverwriteCannotLaunderCredentialInput(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://token.actions.githubusercontent.com"}`))
	jwt := "eyJhbGciOiJSUzI1NiJ9." + payload + ".c2ln"
	meta := &ActionMetadata{Runs: ActionRuns{
		Env:  map[string]string{"INPUT_JWT": "masked", "COPY": "${{ inputs.jwt }}"},
		Args: []string{"${{ inputs.jwt }}"},
	}}
	env, ec, err := inputRunner(map[string]string{"jwt": jwt}).actionEnv(meta, t.TempDir())
	require.NoError(t, err)
	for _, e := range env {
		assert.NotContains(t, e, jwt)
	}
	got, err := ec.substitute("${{ inputs.jwt }}")
	require.NoError(t, err)
	assert.Empty(t, got)
}

// Codex review: the record names an input the first scrub withheld, though
// runs.env overwrote its variable before the final pass.
func TestActionEnv_RecordNamesInputWithheldByFirstScrub(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://token.actions.githubusercontent.com"}`))
	jwt := "eyJhbGciOiJSUzI1NiJ9." + payload + ".c2ln"
	meta := &ActionMetadata{Runs: ActionRuns{Env: map[string]string{"INPUT_JWT": "masked"}}}
	r := inputRunner(map[string]string{"jwt": jwt})
	_, _, err := r.actionEnv(meta, t.TempDir())
	require.NoError(t, err)
	require.NotNil(t, r.ChildEnv())
	assert.Contains(t, r.ChildEnv().Scrubbed, "INPUT_JWT")
}

// A substituted secret (${{ github.token }}, a secret-valued input) must not
// reach the signed step record: the record carries the declared script and
// binds the executed bytes by digest only (incident #17272's leak class).
func TestRunComposite_RecordKeepsDeclaredScriptDigestsExecuted(t *testing.T) {
	skipWithoutBash(t)
	const token = "ghs_jobtoken_0123456789abcdef"
	const secretIn = "input-secret-value-9876"
	t.Setenv("GITHUB_TOKEN", token)
	steps := []CompositeStep{
		{Name: "tok", Run: "echo ${{ github.token }} > /dev/null", Shell: "bash"},
		{Name: "in", Run: "echo '${{ inputs.pw }}' > /dev/null", Shell: "bash", WorkingDirectory: "${{ github.action_path }}"},
	}
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: steps}}
	r := inputRunner(map[string]string{"pw": secretIn})
	r.Recorder = &StepRecorder{Mode: CaptureContent}
	dir := t.TempDir()
	require.NoError(t, r.runComposite(context.Background(), meta, dir))

	require.Len(t, r.Recorder.Steps, 2)
	encoded, err := json.Marshal(r.Recorder.Steps)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), token)
	assert.NotContains(t, string(encoded), secretIn)

	executed := []string{"echo " + token + " > /dev/null", "echo '" + secretIn + "' > /dev/null"}
	for i, rec := range r.Recorder.Steps {
		assert.Equal(t, steps[i].Run, rec.Script, "declared script recorded")
		sum := sha256.Sum256([]byte(executed[i]))
		assert.Equal(t, hex.EncodeToString(sum[:]), rec.SHA256, "digest binds the executed bytes")
	}
	assert.Equal(t, "${{ github.action_path }}", r.Recorder.Steps[1].WorkingDirectory)
}

func TestExprContext_DelimitersAreQuoteAware(t *testing.T) {
	ec := exprContext{inputs: map[string]string{"cfg": "x", "none": ""}}
	for in, want := range map[string]string{
		"${{ '}}' }}":                                "}}",
		"a ${{ '{ }' }} b":                           "a { } b",
		"${{ 'it''s }}' }}":                          "it's }}",
		`${{ inputs.cfg || '{"a":{"b":1}}' }}`:       "x",
		`${{ inputs.none || '{"a":{"b":1}}' }} tail`: `{"a":{"b":1}} tail`,
		"${{ inputs.cfg }}${{ inputs.cfg }}":         "xx",
	} {
		got, err := ec.substitute(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	_, err := ec.substitute("${{ 'unterminated }}")
	assert.Error(t, err)
	_, err = ec.substitute("${{ inputs.cfg ")
	assert.Error(t, err)
}
