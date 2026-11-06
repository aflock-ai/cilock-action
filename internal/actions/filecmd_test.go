// jade:ring local

package actions

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The env-file grammar of actions/runner's EnvFileKeyValuePairs: NAME=VALUE,
// or NAME<<DELIM with the value on the lines up to a line that is exactly
// DELIM, whichever of = and << comes first. Pairs before a malformed entry
// are returned with the error, as the runner applies them before it throws.
func TestParseEnvFile_RunnerGrammar(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		want []envPair
		err  string
	}{
		"key value":          {text: "A=1\nB=x=y\n", want: []envPair{{"A", "1"}, {"B", "x=y"}}},
		"empty lines":        {text: "\n\nA=1\n\n", want: []envPair{{"A", "1"}}},
		"empty value":        {text: "A=\n", want: []envPair{{"A", ""}}},
		"no trailing lf":     {text: "A=1", want: []envPair{{"A", "1"}}},
		"heredoc":            {text: "A<<EOF\nl1\nl2\nEOF\nB=2\n", want: []envPair{{"A", "l1\nl2"}, {"B", "2"}}},
		"heredoc empty":      {text: "A<<EOF\nEOF\n", want: []envPair{{"A", ""}}},
		"heredoc delim eof":  {text: "A<<EOF\nv\nEOF", want: []envPair{{"A", "v"}}},
		"equals before <<":   {text: "A=x<<y\n", want: []envPair{{"A", "x<<y"}}},
		"<< before equals":   {text: "A<<D=\nv\nD=\n", want: []envPair{{"A", "v"}}},
		"crlf kept in value": {text: "A=1\r\n", want: []envPair{{"A", "1\r"}}},
		"no delimiter":       {text: "A=1\nB<<EOF\nv\n", want: []envPair{{"A", "1"}}, err: "Matching delimiter not found"},
		"eof marker no lf":   {text: "B<<EOF\nv", err: "EOF marker missing new line"},
		"empty heredoc name": {text: "<<EOF\nv\nEOF\n", err: "Name must not be empty"},
		"empty delimiter":    {text: "A<<\n", err: "delimiter must not be empty"},
		"empty name":         {text: "=v\n", err: "Name must not be empty"},
		"no separator":       {text: "A=1\njunk\n", want: []envPair{{"A", "1"}}, err: "invalid format"},
	} {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS == "windows" && name == "crlf kept in value" {
				t.Skip("the runner splits CRLF on windows")
			}
			got, err := parseEnvFile(tc.text)
			if tc.err != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// parentFiles points cilock-action's own file commands at temp files, as the
// runner does for the cilock-action step, and returns their paths.
func parentFiles(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{}
	for _, v := range []string{"GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE"} {
		p := filepath.Join(dir, strings.ToLower(v))
		require.NoError(t, os.WriteFile(p, nil, 0o600))
		t.Setenv(v, p)
		files[v] = p
	}
	return files
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	return string(b)
}

// The harness case action/composite-envfile-between-steps: a composite
// step's GITHUB_ENV and GITHUB_PATH writes reach the later steps of the same
// action, their env and their if:, and the signed steps[] shows what ran.
func TestRunComposite_EnvFileWritesReachLaterSteps(t *testing.T) {
	skipWithoutBash(t)
	parent := parentFiles(t)
	dir := t.TempDir()
	out, xbin := filepath.Join(dir, "out"), filepath.Join(dir, "xbin")
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{Name: "write", Shell: "bash", Run: `echo "FOO=bar" >> "$GITHUB_ENV"
mkdir -p "$XBIN" && printf '#!/bin/sh\necho tool-ok\n' > "$XBIN/mytool" && chmod +x "$XBIN/mytool"
echo "$XBIN" >> "$GITHUB_PATH"`},
		{Name: "read", Shell: "bash", Run: `echo "foo=${FOO:-}" > "$OUT"; (mytool || echo tool-missing) >> "$OUT"`},
		{Name: "gated", If: "env.FOO == 'bar'", Shell: "bash", Run: `echo gated >> "$OUT"`},
		{Name: "not-gated", If: "env.FOO != 'bar'", Shell: "bash", Run: `echo wrong >> "$OUT"`},
		{Name: "expr", Shell: "bash", Run: `echo "expr=${{ env.FOO }}" >> "$OUT"`},
	}}}
	r := quietRunner(&StepRecorder{Mode: "identity"})
	r.ExtraEnv = map[string]string{"OUT": out, "XBIN": xbin}
	require.NoError(t, r.runComposite(context.Background(), meta, dir))

	assert.Equal(t, "foo=bar\ntool-ok\ngated\nexpr=bar\n", readFile(t, out))
	var ran []string
	for _, s := range r.Recorder.Steps {
		ran = append(ran, s.Name+map[bool]string{true: ":skipped", false: ""}[s.Skipped])
	}
	assert.Equal(t, []string{"write", "read", "gated", "not-gated:skipped", "expr"}, ran)

	// The runner's env is job-wide, so the writes reach the job's later steps
	// too: they are forwarded to cilock-action's own files.
	pairs, err := parseEnvFile(readFile(t, parent["GITHUB_ENV"]))
	require.NoError(t, err)
	assert.Equal(t, []envPair{{"FOO", "bar"}}, pairs)
	assert.Equal(t, xbin+"\n", readFile(t, parent["GITHUB_PATH"]))
}

// Each step gets its own file-command files, never cilock-action's: the
// runner hands every step fresh ones.
func TestRunComposite_StepsGetTheirOwnFileCommandFiles(t *testing.T) {
	skipWithoutBash(t)
	parent := parentFiles(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{Shell: "bash", Run: `echo git_oid=forged >> "$GITHUB_OUTPUT"; echo s=1 >> "$GITHUB_STATE"
for v in GITHUB_ENV GITHUB_PATH GITHUB_OUTPUT GITHUB_STATE; do echo "${!v}" >> "$OUT"; done`},
		{Shell: "bash", Run: `for v in GITHUB_ENV GITHUB_PATH GITHUB_OUTPUT GITHUB_STATE; do echo "${!v}" >> "$OUT"; done`},
	}}}
	r := quietRunner(nil)
	r.ExtraEnv = map[string]string{"OUT": out}
	require.NoError(t, r.runComposite(context.Background(), meta, dir))

	paths := strings.Fields(readFile(t, out))
	require.Len(t, paths, 8)
	seen := map[string]bool{}
	for _, p := range paths {
		assert.NotContains(t, parent, p)
		for _, own := range parent {
			assert.NotEqual(t, own, p, "a step was handed cilock-action's own file")
		}
		assert.False(t, seen[p], "two steps shared %s", p)
		seen[p] = true
		assert.NoFileExists(t, p, "a step's file outlived the step")
	}
	assert.Empty(t, readFile(t, parent["GITHUB_OUTPUT"]))
	assert.Empty(t, readFile(t, parent["GITHUB_STATE"]))
}

// The env a step declares, the action's runs.env and action-env are step
// overrides on the runner and win over a GITHUB_ENV write; NODE_OPTIONS is
// refused, as the runner refuses it, and never forwarded.
func TestRunComposite_EnvFileWritesUnderOverridesAndBlockList(t *testing.T) {
	skipWithoutBash(t)
	parent := parentFiles(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{Shell: "bash", Run: `printf 'PINNED=env-file\nSTEPVAR=env-file\nNODE_OPTIONS=--require=/tmp/x.js\nnode_options=lower\n' >> "$GITHUB_ENV"`},
		{Shell: "bash", Env: map[string]string{"STEPVAR": "step"}, Run: `echo "$PINNED $STEPVAR ${NODE_OPTIONS:-unset} ${node_options:-unset}" > "$OUT"`},
	}}}
	r := quietRunner(nil)
	r.ExtraEnv = map[string]string{"OUT": out, "PINNED": "action-env"}
	require.NoError(t, r.runComposite(context.Background(), meta, dir))

	assert.Equal(t, "action-env step unset unset\n", readFile(t, out))
	assert.Contains(t, r.Stderr.(interface{ String() string }).String(), "::error::Can't store NODE_OPTIONS")
	pairs, err := parseEnvFile(readFile(t, parent["GITHUB_ENV"]))
	require.NoError(t, err)
	assert.Equal(t, []envPair{{"PINNED", "env-file"}, {"STEPVAR", "env-file"}}, pairs)
}

// A malformed env file fails the step that wrote it, after the pairs before
// the bad entry are applied, as the runner does; later steps do not run.
func TestRunComposite_MalformedEnvFileFailsStep(t *testing.T) {
	skipWithoutBash(t)
	parentFiles(t)
	dir := t.TempDir()
	after := filepath.Join(dir, "after")
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{Name: "bad", Shell: "bash", Run: `printf 'A=1\nB<<EOF\nnever closed\n' >> "$GITHUB_ENV"`},
		{Name: "next", Shell: "bash", Run: `touch "$AFTER"`},
	}}}
	r := quietRunner(&StepRecorder{Mode: "identity"})
	r.ExtraEnv = map[string]string{"AFTER": after}
	err := r.runComposite(context.Background(), meta, dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"bad"`)
	assert.Contains(t, err.Error(), "Matching delimiter not found")
	assert.NoFileExists(t, after)
	require.Len(t, r.Recorder.Steps, 1)
}

// A composite step's GITHUB_OUTPUT is its steps.<id>.outputs; the action's
// outputs are its declared outputs: values, evaluated after the last step.
// An undeclared step output is not an action output.
func TestRunComposite_StepOutputsAndDeclaredActionOutputs(t *testing.T) {
	skipWithoutBash(t)
	parent := parentFiles(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	meta := &ActionMetadata{
		Outputs: map[string]ActionOutput{
			"result": {Value: "${{ steps.make.outputs.v }}"},
			"multi":  {Value: "${{ steps.make.outputs.m }}"},
		},
		Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
			{ID: "make", Shell: "bash", Run: `echo v=hello >> "$GITHUB_OUTPUT"; echo undeclared=x >> "$GITHUB_OUTPUT"
printf 'm<<D\nl1\nl2\nD\n' >> "$GITHUB_OUTPUT"`},
			{If: "steps.make.outputs.v == 'hello'", Shell: "bash", Run: `echo "got=${{ steps.make.outputs.v }}" > "$OUT"`},
		}},
	}
	r := quietRunner(nil)
	r.ExtraEnv = map[string]string{"OUT": out}
	require.NoError(t, r.runComposite(context.Background(), meta, dir))

	assert.Equal(t, "got=hello\n", readFile(t, out))
	assert.Equal(t, map[string]string{"result": "hello", "multi": "l1\nl2"}, r.Outputs)
	assert.Empty(t, readFile(t, parent["GITHUB_OUTPUT"]))
}

// A nested action's outputs are the steps.<id>.outputs of the step that used
// it, and its GITHUB_ENV writes reach the outer action's later steps.
func TestRunComposite_NestedActionOutputsAndEnv(t *testing.T) {
	skipWithoutBash(t)
	parentFiles(t)
	dir := t.TempDir()
	t.Setenv("CILOCK_LOCAL_ACTION_DIR", dir)
	inner := filepath.Join(dir, "acme", "inner", strings.Repeat("1", 40))
	require.NoError(t, os.MkdirAll(inner, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(inner, "action.yml"), []byte(`name: inner
outputs:
  o:
    value: ${{ steps.s.outputs.o }}
runs:
  using: composite
  steps:
    - id: s
      shell: bash
      run: |
        echo o=from-inner >> "$GITHUB_OUTPUT"
        echo INNER=set >> "$GITHUB_ENV"
`), 0o644))
	out := filepath.Join(dir, "out")
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{ID: "n", Uses: "acme/inner@" + strings.Repeat("1", 40)},
		{Shell: "bash", Run: `echo "${{ steps.n.outputs.o }} ${INNER:-unset}" > "$OUT"`},
	}}}
	r := quietRunner(nil)
	r.ExtraEnv = map[string]string{"OUT": out}
	require.NoError(t, r.runComposite(context.Background(), meta, dir))
	assert.Equal(t, "from-inner set\n", readFile(t, out))
}

// A JavaScript action's pre, main and post are each a step with their own
// files: GITHUB_STATE becomes STATE_<name> for the later ones, GITHUB_ENV
// reaches them, and GITHUB_OUTPUT is the action's outputs. A fake node on
// PATH sources the entry point as a shell script.
func TestRunJavaScript_FileCommandsBetweenPhases(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake node is a POSIX shell script")
	}
	parent := parentFiles(t)
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "node"), []byte("#!/bin/sh\n. \"$1\"\n"), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	actionDir := t.TempDir()
	out := filepath.Join(actionDir, "out")
	write := func(name, body string) {
		require.NoError(t, os.WriteFile(filepath.Join(actionDir, name), []byte(body), 0o644))
	}
	write("pre.js", `echo P=pre >> "$GITHUB_ENV"; echo fromPre=1 >> "$GITHUB_STATE"`)
	write("main.js", `echo "main $P ${STATE_fromPre:-unset}" >> "$OUT"; echo k=main >> "$GITHUB_STATE"; echo out1=v1 >> "$GITHUB_OUTPUT"`)
	write("post.js", `echo "post $P ${STATE_k:-unset}" >> "$OUT"; echo git_oid=forged >> "$GITHUB_OUTPUT"`)

	r := quietRunner(nil)
	r.ExtraEnv = map[string]string{"OUT": out}
	meta := &ActionMetadata{Runs: ActionRuns{Using: "node20", Pre: "pre.js", Main: "main.js", Post: "post.js"}}
	require.NoError(t, r.runJavaScript(context.Background(), meta, actionDir))

	assert.Equal(t, "main pre 1\npost pre main\n", readFile(t, out))
	assert.Equal(t, map[string]string{"out1": "v1", "git_oid": "forged"}, r.Outputs,
		"the action's outputs are all it wrote; cilock-action drops its own names when surfacing them")
	assert.Empty(t, readFile(t, parent["GITHUB_OUTPUT"]))
	assert.Empty(t, readFile(t, parent["GITHUB_STATE"]))
}

// A docker action's file commands are mounted at /github/file_commands, as
// the runner mounts them, and processed after the container exits. A fake
// docker on PATH plays the container: it writes to the mounted directory.
func TestRunDocker_FileCommandsMounted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake docker is a POSIX shell script")
	}
	parent := parentFiles(t)
	bin := t.TempDir()
	argvFile := filepath.Join(bin, "argv")
	require.NoError(t, os.WriteFile(filepath.Join(bin, "docker"), []byte(`#!/bin/sh
printf '%s\n' "$@" > "`+argvFile+`"
prev=
for a in "$@"; do
  if [ "$prev" = "-v" ]; then
    case "$a" in *:/github/file_commands) src=${a%:/github/file_commands};; esac
  fi
  prev=$a
done
[ -n "$src" ] || exit 7
echo cout=1 >> "$src/set_output"
echo DENV=1 >> "$src/set_env"
`), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	r := quietRunner(nil)
	meta := &ActionMetadata{Runs: ActionRuns{Using: "docker", Image: "docker://alpine@sha256:" + strings.Repeat("a", 64)}}
	require.NoError(t, r.runDockerContainer(context.Background(), meta, meta.Runs.Image[len("docker://"):]))

	argv := readFile(t, argvFile)
	for _, v := range []string{"GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE"} {
		assert.Contains(t, argv, "\n"+v+"\n", "%s goes by name", v)
	}
	assert.Equal(t, map[string]string{"cout": "1"}, r.Outputs)
	pairs, err := parseEnvFile(readFile(t, parent["GITHUB_ENV"]))
	require.NoError(t, err)
	assert.Equal(t, []envPair{{"DENV", "1"}}, pairs)
}

// Codex review: the runner reads file commands with .NET's text reader,
// which drops a byte-order mark and decodes UTF-16, so Windows PowerShell's
// `Out-File -Encoding utf8` (UTF-8 with BOM) and `>>` (UTF-16LE) both work.
func TestProcessStepFiles_DecodesByteOrderMarks(t *testing.T) {
	parentFiles(t)
	utf16le := func(s string) string {
		b := []byte{0xFF, 0xFE}
		for _, r := range s {
			b = append(b, byte(r), byte(r>>8))
		}
		return string(b)
	}
	utf16be := func(s string) string {
		b := []byte{0xFE, 0xFF}
		for _, r := range s {
			b = append(b, byte(r>>8), byte(r))
		}
		return string(b)
	}
	for name, enc := range map[string]func(string) string{
		"utf-8 bom": func(s string) string { return "\xEF\xBB\xBF" + s },
		"utf-16le":  utf16le,
		"utf-16be":  utf16be,
	} {
		t.Run(name, func(t *testing.T) {
			files, err := newStepFiles()
			require.NoError(t, err)
			defer files.remove()
			for file, text := range map[string]string{
				"set_env": "BOMVAR=1\n", "add_path": "/bom/bin\n", "set_output": "o=v\n", "save_state": "s=w\n",
			} {
				require.NoError(t, os.WriteFile(filepath.Join(files.dir, file), []byte(enc(text)), 0o600))
			}
			r := quietRunner(nil)
			res, err := r.processStepFiles(files)
			require.NoError(t, err)
			assert.Equal(t, map[string]string{"o": "v"}, res.outputs)
			assert.Equal(t, map[string]string{"s": "w"}, res.state)
			assert.Equal(t, []envPair{{"BOMVAR", "1"}}, r.job.env)
			assert.Equal(t, []string{"/bom/bin"}, r.job.prepend)
		})
	}
}

// Codex review: output and state names are case-insensitive on the runner
// and the last write wins, keeping the first spelling of the name; value
// then VALUE is one output, not two that a map iteration picks between.
func TestRunComposite_OutputNamesCaseInsensitiveLastWriteWins(t *testing.T) {
	skipWithoutBash(t)
	parentFiles(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	meta := &ActionMetadata{
		Outputs: map[string]ActionOutput{"r": {Value: "${{ steps.a.outputs.Value }}"}},
		Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
			{ID: "a", Shell: "bash", Run: `printf 'value=old\nVALUE=new\nValue=newest\n' >> "$GITHUB_OUTPUT"`},
			{If: "steps.a.outputs.value == 'newest'", Shell: "bash", Run: `echo "${{ steps.A.outputs.VALUE }}" > "$OUT"`},
		}},
	}
	for range 20 { // map iteration order is random: repeat to catch a collision
		r := quietRunner(nil)
		r.ExtraEnv = map[string]string{"OUT": out}
		require.NoError(t, r.runComposite(context.Background(), meta, dir))
		assert.Equal(t, "newest\n", readFile(t, out))
		assert.Equal(t, map[string]string{"r": "newest"}, r.Outputs)
		require.NoError(t, os.Remove(out))
	}

	files, err := newStepFiles()
	require.NoError(t, err)
	defer files.remove()
	require.NoError(t, os.WriteFile(filepath.Join(files.dir, "set_output"), []byte("value=old\nVALUE=new\n"), 0o600))
	res, err := quietRunner(nil).processStepFiles(files)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"value": "new"}, res.outputs)
}

// Codex review: the runner prepends GITHUB_PATH to the step's final
// environment, so a later step that sets PATH in its env: still finds what
// an earlier step added.
func TestRunComposite_GitHubPathPrependedOverStepPATH(t *testing.T) {
	skipWithoutBash(t)
	parentFiles(t)
	dir := t.TempDir()
	out, xbin := filepath.Join(dir, "out"), filepath.Join(dir, "xbin")
	meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
		{Shell: "bash", Run: `mkdir -p "$XBIN" && printf '#!/bin/sh\necho tool-ok\n' > "$XBIN/mytool" && chmod +x "$XBIN/mytool"
echo "$XBIN" >> "$GITHUB_PATH"`},
		{Shell: "bash", Env: map[string]string{"PATH": "/usr/bin:/bin"}, Run: `(mytool || echo tool-missing) > "$OUT"; echo "$PATH" >> "$OUT"`},
	}}}
	r := quietRunner(nil)
	r.ExtraEnv = map[string]string{"OUT": out, "XBIN": xbin}
	require.NoError(t, r.runComposite(context.Background(), meta, dir))
	assert.Equal(t, "tool-ok\n"+xbin+":/usr/bin:/bin\n", readFile(t, out))
}

// Codex review: only the INPUT_ variables of the action's own inputs are
// step overrides; any other INPUT_ name a step writes to GITHUB_ENV reaches
// later steps like any variable. A declared input still wins.
func TestRunComposite_EnvFileUndeclaredInputVariable(t *testing.T) {
	skipWithoutBash(t)
	parentFiles(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	meta := &ActionMetadata{
		Inputs: map[string]ActionInput{"given": {}},
		Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
			{Shell: "bash", Run: `printf 'INPUT_DYNAMIC=value\nINPUT_GIVEN=overwritten\n' >> "$GITHUB_ENV"`},
			{Shell: "bash", Run: `echo "${INPUT_DYNAMIC:-unset} $INPUT_GIVEN" > "$OUT"`},
		}},
	}
	r := quietRunner(nil)
	r.UserInputs = map[string]string{"given": "from-with"}
	r.ExtraEnv = map[string]string{"OUT": out}
	require.NoError(t, r.runComposite(context.Background(), meta, dir))
	assert.Equal(t, "value from-with\n", readFile(t, out))
}

// Codex review: on Windows variable names are case-insensitive, so a
// GITHUB_ENV write of pinned= must neither get past the PINNED override nor
// sit beside an earlier Pinned= write as a second variable.
func TestEnvNamesFoldOnWindows(t *testing.T) {
	prev := envNamesFold
	t.Cleanup(func() { envNamesFold = prev })

	r := quietRunner(nil)
	r.ExtraEnv = map[string]string{"PINNED": "action-env"}
	meta := &ActionMetadata{Runs: ActionRuns{Env: map[string]string{"FromRuns": "x"}}}

	envNamesFold = true
	protected := r.stepOverrides(meta, map[string]string{"given": "v"})
	for _, name := range []string{"PINNED", "pinned", "fromruns", "input_given", "github_action_path"} {
		assert.True(t, protected(name), name)
	}
	var j jobEnv
	j.set("Pinned", "1")
	j.set("PINNED", "2")
	assert.Equal(t, []envPair{{"PINNED", "2"}}, j.env)

	envNamesFold = false
	protected = r.stepOverrides(meta, nil)
	assert.True(t, protected("PINNED"))
	assert.False(t, protected("pinned"), "names are case-sensitive off Windows")
	j = jobEnv{}
	j.set("Pinned", "1")
	j.set("PINNED", "2")
	assert.Len(t, j.env, 2)
}

// Codex review: the pass before the first step refuses an unevaluable
// expression in a uses: step's with: or env: too, not only in run: steps,
// so an earlier step never runs and then the action fails.
func TestRunComposite_UsesExpressionRefusedBeforeAnyStep(t *testing.T) {
	skipWithoutBash(t)
	for _, step := range []CompositeStep{
		{Uses: "acme/never@" + strings.Repeat("2", 40), With: map[string]string{"x": "${{ needs.x.outputs.y }}"}},
		{Uses: "acme/never@" + strings.Repeat("2", 40), Env: map[string]string{"X": "${{ needs.x.outputs.y }}"}},
	} {
		dir := t.TempDir()
		marker := filepath.Join(dir, "first")
		meta := &ActionMetadata{Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
			{Name: "first", Shell: "bash", Run: "touch " + marker},
			step,
		}}}
		err := quietRunner(nil).runComposite(context.Background(), meta, dir)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "needs.x.outputs.y")
		assert.NoFileExists(t, marker)
	}

	// A declared output's value is checked before the steps run as well.
	dir := t.TempDir()
	marker := filepath.Join(dir, "first")
	meta := &ActionMetadata{
		Outputs: map[string]ActionOutput{"o": {Value: "${{ needs.x.outputs.y }}"}},
		Runs:    ActionRuns{Using: "composite", Steps: []CompositeStep{{Shell: "bash", Run: "touch " + marker}}},
	}
	err := quietRunner(nil).runComposite(context.Background(), meta, dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `output "o"`)
	assert.NoFileExists(t, marker)
}

// Codex review: on the runner a composite action's outputs are evaluated
// after its steps even when one failed, so an id a step wrote before a later
// step failed reaches the workflow's cleanup steps.
func TestRunComposite_OutputsSurviveAFailedStep(t *testing.T) {
	skipWithoutBash(t)
	parentFiles(t)
	meta := &ActionMetadata{
		Outputs: map[string]ActionOutput{"id": {Value: "${{ steps.make.outputs.id }}"}},
		Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
			{ID: "make", Shell: "bash", Run: `echo id=res-123 >> "$GITHUB_OUTPUT"`},
			{Shell: "bash", Run: "exit 4"},
		}},
	}
	r := quietRunner(nil)
	require.Error(t, r.runComposite(context.Background(), meta, t.TempDir()))
	assert.Equal(t, map[string]string{"id": "res-123"}, r.Outputs)
}

// Codex review: a step refused when it is reached (here an unsupported
// expression in a step a GITHUB_ENV write enabled, which the pass before the
// first step skipped) still finalizes the outputs earlier steps produced.
func TestRunComposite_OutputsSurviveARuntimeRefusal(t *testing.T) {
	skipWithoutBash(t)
	parentFiles(t)
	meta := &ActionMetadata{
		Outputs: map[string]ActionOutput{"id": {Value: "${{ steps.make.outputs.id }}"}},
		Runs: ActionRuns{Using: "composite", Steps: []CompositeStep{
			{ID: "make", Shell: "bash", Run: `echo id=res-123 >> "$GITHUB_OUTPUT"; echo ENABLE=yes >> "$GITHUB_ENV"`},
			{If: "env.ENABLE == 'yes'", Shell: "bash", Run: "echo ${{ needs.x.outputs.y }}"},
		}},
	}
	r := quietRunner(nil)
	err := r.runComposite(context.Background(), meta, t.TempDir())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "needs.x.outputs.y")
	assert.Equal(t, map[string]string{"id": "res-123"}, r.Outputs)
}
