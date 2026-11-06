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
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf16"
)

// File commands, as actions/runner implements them (FileCommandManager.cs).
// The runner gives every step its own empty GITHUB_ENV, GITHUB_PATH,
// GITHUB_OUTPUT and GITHUB_STATE files and reads them back when the step
// ends. cilock-action does the same for each step of the wrapped action
// (a composite run: step, a JavaScript pre/main/post, a docker container),
// so a step never writes cilock-action's own files.
//
// What a step wrote is applied the way the runner applies it:
//   - GITHUB_ENV is job-wide: it reaches every later step of the wrapped
//     action, nested actions included, and is forwarded to cilock-action's
//     own GITHUB_ENV, so the job's later steps see it as they would after
//     the action ran natively. A step's env:, the action's runs.env and
//     action-env are step overrides on the runner and win over it.
//     NODE_OPTIONS is refused, as the runner refuses it.
//   - GITHUB_PATH entries are prepended to PATH for later steps, the latest
//     first, and forwarded to cilock-action's own GITHUB_PATH.
//   - GITHUB_OUTPUT is the step's outputs: steps.<id>.outputs in a
//     composite action, the action's outputs for a JavaScript or docker
//     action.
//   - GITHUB_STATE becomes STATE_<name> for a JavaScript action's later
//     phases.
//
// A malformed file fails the step, after the entries before the bad one are
// applied, as the runner does.

// fileCommand is one file command: its variable and the runner's file prefix.
type fileCommand struct{ env, file string }

var fileCommands = []fileCommand{
	{"GITHUB_ENV", "set_env"},
	{"GITHUB_PATH", "add_path"},
	{"GITHUB_OUTPUT", "set_output"},
	{"GITHUB_STATE", "save_state"},
}

// setEnvBlockList is the runner's SetEnvFileCommand._setEnvBlockList,
// compared ignoring case.
var setEnvBlockList = []string{"NODE_OPTIONS"}

// containerFileCommandDir is where the runner mounts a container step's
// file-command directory.
const containerFileCommandDir = "/github/file_commands"

type envPair struct{ key, value string }

// stepFiles is one step's file-command directory.
type stepFiles struct{ dir string }

func newStepFiles() (*stepFiles, error) {
	dir, err := os.MkdirTemp(os.Getenv("RUNNER_TEMP"), "cilock-file-commands-*")
	if err != nil {
		return nil, fmt.Errorf("create file-command directory: %w", err)
	}
	for _, fc := range fileCommands {
		if err := os.WriteFile(filepath.Join(dir, fc.file), nil, 0o600); err != nil {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("create %s file: %w", fc.env, err)
		}
	}
	return &stepFiles{dir: dir}, nil
}

// vars are the step's file-command variables, with the files under root:
// the directory itself, or containerFileCommandDir where it is mounted.
func (f *stepFiles) vars(root string) map[string]string {
	m := make(map[string]string, len(fileCommands))
	for _, fc := range fileCommands {
		m[fc.env] = filepath.Join(root, fc.file)
		if root == containerFileCommandDir {
			m[fc.env] = root + "/" + fc.file
		}
	}
	return m
}

func (f *stepFiles) remove() { _ = os.RemoveAll(f.dir) }

// read returns a file's text as the runner's File.ReadAllText /
// ReadAllLines(UTF8) read it: a UTF-8 byte-order mark is dropped and a
// UTF-16 one decodes the rest (Windows PowerShell writes both).
func (f *stepFiles) read(file string) (string, error) {
	b, err := os.ReadFile(filepath.Join(f.dir, file))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return decodeText(b), nil
}

func decodeText(b []byte) string {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return string(b[3:])
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		order = binary.BigEndian
	default:
		return string(b)
	}
	b = b[2:]
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = order.Uint16(b[2*i:])
	}
	return string(utf16.Decode(units))
}

// setFold sets name in m as the runner's case-insensitive dictionaries do:
// the last value wins under the first spelling of the name.
func setFold(m map[string]string, name, value string) {
	for k := range m {
		if strings.EqualFold(k, name) {
			m[k] = value
			return
		}
	}
	m[name] = value
}

// jobEnv is what the steps of the wrapped action have written to GITHUB_ENV
// and GITHUB_PATH so far. It lives on the top-level runner: on GitHub both
// are job-wide.
type jobEnv struct {
	env     []envPair // in write order; a later write of a name replaces it
	prepend []string  // GITHUB_PATH entries, oldest first
}

// apply lays the job env under the step overrides: a name in protected keeps
// the value env already has. It is also the env context of expressions;
// GITHUB_PATH is not in it (see withPath).
func (j *jobEnv) apply(env []string, protected func(string) bool) []string {
	if j == nil {
		return env
	}
	env = slices.Clone(env)
	for _, p := range j.env {
		if !protected(p.key) {
			env = setEnvVar(env, p.key, p.value)
		}
	}
	return env
}

// withPath puts the GITHUB_PATH entries in front of PATH, the latest first.
// It takes a step's final environment, its own env: merged, as the runner
// prepends after merging the step's overrides.
func (j *jobEnv) withPath(env []string) []string {
	if j != nil && len(j.prepend) > 0 {
		env = slices.Clone(env)
		dirs := slices.Clone(j.prepend)
		slices.Reverse(dirs)
		path := exprContext{env: env}.getenv("PATH")
		if path != "" {
			dirs = append(dirs, path)
		}
		env = setEnvVar(env, "PATH", strings.Join(dirs, string(os.PathListSeparator)))
	}
	return env
}

// envNamesFold is whether environment variable names are case-insensitive,
// as they are on Windows (the runner's VarUtil.EnvironmentVariableKeyComparer).
var envNamesFold = runtime.GOOS == "windows"

// envNameKey is the form two variable names are compared in.
func envNameKey(name string) string {
	if envNamesFold {
		return strings.ToUpper(name)
	}
	return name
}

func (j *jobEnv) set(key, value string) {
	j.env = slices.DeleteFunc(j.env, func(p envPair) bool { return envNameKey(p.key) == envNameKey(key) })
	j.env = append(j.env, envPair{key, value})
}

func (j *jobEnv) addPath(dir string) {
	j.prepend = slices.DeleteFunc(j.prepend, func(d string) bool { return d == dir })
	j.prepend = append(j.prepend, dir)
}

// stepResult is what a step's output and state files held.
type stepResult struct {
	outputs map[string]string
	state   map[string]string
}

// processStepFiles reads a finished step's files and applies them. Each
// file is processed on its own, as the runner does; the error names every
// file that was malformed.
func (r *Runner) processStepFiles(f *stepFiles) (stepResult, error) {
	root := r.root()
	if root.job == nil {
		root.job = &jobEnv{}
	}
	res := stepResult{outputs: map[string]string{}, state: map[string]string{}}
	var errs []error
	fail := func(fc string, err error) {
		errs = append(errs, fmt.Errorf("unable to process file command '%s' successfully: %w", fc, err))
	}

	if text, err := f.read("set_env"); err != nil {
		fail("env", err)
	} else {
		pairs, perr := parseEnvFile(text)
		var forward []envPair
		for _, p := range pairs {
			if slices.ContainsFunc(setEnvBlockList, func(b string) bool { return strings.EqualFold(b, p.key) }) {
				fmt.Fprintf(r.Stderr, "::error::Can't store %s output parameter using '$GITHUB_ENV' command.\n", strings.ToUpper(p.key))
				continue
			}
			root.job.set(p.key, p.value)
			forward = append(forward, p)
		}
		if err := forwardEnv(forward); err != nil {
			fail("env", err)
		}
		if perr != nil {
			fail("env", perr)
		}
	}

	if text, err := f.read("add_path"); err != nil {
		fail("path", err)
	} else {
		var forward []string
		for _, line := range splitRunnerLines(text) {
			if line != "" {
				root.job.addPath(line)
				forward = append(forward, line)
			}
		}
		if err := forwardPath(forward); err != nil {
			fail("path", err)
		}
	}

	for _, fc := range []struct {
		file, name string
		into       map[string]string
	}{{"set_output", "output", res.outputs}, {"save_state", "state", res.state}} {
		text, err := f.read(fc.file)
		if err != nil {
			fail(fc.name, err)
			continue
		}
		pairs, perr := parseEnvFile(text)
		for _, p := range pairs {
			setFold(fc.into, p.key, p.value)
		}
		if perr != nil {
			fail(fc.name, perr)
		}
	}
	return res, errors.Join(errs...)
}

// forwardEnv appends pairs to cilock-action's own GITHUB_ENV, each in the
// heredoc form under a random delimiter the value does not hold, as
// @actions/core writes them.
func forwardEnv(pairs []envPair) error {
	path := os.Getenv("GITHUB_ENV")
	if path == "" || len(pairs) == 0 {
		return nil
	}
	var b strings.Builder
	for _, p := range pairs {
		delim, err := heredocDelimiter(p.value)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s<<%s\n%s\n%s\n", p.key, delim, p.value, delim)
	}
	return appendFile(path, b.String())
}

func forwardPath(dirs []string) error {
	path := os.Getenv("GITHUB_PATH")
	if path == "" || len(dirs) == 0 {
		return nil
	}
	return appendFile(path, strings.Join(dirs, "\n")+"\n")
}

func heredocDelimiter(value string) (string, error) {
	for range 3 {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		d := "ghadelimiter_" + hex.EncodeToString(b[:])
		if !strings.Contains(value, d) {
			return d, nil
		}
	}
	return "", errors.New("value holds every heredoc delimiter tried")
}

func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644) //nolint:gosec // G302: the runner's own file-command file
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// parseEnvFile parses a file-command file as the runner's
// EnvFileKeyValuePairs does: NAME=VALUE, or NAME<<DELIM followed by the
// value's lines and a line that is exactly DELIM, whichever of = and <<
// comes first in the line. Empty lines are skipped. On a malformed entry it
// returns the pairs before it and the runner's error.
//
// One divergence: the runner's NAME=VALUE branch tests the line, not the
// name, for emptiness, so "=v" sets a variable with an empty name. That is
// refused here; no process can be given such a variable.
func parseEnvFile(text string) ([]envPair, error) {
	var pairs []envPair
	idx := 0
	for {
		line, _, ok := readRunnerLine(text, &idx)
		if !ok {
			return pairs, nil
		}
		if line == "" {
			continue
		}
		eq, hd := strings.Index(line, "="), strings.Index(line, "<<")
		switch {
		case eq >= 0 && (hd < 0 || eq < hd):
			key, value, _ := strings.Cut(line, "=")
			if key == "" {
				return pairs, fmt.Errorf("invalid format '%s'. Name must not be empty", line)
			}
			pairs = append(pairs, envPair{key, value})
		case hd >= 0:
			key, delim, _ := strings.Cut(line, "<<")
			if key == "" || delim == "" {
				return pairs, fmt.Errorf("invalid format '%s'. Name must not be empty and delimiter must not be empty", line)
			}
			start, end := idx, idx
			for {
				l, nl, ok := readRunnerLine(text, &idx)
				if ok && l == delim {
					break
				}
				if !ok {
					return pairs, fmt.Errorf("invalid value. Matching delimiter not found '%s'", delim)
				}
				if nl == "" {
					return pairs, errors.New("invalid value. EOF marker missing new line")
				}
				end = idx - len(nl)
			}
			pairs = append(pairs, envPair{key, text[start:end]})
		default:
			return pairs, fmt.Errorf("invalid format '%s'", line)
		}
	}
}

// readRunnerLine is the runner's ReadLine: the text up to the next LF (CRLF
// on Windows) from *idx, and the newline that ended it, "" at the end of the
// text. ok is false when nothing is left.
func readRunnerLine(text string, idx *int) (line, newline string, ok bool) {
	if *idx >= len(text) {
		return "", "", false
	}
	rest := text[*idx:]
	lf := strings.IndexByte(rest, '\n')
	if lf < 0 {
		*idx = len(text)
		return rest, "", true
	}
	if runtime.GOOS == "windows" {
		if crlf := strings.Index(rest, "\r\n"); crlf >= 0 && crlf < lf {
			*idx += crlf + 2
			return rest[:crlf], "\r\n", true
		}
	}
	*idx += lf + 1
	return rest[:lf], "\n", true
}

// splitRunnerLines is the runner's File.ReadAllLines for GITHUB_PATH: lines
// split at LF, CRLF or a lone CR.
func splitRunnerLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	return lines
}
