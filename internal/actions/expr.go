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
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// exprContext is what a ${{ }} expression in a wrapped action can read: the
// action's inputs (from action-inputs over action.yml defaults), its env, and
// the github/runner fields the runner mirrors into env.
type exprContext struct {
	inputs     map[string]string // keyed by lowercased name: input names are case-insensitive
	env        []string          // KEY=VALUE; a later entry wins
	actionPath string
	steps      map[string]map[string]string // steps.<id>.outputs of earlier steps, id and name lowercased: context keys are case-insensitive
}

func (c exprContext) getenv(name string) string {
	v := ""
	prefix := name + "="
	for _, e := range c.env {
		if strings.HasPrefix(e, prefix) {
			v = e[len(prefix):]
		}
	}
	return v
}

// githubEnvFields are the github.* fields the runner also exports as
// GITHUB_<FIELD>, which a job's env cannot override.
var githubEnvFields = map[string]bool{
	"workspace": true, "repository": true, "repository_owner": true, "sha": true,
	"ref": true, "ref_name": true, "ref_type": true, "head_ref": true, "base_ref": true,
	"server_url": true, "api_url": true, "graphql_url": true, "run_id": true,
	"run_number": true, "run_attempt": true, "actor": true, "triggering_actor": true,
	"event_name": true, "event_path": true, "job": true, "workflow": true,
}

var runnerEnvFields = map[string]bool{
	"os": true, "arch": true, "name": true, "temp": true, "tool_cache": true, "debug": true,
}

// lookup resolves a context reference such as inputs.msg or github.sha.
// ok is false when the reference is outside what cilock-action can evaluate.
func (c exprContext) lookup(ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	if parts := strings.Split(ref, "."); len(parts) == 4 && strings.EqualFold(parts[0], "steps") && strings.EqualFold(parts[2], "outputs") {
		if !identPattern.MatchString(parts[1]) || !identPattern.MatchString(parts[3]) {
			return "", false
		}
		// An output a step did not set, or a step that did not run, is the
		// empty string, as on the runner.
		return c.steps[strings.ToLower(parts[1])][strings.ToLower(parts[3])], true
	}
	ctxName, field, found := strings.Cut(ref, ".")
	if !found || !identPattern.MatchString(field) {
		return "", false
	}
	switch strings.ToLower(ctxName) {
	case "inputs":
		return c.inputs[strings.ToLower(field)], true
	case "env":
		return c.getenv(field), true
	case "github":
		field = strings.ToLower(field)
		switch {
		case field == "action_path":
			return c.actionPath, c.actionPath != ""
		case field == "token":
			// The job token reaches cilock-action only when the workflow
			// puts it in GITHUB_TOKEN; without it there is nothing to read.
			v := c.getenv("GITHUB_TOKEN")
			return v, v != ""
		case githubEnvFields[field]:
			return c.getenv("GITHUB_" + strings.ToUpper(field)), true
		}
	case "runner":
		field = strings.ToLower(field)
		if runnerEnvFields[field] {
			return c.getenv("RUNNER_" + strings.ToUpper(field)), true
		}
	}
	return "", false
}

// evalValue evaluates the expression inside one ${{ }}: a context
// reference, a literal, or a || chain of them, which yields the first truthy
// operand, else the last.
func (c exprContext) evalValue(expr string) (string, error) {
	var last string
	for _, operand := range splitTopLevel(expr, "||") {
		v, unsupported := resolveContextRef(operand, c)
		if unsupported {
			return "", fmt.Errorf("expression %q: %q is not something cilock-action can evaluate (supported: inputs.*, env.*, steps.<id>.outputs.*, github.%s, runner.*, literals, ||)", expr, strings.TrimSpace(operand), "{token,action_path,sha,ref,...}")
		}
		last = v
		if truthy(operand, v) {
			return v, nil
		}
	}
	return last, nil
}

// truthy is GitHub's truthiness for an operand: the literals false, null and
// a zero number are falsy, as is an empty string. Every context value is a
// string, so "false" or "0" read from an input or env is truthy.
func truthy(operand, value string) bool {
	if value == "" {
		return false
	}
	lit := strings.ToLower(strings.TrimSpace(operand))
	if lit == "false" || lit == "null" {
		return false
	}
	if f, err := strconv.ParseFloat(lit, 64); err == nil && f == 0 {
		return false
	}
	return true
}

// identPattern is a context property name. Anything else (an operator, an
// index, a nested property) is not a plain reference.
var identPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// substitute replaces every ${{ expr }} in text with its value, once, the
// way the runner does before a step runs: textually, so a value is not
// itself re-scanned for ${{ }}, and is not quoted for whatever reads text
// next (a shell, for a run: body). An expression it cannot evaluate, or one
// left unterminated, is an error, never left in the text.
func (c exprContext) substitute(text string) (string, error) {
	var out strings.Builder
	for {
		open := strings.Index(text, "${{")
		if open < 0 {
			out.WriteString(text)
			return out.String(), nil
		}
		out.WriteString(text[:open])
		body := text[open+3:]
		end := exprEnd(body)
		if end < 0 {
			return "", fmt.Errorf("unterminated expression %q", text[open:])
		}
		v, err := c.evalValue(body[:end])
		if err != nil {
			return "", err
		}
		out.WriteString(v)
		text = body[end+2:]
	}
}

// exprEnd returns the index of the "}}" that closes an expression body, or
// -1. A "}}" inside a single-quoted literal does not close it; GitHub's
// literals are single-quoted, a doubled quote standing for one, which toggling on every
// quote handles.
func exprEnd(body string) int {
	inQuote := false
	for i := 0; i < len(body); i++ {
		switch {
		case body[i] == '\'':
			inQuote = !inQuote
		case !inQuote && strings.HasPrefix(body[i:], "}}"):
			return i
		}
	}
	return -1
}

// stringLiteral parses a whole operand as one GitHub string literal:
// single-quoted, with ” standing for a quote. A double-quoted operand with
// no quote inside is accepted as before. Anything with expression syntax
// after the closing quote is not a literal.
func stringLiteral(op string) (string, bool) {
	if len(op) < 2 {
		return "", false
	}
	switch q := op[0]; {
	case q == '\'' && op[len(op)-1] == '\'':
		inner := op[1 : len(op)-1]
		if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
			return "", false
		}
		return strings.ReplaceAll(inner, "''", "'"), true
	case q == '"' && op[len(op)-1] == '"':
		inner := op[1 : len(op)-1]
		return inner, !strings.Contains(inner, `"`)
	}
	return "", false
}

// splitTopLevel splits s on sep outside single-quoted literals.
func splitTopLevel(s, sep string) []string {
	var parts []string
	inQuote := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\'':
			inQuote = !inQuote
		case !inQuote && strings.HasPrefix(s[i:], sep):
			parts = append(parts, s[start:i])
			start = i + len(sep)
			i += len(sep) - 1
		}
	}
	return append(parts, s[start:])
}
