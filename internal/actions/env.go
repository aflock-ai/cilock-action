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
	"os"
	"slices"
	"strings"
)

// BuildActionEnv creates the environment variable slice for running an action.
// It includes: current process env minus its INPUT_* (cilock-action's own
// inputs), INPUT_* from action defaults + user overrides, GITHUB_ACTION_PATH,
// and any additional env vars.
func BuildActionEnv(meta *ActionMetadata, actionDir string, userInputs, extraEnv map[string]string) ([]string, error) {
	env, _, _, err := buildActionEnv(meta, actionDir, userInputs, extraEnv, func(e []string) []string { return e })
	return env, err
}

// buildActionEnv is BuildActionEnv plus the expression context the action's
// own ${{ }} expressions are evaluated in. Every value the runner would
// evaluate (input defaults, runs.env) is evaluated here, or refused. The env
// context and the supplied inputs pass through scrub before anything is
// evaluated or laid over them, so neither an expression nor a runs.env
// override can carry a credential the action is denied. withheld is the
// values scrub removed.
func buildActionEnv(meta *ActionMetadata, actionDir string, userInputs, extraEnv map[string]string, scrub func([]string) []string) (_ []string, _ exprContext, withheld map[string]bool, _ error) {
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "INPUT_") {
			env = append(env, e)
		}
	}

	// The env context is the job's env with action-env over it.
	ec := exprContext{inputs: map[string]string{}, env: slices.Clone(env), actionPath: actionDir}
	for k, v := range extraEnv {
		ec.env = setEnvVar(ec.env, k, v)
	}

	// Scrub the env context and the supplied inputs (as the INPUT_ exports
	// they become) together, first. A value removed anywhere is withheld
	// everywhere: from the env context and from inputs.
	probe := slices.Clone(ec.env)
	for name, value := range userInputs {
		probe = append(probe, inputEnvKey(name)+"="+value)
	}
	kept := scrub(probe)
	withheld = withheldValues(probe, kept)
	ec.env = slices.DeleteFunc(kept, func(e string) bool {
		_, v, _ := strings.Cut(e, "=")
		return strings.HasPrefix(e, "INPUT_") || withheld[v]
	})

	// Inputs: action-inputs over action.yml defaults. A default is an
	// expression in the caller's context (no inputs), evaluated only when
	// it is the value used.
	for name, value := range userInputs {
		if !withheld[value] {
			ec.inputs[strings.ToLower(name)] = value
		}
	}
	for name, input := range meta.Inputs {
		if _, given := ec.inputs[strings.ToLower(name)]; given || input.Default == "" {
			continue
		}
		v, err := exprContext{env: ec.env, actionPath: actionDir}.substitute(input.Default)
		if err != nil {
			return nil, exprContext{}, nil, fmt.Errorf("default of input %q: %w; set it in action-inputs", name, err)
		}
		ec.inputs[strings.ToLower(name)] = v
	}
	for name, value := range ec.inputs {
		env = setEnvVar(env, inputEnvKey(name), value)
	}

	// Set GITHUB_ACTION_PATH
	if actionDir != "" {
		env = setEnvVar(env, "GITHUB_ACTION_PATH", actionDir)
	}

	// Set any additional env vars from action.yml runs.env
	for k, v := range meta.Runs.Env {
		v, err := ec.substitute(v)
		if err != nil {
			return nil, exprContext{}, nil, fmt.Errorf("runs.env %s: %w", k, err)
		}
		env = setEnvVar(env, k, v)
	}

	// Set extra env vars from user
	for k, v := range extraEnv {
		env = setEnvVar(env, k, v)
	}

	ec.env = env
	return env, ec, withheld, nil
}

// inputEnvKey is the variable the runner, and @actions/core getInput, use
// for an input: INPUT_ + name with spaces as underscores, upper-cased.
// Hyphens stay: fetch-depth is INPUT_FETCH-DEPTH.
func inputEnvKey(name string) string {
	return "INPUT_" + strings.ToUpper(strings.ReplaceAll(name, " ", "_"))
}

// setEnvVar sets or replaces an environment variable in the env slice.
func setEnvVar(env []string, key, value string) []string {
	prefix := key + "="
	for i, e := range env {
		if strings.HasPrefix(e, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}
