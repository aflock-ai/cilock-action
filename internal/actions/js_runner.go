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
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
)

// runJavaScript executes a JavaScript (Node.js) GitHub Action.
func (r *Runner) runJavaScript(ctx context.Context, meta *ActionMetadata, actionDir string) error {
	if meta.Runs.Main == "" {
		return fmt.Errorf("javascript action has no runs.main entry point")
	}

	env, ec, err := r.actionEnv(meta, actionDir)
	if err != nil {
		return err
	}

	// Pre, main and post are each a step on the runner, with their own
	// file-command files (filecmd.go): GITHUB_STATE a phase saves is
	// STATE_<name> in the later ones, and GITHUB_OUTPUT from any phase is
	// the action's outputs.
	protected := r.stepOverrides(meta, ec.inputs)
	state := map[string]string{}
	r.Outputs = map[string]string{}
	phase := func(entry string) error {
		files, err := newStepFiles()
		if err != nil {
			return err
		}
		defer files.remove()
		penv := r.root().job.withPath(r.root().job.apply(env, protected))
		for k, v := range state {
			penv = setEnvVar(penv, "STATE_"+k, v)
		}
		for k, v := range files.vars(files.dir) {
			penv = setEnvVar(penv, k, v)
		}
		runErr := r.runNode(ctx, filepath.Join(actionDir, entry), penv)
		res, fileErr := r.processStepFiles(files)
		for k, v := range res.state {
			setFold(state, k, v)
		}
		for k, v := range res.outputs {
			setFold(r.Outputs, k, v)
		}
		return errors.Join(runErr, fileErr)
	}

	for _, p := range []struct{ name, entry string }{
		{"pre", meta.Runs.Pre}, {"main", meta.Runs.Main}, {"post", meta.Runs.Post},
	} {
		if p.entry == "" {
			continue
		}
		if err := phase(p.entry); err != nil {
			return fmt.Errorf("%s step failed: %w", p.name, err)
		}
	}
	return nil
}

func (r *Runner) runNode(ctx context.Context, entryPoint string, env []string) error {
	cmd := exec.CommandContext(ctx, "node", entryPoint)
	cmd.Env = env
	cmd.Stdout = r.Stdout
	cmd.Stderr = r.Stderr
	return cmd.Run()
}
