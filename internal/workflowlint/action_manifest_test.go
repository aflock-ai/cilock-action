// jade:ring local

// Copyright 2026 TestifySec, Inc.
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

package workflowlint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestActionManifestDescriptionsHaveNoExpressions loads the Action's own
// action.yml the way the runner does before any step starts. The runner
// evaluates ${{ }} in input and output descriptions, so an example expression
// written there (secrets.X) makes every workflow that uses the Action fail at
// "Set up job" with "Unrecognized named-value". actionlint lints workflows,
// not this file, so nothing else catches it.
//
// The raw-file check is the one that matters; the per-description checks
// that follow name the input when it fails.
func TestActionManifestDescriptionsHaveNoExpressions(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	// Nothing in action.yml needs an expression: the Action is node20 and reads
	// its inputs from INPUT_* itself. So refuse ${{ anywhere in the raw file,
	// not only in the descriptions parsed below, which would miss any key the
	// struct does not name.
	for i, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "${{") {
			t.Errorf("action.yml:%d contains ${{, which the runner may evaluate before any step starts: %q", i+1, strings.TrimSpace(line))
		}
	}
	var manifest struct {
		Description string `yaml:"description"`
		Inputs      map[string]struct {
			Description string `yaml:"description"`
		} `yaml:"inputs"`
		Outputs map[string]struct {
			Description string `yaml:"description"`
		} `yaml:"outputs"`
	}
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Inputs) == 0 {
		t.Fatal("action.yml has no inputs: the parse did not read the manifest")
	}
	check := func(where, text string) {
		if strings.Contains(text, "${{") {
			t.Errorf("%s: description contains an expression the runner will evaluate: %q", where, text)
		}
	}
	check("action", manifest.Description)
	for name, in := range manifest.Inputs {
		check("input "+name, in.Description)
	}
	for name, out := range manifest.Outputs {
		check("output "+name, out.Description)
	}
}
