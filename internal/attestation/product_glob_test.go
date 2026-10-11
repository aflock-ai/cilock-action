// jade:ring local
// Copyright 2026 The Aflock Authors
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

package attestation

import (
	"sort"
	"testing"

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #12367: product-include-glob and product-exclude-glob were parsed and then
// dropped. product.New() was built with no options, so a `bin/*` glob still
// recorded every file the command wrote (2 of 2 in the report). The command
// here writes bin/app and other.txt, and the recorded products must follow
// the globs.
func TestProductGlobInputsShapeTheRecordedProducts(t *testing.T) {
	for _, tc := range []struct {
		name             string
		include, exclude string
		want             []string
	}{
		{"default records everything", "*", "", []string{"bin/app", "other.txt"}},
		{"include glob keeps bin only", "bin/*", "", []string{"bin/app"}},
		{"exclude glob drops other.txt", "*", "other.txt", []string{"bin/app"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := &config.Config{ProductIncludeGlob: tc.include, ProductExcludeGlob: tc.exclude}
			attestors, err := buildAttestors(cfg, []string{"/bin/sh", "-c", "mkdir -p bin && echo a > bin/app && echo b > other.txt"})
			require.NoError(t, err)
			actx, err := attestation.NewContext("build", attestors, attestation.WithWorkingDir(dir))
			require.NoError(t, err)
			require.NoError(t, actx.RunAttestors())

			var got []string
			for _, a := range attestors {
				if p, ok := a.(*product.Attestor); ok {
					for name := range p.Products() {
						got = append(got, name)
					}
				}
			}
			sort.Strings(got)
			assert.Equal(t, tc.want, got)
		})
	}
}
