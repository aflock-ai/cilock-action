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

//go:build !cilock_local_actions

package actions

import "testing"

// localActionDirHook reports whether CILOCK_LOCAL_ACTION_DIR is honoured. It
// swaps the code behind a ref, pinned or not, and any job env or GITHUB_ENV
// write can set it, so a production binary ignores it. Test binaries honour
// it, as does a binary built with -tags cilock_local_actions (the act and
// harness e2e runs, which wrap vendored actions offline).
var localActionDirHook = testing.Testing()
