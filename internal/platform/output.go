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

package platform

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SetOutput writes an output key=value pair for the current CI platform.
func SetOutput(platform Platform, key, value string) error {
	switch platform {
	case PlatformGitHub:
		return setGitHubOutput(key, value)
	case PlatformGitLab:
		return setGitLabOutput(key, value)
	default:
		fmt.Printf("%s=%s\n", key, value)
		return nil
	}
}

// WriteSummary appends markdown content to the job summary (GitHub only).
func WriteSummary(platform Platform, markdown string) error {
	if platform != PlatformGitHub {
		return nil
	}
	summaryFile := os.Getenv("GITHUB_STEP_SUMMARY")
	if summaryFile == "" {
		return nil
	}
	f, err := os.OpenFile(summaryFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open GITHUB_STEP_SUMMARY: %w", err)
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, markdown)
	return err
}

func setGitHubOutput(key, value string) error {
	if err := checkOutputKey(key); err != nil {
		return err
	}
	outputFile := os.Getenv("GITHUB_OUTPUT")
	if outputFile == "" {
		// Fallback to the deprecated ::set-output command. It is a workflow
		// command on stdout, so a line break in the value would start a
		// second command; escape as @actions/core's escapeData does.
		fmt.Printf("::set-output name=%s::%s\n", key, escapeCommandData(value))
		return nil
	}

	// A value with a line break goes in a heredoc. The delimiter is random
	// per value, as @actions/core's ghadelimiter_<uuid>, because the value
	// can be a workflow-chosen path: with a fixed EOF, "a\nEOF\nx=y" closed
	// the heredoc and set x. The runner ends a line at \n or a lone \r.
	var line string
	if strings.ContainsAny(value, "\r\n") {
		delim, err := outputDelimiter()
		if err != nil {
			return err
		}
		if strings.Contains(value, delim) {
			return fmt.Errorf("output %s: value contains the heredoc delimiter", key)
		}
		line = fmt.Sprintf("%s<<%s\n%s\n%s\n", key, delim, value, delim)
	} else {
		line = fmt.Sprintf("%s=%s\n", key, value)
	}

	f, err := os.OpenFile(outputFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open GITHUB_OUTPUT: %w", err)
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

func setGitLabOutput(key, value string) error {
	if err := checkOutputKey(key); err != nil {
		return err
	}
	// A dotenv report is one KEY=VALUE per line with no multi-line form, so a
	// line break would write a second variable. Refuse it.
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("output %s: a dotenv value cannot hold a line break", key)
	}
	// GitLab uses dotenv artifacts for outputs
	dotenvFile := os.Getenv("CILOCK_DOTENV_FILE")
	if dotenvFile == "" {
		dotenvFile = "cilock.env"
	}
	f, err := os.OpenFile(dotenvFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open dotenv file: %w", err)
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s=%s\n", key, value)
	return err
}

// checkOutputKey refuses a key that would not be read back as one command:
// empty, or holding a line break, "=" or "<<".
func checkOutputKey(key string) error {
	if key == "" || strings.ContainsAny(key, "\r\n=") || strings.Contains(key, "<<") {
		return errors.New("output key must be non-empty and hold no line break, '=' or '<<'")
	}
	return nil
}

// outputDelimiter returns ghadelimiter_ and a random v4 UUID.
func outputDelimiter() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("heredoc delimiter: %w", err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("ghadelimiter_%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// escapeCommandData escapes a workflow command's data as @actions/core does.
func escapeCommandData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}
