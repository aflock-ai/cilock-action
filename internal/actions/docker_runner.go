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
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// runDocker executes a Docker-based GitHub Action.
func (r *Runner) runDocker(ctx context.Context, meta *ActionMetadata, actionDir string) error {
	image := meta.Runs.Image
	built := false

	// Build from Dockerfile if image is "Dockerfile" or starts with "./"
	if image == "Dockerfile" || strings.HasPrefix(image, "./") {
		var err error
		image, err = r.buildDockerImage(ctx, actionDir, image)
		if err != nil {
			return fmt.Errorf("failed to build docker image: %w", err)
		}
		built = true
	} else if !strings.HasPrefix(image, "docker://") {
		// If it's a relative path to a Dockerfile
		dockerfilePath := filepath.Join(actionDir, image)
		if _, err := os.Stat(dockerfilePath); err == nil {
			var err error
			image, err = r.buildDockerImage(ctx, actionDir, image)
			if err != nil {
				return fmt.Errorf("failed to build docker image: %w", err)
			}
			built = true
		}
	}

	// Strip docker:// prefix if present
	image = strings.TrimPrefix(image, "docker://")

	pinned, err := r.pinImage(ctx, image, built)
	if err != nil {
		return err
	}
	return r.runDockerContainer(ctx, meta, pinned)
}

// pinImage returns a reference that names exactly one image: the image ID of
// one just built, or the registry digest of one pulled. The container runs
// from that reference and the attestation records it, so a tag moved between
// pull and run cannot put other code behind the record.
func (r *Runner) pinImage(ctx context.Context, image string, built bool) (string, error) {
	if built {
		id, err := dockerInspect(ctx, image, "{{.Id}}")
		if err != nil {
			return "", err
		}
		if !strings.HasPrefix(id, "sha256:") {
			return "", fmt.Errorf("docker image %s has unexpected id %q", image, id)
		}
		return id, nil
	}

	pull := exec.CommandContext(ctx, "docker", "pull", image)
	pull.Stdout = r.Stdout
	pull.Stderr = r.Stderr
	if err := pull.Run(); err != nil {
		return "", fmt.Errorf("docker pull %s failed: %w", image, err)
	}
	if strings.Contains(image, "@sha256:") {
		return image, nil
	}
	out, err := dockerInspect(ctx, image, `{{join .RepoDigests "\n"}}`)
	if err != nil {
		return "", err
	}
	return pickRepoDigest(image, strings.Fields(out))
}

func dockerInspect(ctx context.Context, image, format string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", format, image).Output()
	if err != nil {
		return "", fmt.Errorf("docker image inspect %s failed: %w", image, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// pickRepoDigest picks image's repository from the image's RepoDigests
// (repo@sha256:...). Docker lists them in familiar form, so docker.io/ and
// library/ are dropped from both sides before comparing.
func pickRepoDigest(image string, digests []string) (string, error) {
	repo := familiarRepo(image)
	for _, d := range digests {
		name, sum, ok := strings.Cut(d, "@")
		if ok && strings.HasPrefix(sum, "sha256:") && familiarRepo(name) == repo {
			return d, nil
		}
	}
	return "", fmt.Errorf("docker image %s has no registry digest for %s (repo digests: %v)", image, repo, digests)
}

func familiarRepo(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	ref = strings.TrimPrefix(ref, "docker.io/")
	ref = strings.TrimPrefix(ref, "index.docker.io/")
	return strings.TrimPrefix(ref, "library/")
}

func (r *Runner) buildDockerImage(ctx context.Context, actionDir, dockerfilePath string) (string, error) {
	if dockerfilePath == "Dockerfile" {
		dockerfilePath = filepath.Join(actionDir, "Dockerfile")
	} else if !filepath.IsAbs(dockerfilePath) {
		dockerfilePath = filepath.Join(actionDir, dockerfilePath)
	}

	imageName := fmt.Sprintf("cilock-action-%d:latest", os.Getpid())

	cmd := exec.CommandContext(ctx, "docker", "build", "-t", imageName, "-f", dockerfilePath, actionDir)
	cmd.Stdout = r.Stdout
	cmd.Stderr = r.Stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker build failed: %w", err)
	}

	return imageName, nil
}

func (r *Runner) runDockerContainer(ctx context.Context, meta *ActionMetadata, image string) error {
	env, ec, err := r.actionEnv(meta, "")
	if err != nil {
		return err
	}
	// runs.args are expressions, evaluated before the container starts. The
	// record keeps them as declared: an evaluated arg may carry an input
	// that is a secret.
	runMeta := *meta
	runMeta.Runs.Args = make([]string, len(meta.Runs.Args))
	for i, a := range meta.Runs.Args {
		if runMeta.Runs.Args[i], err = ec.substitute(a); err != nil {
			return fmt.Errorf("runs.args[%d]: %w", i, err)
		}
	}

	workspace := os.Getenv("GITHUB_WORKSPACE")
	if workspace == "" {
		var err error
		workspace, err = os.Getwd()
		if err != nil {
			return fmt.Errorf("failed to get working directory: %w", err)
		}
	}

	// The step's file-command files, mounted where the runner mounts them
	// and processed after the container exits (filecmd.go).
	files, err := newStepFiles()
	if err != nil {
		return err
	}
	defer files.remove()
	env = r.root().job.withPath(r.root().job.apply(env, r.stepOverrides(meta, ec.inputs)))
	for k, v := range files.vars(containerFileCommandDir) {
		env = setEnvVar(env, k, v)
	}

	// Record config for attestation before executing
	cfg := buildDockerConfig(meta, image, env, workspace)
	r.DockerCfg = &cfg

	// The values travel off argv, where ps could read them: in the docker
	// CLI's environment, which `-e NAME` copies from, or, where a value would
	// reconfigure the CLI itself, in a 0600 env-file removed after the run.
	cliEnv, viaFile, onArgv := splitDockerEnv(env)
	args := buildDockerRunArgs(&runMeta, image, excludeEnv(env, slices.Concat(viaFile, onArgv)), workspace)
	args = slices.Insert(args, 1, "-v", files.dir+":"+containerFileCommandDir)
	for _, e := range onArgv {
		args = slices.Insert(args, 1, "-e", e)
	}
	if len(viaFile) > 0 {
		path, err := writeEnvFile(viaFile)
		if err != nil {
			return err
		}
		defer func() { _ = os.Remove(path) }()
		args = slices.Insert(args, 1, "--env-file", path)
	}

	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = cliEnv
	cmd.Stdout = r.Stdout
	cmd.Stderr = r.Stderr

	runErr := cmd.Run()
	res, fileErr := r.processStepFiles(files)
	r.Outputs = res.outputs
	return errors.Join(runErr, fileErr)
}

// DockerConfig records the Docker container configuration used to run an action.
// This is captured for attestation auditability.
type DockerConfig struct {
	Image      string   `json:"image"`
	Args       []string `json:"args"`
	Network    string   `json:"network"`
	Workspace  string   `json:"workspace"`
	Entrypoint string   `json:"entrypoint,omitempty"`
	EnvCount   int      `json:"env_count"`
}

// buildDockerRunArgs constructs the arguments for `docker run` without executing it.
// Matches GitHub Actions container behavior: bridge network, workspace mount,
// Docker default capabilities (no --cap-drop/--cap-add, no --privileged).
func buildDockerRunArgs(meta *ActionMetadata, image string, env []string, workspace string) []string {
	args := []string{"run", "--rm"}

	// Use bridge network (matches GitHub Actions behavior — isolated per job,
	// not --network=host which would expose host network stack)
	args = append(args, "--network", "bridge")

	// Pass environment variables by name only; runDockerContainer puts the
	// values in the docker CLI's environment.
	for _, name := range containerEnvNames(env) {
		args = append(args, "-e", name)
	}

	// Mount workspace (matches GitHub's /__w volume mount pattern)
	args = append(args, "-v", workspace+":/github/workspace", "-w", "/github/workspace")

	// Set entrypoint if specified
	if meta.Runs.Entrypoint != "" {
		args = append(args, "--entrypoint", meta.Runs.Entrypoint)
	}

	args = append(args, image)

	// Add action args
	args = append(args, meta.Runs.Args...)

	return args
}

// buildDockerConfig captures the Docker configuration for attestation recording.
func buildDockerConfig(meta *ActionMetadata, image string, env []string, workspace string) DockerConfig {
	return DockerConfig{
		Image:      image,
		Args:       meta.Runs.Args,
		Network:    "bridge",
		Workspace:  workspace,
		Entrypoint: meta.Runs.Entrypoint,
		EnvCount:   len(containerEnvNames(env)),
	}
}

// splitDockerEnv decides how each container variable travels, keeping the
// docker CLI's own environment the host's: a variable laid over it would
// reach the CLI and anything it starts (DOCKER_HOST, HOME, LD_PRELOAD, ...),
// while pull and inspect ran with the host's.
//
//   - A value equal to the host's goes by name (`-e NAME` copies it).
//   - A variable the runner itself defines for actions (INPUT_*, GITHUB_*,
//     RUNNER_*, ACTIONS_*, STATE_*), which nothing on the host reads, is set
//     in the CLI env and goes by name. Multi-line inputs travel this way.
//   - Any other value goes through the 0600 env-file, which has no
//     multi-line syntax. A multi-line one falls back to `-e NAME=VALUE` on
//     argv, as every variable did before this change.
func splitDockerEnv(env []string) (cli, viaFile, onArgv []string) {
	cli = os.Environ()
	for _, e := range env {
		name, value, ok := strings.Cut(e, "=")
		if !ok || name == "" || name == "PATH" {
			continue
		}
		host, onHost := os.LookupEnv(name)
		switch {
		case onHost && host == value:
		case runnerDefined(name):
			cli = setEnvVar(cli, name, value)
		case strings.ContainsAny(value, "\r\n"):
			onArgv = append(onArgv, e)
		default:
			viaFile = append(viaFile, e)
		}
	}
	return cli, viaFile, onArgv
}

// runnerDefined reports whether name is in a namespace the Actions runner
// defines for the step, which no loader, shell or docker CLI reads.
func runnerDefined(name string) bool {
	for _, p := range []string{"INPUT_", "GITHUB_", "RUNNER_", "ACTIONS_", "STATE_"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// excludeEnv returns env without the entries named in drop.
func excludeEnv(env, drop []string) []string {
	names := map[string]bool{}
	for _, d := range drop {
		name, _, _ := strings.Cut(d, "=")
		names[name] = true
	}
	return slices.DeleteFunc(slices.Clone(env), func(e string) bool {
		name, _, _ := strings.Cut(e, "=")
		return names[name]
	})
}

// writeEnvFile writes entries to a 0600 docker env-file in RUNNER_TEMP.
func writeEnvFile(entries []string) (string, error) {
	f, err := os.CreateTemp(os.Getenv("RUNNER_TEMP"), "cilock-docker-env-*")
	if err != nil {
		return "", fmt.Errorf("create docker env-file: %w", err)
	}
	_, werr := f.WriteString(strings.Join(entries, "\n") + "\n")
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("write docker env-file: %w", errors.Join(werr, cerr))
	}
	return f.Name(), nil
}

// containerEnvNames is the names of env passed into the container: all of
// them but PATH, which is the host's and would replace the image's own.
func containerEnvNames(env []string) []string {
	var names []string
	for _, e := range env {
		name, _, ok := strings.Cut(e, "=")
		if !ok || name == "" || name == "PATH" {
			continue
		}
		names = append(names, name)
	}
	return names
}
