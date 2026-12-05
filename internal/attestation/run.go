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

// Package attestation wraps rookery's workflow API to run attestation
// from cilock-action's config.
package attestation

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/git"
	"github.com/aflock-ai/rookery/plugins/attestors/githubaction"
	"github.com/aflock-ai/rookery/plugins/attestors/material"
	pubplatform "github.com/aflock-ai/rookery/plugins/attestors/platform"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/aflock-ai/rookery/plugins/signers/file"
	"github.com/aflock-ai/rookery/plugins/signers/fulcio"

	"github.com/aflock-ai/cilock-action/internal/config"
	"github.com/aflock-ai/cilock-action/internal/scriptguard"
	"github.com/aflock-ai/rookery/attestation/githuboidc"
)

// platformAttestor constructs the public platform attestor from the binding
// resolved at run-entry (ResolvePlatformBinding), or returns nil when no binding
// was resolved (not platform-authenticated, opted out, or the endpoint was
// unavailable). It is added to a run's attestor set only when non-nil: unlike
// the cilock CLI, cilock-action's workflow treats an attestor SoftError as a
// hard failure, so a binding-less platform attestor would break every unbound
// run — instead we simply omit it. cilock-action always authenticates via an
// ambient CI workflow identity, so WorkflowIdentity is recorded.
func platformAttestor(cfg *config.Config) attestation.Attestor {
	if cfg.PlatformBinding == nil {
		return nil
	}
	return pubplatform.New(pubplatform.WithBinding(pubplatform.Binding{
		PlatformURL:      cfg.PlatformURL,
		TenantID:         cfg.PlatformBinding.TenantID,
		TenantName:       cfg.PlatformBinding.TenantName,
		ProductID:        cfg.PlatformBinding.ProductID,
		ProductName:      cfg.PlatformBinding.ProductName,
		WorkflowIdentity: true,
	}))
}

// Result holds the output of an attestation run.
type Result struct {
	GitOIDs          []string
	AttestationFiles []string
}

// Run executes a command wrapped with rookery attestation.
func Run(ctx context.Context, cfg *config.Config, command []string) (*Result, error) {
	signers, err := buildSigners(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to build signers: %w", err)
	}

	timestampers, err := buildTimestampers(cfg)
	if err != nil {
		return nil, err
	}

	attestors, err := buildAttestors(cfg, command)
	if err != nil {
		return nil, fmt.Errorf("failed to build attestors: %w", err)
	}

	attestationOpts, err := buildAttestationOpts(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to build attestation options: %w", err)
	}

	runOpts := []workflow.RunOption{
		workflow.RunWithAttestors(attestors),
		workflow.RunWithAttestationOpts(attestationOpts...),
		workflow.RunWithTimestampers(timestampers...),
	}

	if len(signers) > 0 {
		runOpts = append(runOpts, workflow.RunWithSigners(signers...))
	} else {
		runOpts = append(runOpts, workflow.RunWithInsecure(true))
	}

	runOpts, err = applySubjectsOpt(cfg, runOpts)
	if err != nil {
		return nil, err
	}

	results, err := workflow.RunWithExports(cfg.Step, runOpts...)
	if err != nil {
		return nil, fmt.Errorf("attestation run failed: %w", err)
	}

	return processResults(ctx, cfg, results)
}

// applySubjectsOpt parses cfg.Subjects (if any) and appends a
// RunWithAdditionalSubjects option. Returns runOpts unchanged when no subjects
// are configured. Extracted so Run and RunAction share one code path.
func applySubjectsOpt(cfg *config.Config, runOpts []workflow.RunOption) ([]workflow.RunOption, error) {
	if len(cfg.Subjects) == 0 {
		return runOpts, nil
	}
	order, subjects, err := workflow.ParseSubjectFlagsOrdered(cfg.Subjects)
	if err != nil {
		return nil, fmt.Errorf("invalid subjects input: %w", err)
	}
	return append(runOpts, workflow.RunWithAdditionalSubjects(subjects), workflow.RunWithSubjectOrder(order)), nil
}

// ActionConfig holds metadata about the action being executed, used to
// configure the github-action attestor.
type ActionConfig struct {
	Ref       string
	Type      string
	Name      string
	Dir       string
	Inputs    map[string]string
	RefPinned bool // true if the ref is a full commit SHA (40 hex chars)
	// DockerConfigFn is called after action execution to retrieve Docker container
	// configuration for attestation recording. May be nil for non-Docker actions.
	DockerConfigFn func() *githubaction.DockerContainerConfig
	// ChildEnvFn is called after action execution to retrieve what was done
	// to the action's environment (CI OIDC credentials withheld or inherited),
	// recorded as the attestation's childEnv. May be nil.
	ChildEnvFn func() *attestation.ChildEnvRecord
	// ActionYAMLSHA256 is the hex sha256 of the resolved action.yml. Empty
	// when the action has none (a docker:// ref).
	ActionYAMLSHA256 string
	// StepsFn is called after action execution to retrieve the composite run:
	// steps that were recorded. May be nil.
	StepsFn func() []githubaction.RunStep
}

// RunAction executes an action function within an attestation context using
// the github-action attestor instead of commandrun. The actionFn is called
// during the execute phase and should return the exit code.
func RunAction(ctx context.Context, cfg *config.Config, actionCfg *ActionConfig, actionFn func(ctx context.Context) (int, error)) (*Result, error) {
	signers, err := buildSigners(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to build signers: %w", err)
	}

	timestampers, err := buildTimestampers(cfg)
	if err != nil {
		return nil, err
	}

	// Build action-specific attestors: material + githubaction + product (no commandrun).
	// The githubaction attestor runs during the Execute phase (between material and product),
	// executing the action via WithExecuteFunc and capturing exit code + metadata.
	dockerConfigFn := actionCfg.DockerConfigFn

	gaAttestor := githubaction.New(
		githubaction.WithActionRef(actionCfg.Ref),
		githubaction.WithActionType(actionCfg.Type),
		githubaction.WithActionName(actionCfg.Name),
		githubaction.WithActionDir(actionCfg.Dir),
		githubaction.WithActionInputs(actionCfg.Inputs),
		githubaction.WithRefPinned(actionCfg.RefPinned),
	)
	if actionCfg.ActionYAMLSHA256 != "" {
		gaAttestor.ActionYAMLDigest = cryptoutil.DigestSet{{Hash: crypto.SHA256}: actionCfg.ActionYAMLSHA256}
	}

	// Wrap the execute function to capture Docker config and the recorded
	// steps after execution. The attestor's fields are set directly via the
	// captured pointer. Steps are read even when the action failed, so the
	// failing step and its exit code are in the record.
	gaAttestor.SetExecuteFunc(func(ctx context.Context) (int, error) {
		code, err := actionFn(ctx)
		if dockerConfigFn != nil {
			if dcfg := dockerConfigFn(); dcfg != nil {
				gaAttestor.Docker = dcfg
			}
		}
		if actionCfg.ChildEnvFn != nil {
			gaAttestor.ChildEnv = actionCfg.ChildEnvFn()
		}
		if actionCfg.StepsFn != nil {
			gaAttestor.Steps = actionCfg.StepsFn()
		}
		return code, err
	})

	attestors := []attestation.Attestor{material.New(), gaAttestor, product.New(productOptions(cfg)...)}
	if pa := platformAttestor(cfg); pa != nil {
		attestors = append(attestors, pa)
	}

	// Add any additional attestors from config (but skip commandrun/material/product/github-action/platform).
	// "platform" is added explicitly above with its resolved binding — it is not
	// registry-resolvable in this module (the public package does not self-register).
	for _, name := range cfg.Attestations {
		switch name {
		case "command-run", "material", "product", "github-action", "platform":
			continue
		}
		a, err := resolveAttestor(cfg, name)
		if err != nil {
			return nil, err
		}
		attestors = append(attestors, a)
	}

	attestationOpts, err := buildAttestationOpts(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to build attestation options: %w", err)
	}

	runOpts := []workflow.RunOption{
		workflow.RunWithAttestors(attestors),
		workflow.RunWithAttestationOpts(attestationOpts...),
		workflow.RunWithTimestampers(timestampers...),
	}

	if len(signers) > 0 {
		runOpts = append(runOpts, workflow.RunWithSigners(signers...))
	} else {
		runOpts = append(runOpts, workflow.RunWithInsecure(true))
	}

	runOpts, err = applySubjectsOpt(cfg, runOpts)
	if err != nil {
		return nil, err
	}

	results, err := workflow.RunWithExports(cfg.Step, runOpts...)
	if err != nil {
		return nil, fmt.Errorf("attestation run failed: %w", err)
	}

	return processResults(ctx, cfg, results)
}

func buildSigners(ctx context.Context, cfg *config.Config) ([]cryptoutil.Signer, error) {
	var signers []cryptoutil.Signer

	// Fulcio/Sigstore signer
	if cfg.EnableSigstore {
		opts := []fulcio.Option{}
		if cfg.FulcioURL != "" {
			opts = append(opts, fulcio.WithFulcioURL(cfg.FulcioURL))
		}
		if cfg.FulcioOIDCIssuer != "" {
			opts = append(opts, fulcio.WithOidcIssuer(cfg.FulcioOIDCIssuer))
		}
		if cfg.FulcioOIDCClientID != "" {
			opts = append(opts, fulcio.WithOidcClientID(cfg.FulcioOIDCClientID))
		}
		if cfg.FulcioToken != "" {
			opts = append(opts, fulcio.WithToken(cfg.FulcioToken))
		}
		if cfg.FulcioUseHTTP {
			opts = append(opts, fulcio.WithUseHTTP(true))
		}

		fsp := fulcio.New(opts...)
		s, err := fsp.Signer(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to create fulcio signer: %w", err)
		}
		signers = append(signers, s)
	}

	// File signer
	if cfg.KeyPath != "" {
		opts := []file.Option{
			file.WithKeyPath(cfg.KeyPath),
		}
		if cfg.CertificatePath != "" {
			opts = append(opts, file.WithCertPath(cfg.CertificatePath))
		}
		if len(cfg.IntermediatePaths) > 0 {
			opts = append(opts, file.WithIntermediatePaths(cfg.IntermediatePaths))
		}

		fsp := file.New(opts...)
		s, err := fsp.Signer(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to create file signer: %w", err)
		}
		signers = append(signers, s)
	}

	// KMS signer. Built before the wrapped command runs, so a malformed ref or
	// one whose scheme no linked provider serves fails the step first. A
	// well-formed ref to a key that does not exist, or that the credentials
	// cannot use, fails only at signing, after the command: building the
	// signer makes no KMS call.
	if cfg.KMSRef != "" {
		s, err := kmsSigner(ctx, cfg)
		if err != nil {
			return nil, err
		}
		signers = append(signers, s)
	}

	// Vault PKI signer. Issues its first certificate here, before the
	// wrapped command, and a fresh one at signing if that has run out.
	if cfg.VaultPKIRole != "" {
		s, err := vaultPKISigner(ctx, cfg)
		if err != nil {
			return nil, err
		}
		signers = append(signers, s)
	}

	return signers, nil
}

// buildTimestampers checks every TSA URL before the command runs: rookery
// checks it only when signing, so a refused URL used to fail the step after
// the build (#17177). A plain-HTTP TSA on a public host is refused unless
// timestamp-allow-http is set. RFC 3161 tokens are signed, and the response
// is still CMS-verified and bound to the request's imprint and nonce, so the
// opt-in loosens only the transport; the default stays HTTPS.
func buildTimestampers(cfg *config.Config) ([]timestamp.Timestamper, error) {
	var ts []timestamp.Timestamper
	warned := false
	for _, raw := range cfg.TimestampServers {
		u, perr := url.Parse(raw)
		target := "<unparseable TSA URL>"
		if perr == nil && u.Host != "" {
			// Scheme and host only: a TSA URL can carry credentials or a token.
			target = u.Scheme + "://" + u.Host
		}
		isHTTP := perr == nil && strings.EqualFold(u.Scheme, "http")
		if err := timestamp.ValidateTSAURL(raw, cfg.TimestampAllowHTTP); err != nil {
			if isHTTP && !cfg.TimestampAllowHTTP {
				return nil, fmt.Errorf("timestamp server %s: %w; set timestamp-allow-http: \"true\" (GitLab: CILOCK_TIMESTAMP_ALLOW_HTTP=true) to use a TSA that answers only over plain HTTP", target, err)
			}
			return nil, fmt.Errorf("timestamp server %s: %w", target, err)
		}
		opts := []timestamp.TSPTimestamperOption{timestamp.TimestampWithUrl(raw)}
		if cfg.TimestampAllowHTTP {
			opts = append(opts, timestamp.TimestampWithAllowInsecureHTTP(true))
			if isHTTP && !warned {
				log.Warnf("timestamping over plain HTTP (%s): the token is still verified, but the digest being timestamped is visible on the network", target)
				warned = true
			}
		}
		ts = append(ts, timestamp.NewTimestamper(opts...))
	}
	return ts, nil
}

// productOptions applies the product-include-glob and product-exclude-glob
// inputs. They were parsed and then dropped: product.New() was built with no
// options, so a `bin/*` glob still recorded every file (#12367). A glob other
// than the default "*" is the operator's explicit intent, as the CLI marks a
// changed --attestor-product-include-glob.
func productOptions(cfg *config.Config) []product.Option {
	var opts []product.Option
	if g := cfg.ProductIncludeGlob; g != "" {
		opts = append(opts, product.WithIncludeGlob(g))
		if g != "*" {
			opts = append(opts, product.WithIncludeGlobUserIntent(true))
		}
	}
	if g := cfg.ProductExcludeGlob; g != "" {
		opts = append(opts, product.WithExcludeGlob(g))
	}
	return opts
}

func buildAttestors(cfg *config.Config, command []string) ([]attestation.Attestor, error) {
	attestors := []attestation.Attestor{product.New(productOptions(cfg)...), material.New()}
	if pa := platformAttestor(cfg); pa != nil {
		attestors = append(attestors, pa)
	}

	if len(command) > 0 {
		attestors = append(attestors, commandrun.New(
			commandrun.WithCommand(command),
			commandrun.WithTracing(cfg.Trace),
			commandrun.WithScriptCapture(cfg.ScriptCapture),
			commandrun.WithScriptGuard(scriptGuard(cfg.Step)),
			commandrun.WithInheritCIOIDCCredentials(cfg.InheritCIOIDCCredentials),
		))
	}

	// "platform" is added explicitly above with its resolved binding — it is not
	// registry-resolvable in this module (the public package does not self-register).
	for _, name := range cfg.Attestations {
		if name == "command-run" || name == "material" || name == "product" || name == "platform" {
			continue
		}
		a, err := resolveAttestor(cfg, name)
		if err != nil {
			return nil, err
		}
		attestors = append(attestors, a)
	}

	return attestors, nil
}

// scriptGuard vets every script body commandrun is about to embed against the
// environment the command inherits. It runs after capture and before the
// command starts. Only content capture embeds a body, so under identity or off
// there is nothing for it to see.
func scriptGuard(step string) func([]commandrun.ScriptRef) error {
	return func(refs []commandrun.ScriptRef) error {
		env := os.Environ()
		for _, ref := range refs {
			if ref.Content == "" {
				continue
			}
			if err := scriptguard.Check(fmt.Sprintf("%s (script %s)", step, ref.Path), ref.Content, env); err != nil {
				return err
			}
		}
		return nil
	}
}

// resolveAttestor looks up a registry attestor by name and applies the
// action's per-attestor inputs to it.
func resolveAttestor(cfg *config.Config, name string) (attestation.Attestor, error) {
	a, err := attestation.GetAttestor(name)
	if err != nil {
		return nil, fmt.Errorf("unknown attestor %q: %w", name, err)
	}
	if g, ok := a.(*git.Attestor); ok {
		git.WithAllowSubdirectory(cfg.GitAllowSubdirectory)(g)
	}
	return a, nil
}

func buildAttestationOpts(cfg *config.Config) ([]attestation.AttestationContextOption, error) {
	var opts []attestation.AttestationContextOption

	if cfg.WorkingDir != "" {
		opts = append(opts, attestation.WithWorkingDir(cfg.WorkingDir))
	}

	if len(cfg.Hashes) > 0 {
		var hashes []cryptoutil.DigestValue
		for _, h := range cfg.Hashes {
			hash, err := cryptoutil.HashFromString(h)
			if err != nil {
				return nil, fmt.Errorf("invalid hash algorithm %q: %w", h, err)
			}
			hashes = append(hashes, cryptoutil.DigestValue{Hash: hash, GitOID: false})
		}
		opts = append(opts, attestation.WithHashes(hashes))
	}

	if cfg.EnvFilterSensitiveVars {
		opts = append(opts, attestation.WithEnvFilterVarsEnabled())
	}

	if len(cfg.EnvAddSensitiveKey) > 0 {
		opts = append(opts, attestation.WithEnvAdditionalKeys(cfg.EnvAddSensitiveKey))
	}

	return opts, nil
}

func processResults(ctx context.Context, cfg *config.Config, results []workflow.RunResult) (*Result, error) {
	result := &Result{}

	for _, r := range results {
		envelope := r.SignedEnvelope

		// In insecure mode (no signers), the workflow returns a zero-value envelope.
		// Construct a proper unsigned DSSE envelope from the collection.
		//
		// We must use r.CollectionSubjects (populated by the workflow for both
		// signed and insecure paths) rather than r.Collection.Subjects(): the
		// former contains the post-merge set that includes user-supplied
		// --subjects entries, while the latter only exposes attestor-discovered
		// subjects. Using Subjects() here would silently drop user subjects in
		// insecure mode — the very bug this PR fixes at the workflow layer.
		if envelope.PayloadType == "" && r.Collection.Name != "" {
			var err error
			envelope, err = buildUnsignedEnvelope(r.Collection, r.CollectionSubjects)
			if err != nil {
				return nil, fmt.Errorf("failed to build unsigned envelope: %w", err)
			}
		}

		signedBytes, err := json.Marshal(&envelope)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal envelope: %w", err)
		}

		outfile := applyAttestorSuffix(cfg.OutFile, r.AttestorName)

		if outfile != "" {
			if err := os.WriteFile(outfile, signedBytes, 0o644); err != nil {
				return nil, fmt.Errorf("failed to write attestation to %s: %w", outfile, err)
			}
			result.AttestationFiles = append(result.AttestationFiles, outfile)
			log.Infof("Wrote attestation to %s", outfile)
		} else {
			fmt.Println(string(signedBytes))
		}

		if cfg.EnableArchivista {
			gitoid, err := storeInArchivista(ctx, cfg, r)
			if err != nil {
				return nil, err
			}
			if gitoid != "" {
				result.GitOIDs = append(result.GitOIDs, gitoid)
				log.Infof("Stored in archivista as %s", gitoid)
			}
		}
	}

	return result, nil
}

// applyAttestorSuffix appends an attestor name suffix to an outfile path.
// e.g. ("/tmp/att.json", "parent/child") → "/tmp/att-parent-child.json"
func applyAttestorSuffix(outfile, attestorName string) string {
	if attestorName == "" {
		return outfile
	}
	safeName := strings.ReplaceAll(attestorName, "/", "-")
	ext := filepath.Ext(outfile)
	base := strings.TrimSuffix(outfile, ext)
	result := base + "-" + safeName + ext
	if ext == "" {
		result += ".json"
	}
	return result
}

// buildUnsignedEnvelope produces an unsigned DSSE envelope for the collection.
//
// subjects is the pre-merged subject set the workflow would have used to sign
// the collection in secure mode — i.e. attestor-discovered subjects unioned
// with any user-supplied entries from RunWithAdditionalSubjects. Callers
// should pass RunResult.CollectionSubjects; collection.Subjects() alone
// silently drops user-supplied --subjects in insecure mode.
//
// When subjects is nil we fall back to collection.Subjects() so this helper
// stays safe for callers that don't route through the workflow
// (e.g. existing unit tests that construct a bare Collection).
func buildUnsignedEnvelope(collection attestation.Collection, subjects map[string]cryptoutil.DigestSet) (dsse.Envelope, error) {
	predicateJSON, err := json.Marshal(&collection)
	if err != nil {
		return dsse.Envelope{}, fmt.Errorf("failed to marshal collection: %w", err)
	}

	if subjects == nil {
		subjects = collection.Subjects()
	}

	stmt, err := intoto.NewStatementV1(attestation.CollectionType, predicateJSON, subjects)
	if err != nil {
		return dsse.Envelope{}, fmt.Errorf("failed to create statement: %w", err)
	}

	stmtJSON, err := json.Marshal(&stmt)
	if err != nil {
		return dsse.Envelope{}, fmt.Errorf("failed to marshal statement: %w", err)
	}

	return dsse.Envelope{
		PayloadType: intoto.PayloadType,
		Payload:     stmtJSON,
		Signatures:  []dsse.Signature{},
	}, nil
}

func storeInArchivista(ctx context.Context, cfg *config.Config, r workflow.RunResult) (string, error) {
	headers := http.Header{}

	// OIDC auth: fetch a GitHub Actions OIDC token for Archivista uploads.
	// This reuses the same OIDC identity that Fulcio uses for signing certs,
	// but with a different audience so the token is scoped to Archivista.
	if cfg.ArchivistaOIDC && os.Getenv("GITHUB_ACTIONS") == "true" {
		token, err := fetchGitHubOIDCToken(cfg.ArchivistaAudience)
		if err != nil {
			return "", fmt.Errorf("failed to fetch OIDC token for archivista: %w", err)
		}
		headers.Set("Authorization", "Bearer "+token)
		log.Infof("Using GitHub Actions OIDC token for Archivista upload (audience: %s)", cfg.ArchivistaAudience)
	} else {
		log.Infof("Archivista auth: OIDC not active, headers count=%d", len(cfg.ArchivistaHeaders))
	}

	// Static headers (legacy API keys or custom headers)
	for _, h := range cfg.ArchivistaHeaders {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 {
			return "", fmt.Errorf("invalid archivista header: %s", h)
		}
		headers.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
	}

	var opts []archivista.Option
	if len(headers) > 0 {
		opts = append(opts, archivista.WithHeaders(headers))
	}

	client := archivista.New(cfg.ArchivistaServer, opts...)
	gitoid, err := client.Store(ctx, r.SignedEnvelope)
	if err != nil {
		return "", fmt.Errorf("failed to store in archivista: %w", err)
	}

	return gitoid, nil
}

// fetchGitHubOIDCToken requests an OIDC token from GitHub Actions with the
// given audience. This is the same mechanism Fulcio uses to get signing certs —
// we reuse it for Archivista upload auth with a different audience.
func fetchGitHubOIDCToken(audience string) (string, error) {
	tokenURL := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")
	if tokenURL == "" {
		return "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_URL not set — not in GitHub Actions?")
	}
	bearerToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if bearerToken == "" {
		return "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_TOKEN not set")
	}

	u, err := url.Parse(tokenURL)
	if err != nil {
		return "", fmt.Errorf("failed to parse token URL: %w", err)
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()

	req, err := http.NewRequest("GET", u.String(), nil)
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Authorization", "bearer "+bearerToken)

	resp, err := githuboidc.Do(&http.Client{Timeout: 10 * time.Second}, req)
	if err != nil {
		return "", fmt.Errorf("OIDC token request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "", fmt.Errorf("OIDC token request returned %d: %s", resp.StatusCode, string(body))
	}

	var tokenResp struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return "", fmt.Errorf("failed to decode OIDC token response: %w", err)
	}
	if tokenResp.Value == "" {
		return "", fmt.Errorf("empty OIDC token in response")
	}

	return tokenResp.Value, nil
}
