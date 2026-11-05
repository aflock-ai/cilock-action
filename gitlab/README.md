# cilock GitLab CI Template

Reusable GitLab CI template for wrapping commands with rookery attestation.

## Quick Start

Include the template and extend `.cilock`:

```yaml
include:
  - project: <group>/<templates-project>
    file: /gitlab/cilock.gitlab-ci.yml

build:
  extends: .cilock
  image: <private-registry image with curl, tar and sha256sum>
  variables:
    CILOCK_ACTION_BASE_URL: "https://mirror.example.internal/cilock-action"
    CILOCK_PLATFORM_URL: "https://testifysec.example.internal"
    CILOCK_STEP: build
    CILOCK_COMMAND: "go build -o myapp ./cmd/myapp"
```

## Configuration

All configuration uses `CILOCK_*` environment variables:

| Variable | Description | Default |
|----------|-------------|---------|
| `CILOCK_STEP` | Step name (required) | |
| `CILOCK_COMMAND` | Shell command to run (required) | |
| `CILOCK_ACTION_BASE_URL` | https:// directory of your mirror (required; the job stops without it). For an exact tag the job first fetches `<version>/cilock_action-<ver>-<os>-<arch>.tar.gz` and its `.sha256`, the layout the release fan-out publishes at `cilock.dev/dl/<tag>/`; otherwise, and for `latest`, `<version>/cilock-action_<os>_<arch>.tar.gz` and `<version>/checksums.txt`. | |
| `CILOCK_VERSION` | A release tag (`vX.Y.Z`, optional `-pre`), refused otherwise before any download, or `latest`. `latest` reads `latest` from `<base>/manifest.json` (a mirror of `cilock.dev/dl` carries it); a mirror with no manifest falls back to its legacy `latest/` directory with a warning, since releases from the fan-out onward do not update it. | `latest` |
| `CILOCK_ATTESTATIONS` | Attestor list, separated by spaces or commas | `environment git gitlab` |
| `CILOCK_ENABLE_ARCHIVISTA` | Store attestations in Archivista. Set but empty (an unset `$VAR`) is refused | `true` |
| `CILOCK_PLATFORM_URL` | TestifySec platform the job uploads to, timestamps against and signs with. Set but empty (an unset `$VAR`) is refused | `https://platform.testifysec.com` |
| `CILOCK_ARCHIVISTA_SERVER` | Archivista server URL | `<CILOCK_PLATFORM_URL>/archivista` |
| `CILOCK_TIMESTAMP_SERVERS` | Space-separated timestamp server URLs | `<CILOCK_PLATFORM_URL>/api/v1/timestamp` |
| `CILOCK_ENABLE_SIGSTORE` | Enable Sigstore/Fulcio signing | `false` |
| `CILOCK_KEY` | Path to signing key (file signer) | |
| `CILOCK_OUTFILE` | Output file for signed envelope | |
| `CILOCK_TRACE` | Enable command tracing | `false` |
| `CILOCK_SCRIPT_CAPTURE` | How much of an executed script to record: `off`, `identity` (path and digest) or `content` (also the body, signed permanently). A body holding a sensitive env value or a known credential shape fails the job. | `content` |
| `CILOCK_HASHES` | Hash algorithms | `sha256` |

## Outputs

The template produces a `cilock.env` dotenv artifact with:

- `git_oid` -- GitOID of the stored attestation
- `attestation_file` -- Path to the attestation output file

Reference outputs in downstream jobs:

```yaml
deploy:
  needs: [build]
  script:
    - echo "Attestation GitOID: ${git_oid}"
```

## Signing

Sigstore is disabled by default on GitLab (no native OIDC token).
Use a file-based signer or configure Fulcio with a custom OIDC issuer:

```yaml
build:
  extends: .cilock
  variables:
    CILOCK_STEP: build
    CILOCK_COMMAND: "make build"
    CILOCK_KEY: "${CI_PROJECT_DIR}/signing-key.pem"
```

## Examples

See [`examples/gitlab/`](../examples/gitlab/) for complete pipeline configurations.
