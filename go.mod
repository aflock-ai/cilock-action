module github.com/aflock-ai/cilock-action

go 1.26.4

require (
	github.com/aflock-ai/rookery/attestation v0.0.0
	github.com/aflock-ai/rookery/platformauth v0.0.0
	github.com/aflock-ai/rookery/plugins/attestors/commandrun v0.0.0
	github.com/aflock-ai/rookery/plugins/attestors/git v0.0.0-00010101000000-000000000000
	github.com/aflock-ai/rookery/plugins/attestors/githubaction v0.0.0
	github.com/aflock-ai/rookery/plugins/attestors/go-build v0.0.0
	github.com/aflock-ai/rookery/plugins/attestors/govulncheck v0.0.0
	github.com/aflock-ai/rookery/plugins/attestors/material v0.1.0
	github.com/aflock-ai/rookery/plugins/attestors/maven v0.0.0
	github.com/aflock-ai/rookery/plugins/attestors/platform v0.0.0
	github.com/aflock-ai/rookery/plugins/attestors/product v0.0.0
	github.com/aflock-ai/rookery/plugins/attestors/test-results v0.0.0
	github.com/aflock-ai/rookery/plugins/signers/file v0.0.0
	github.com/aflock-ai/rookery/plugins/signers/fulcio v0.0.0
	github.com/aflock-ai/rookery/plugins/signers/kms/aws v0.0.0
	github.com/aflock-ai/rookery/plugins/signers/vault v0.0.0
	github.com/aflock-ai/rookery/plugins/signers/vault-transit v0.0.0
	github.com/aflock-ai/rookery/presets/cicd v0.0.0
	github.com/digitorus/timestamp v0.0.0-20250524132541-c45532741eea
	github.com/rhysd/actionlint v1.7.7
	github.com/stretchr/testify v1.12.1
	gopkg.in/yaml.v3 v3.0.1
)

require (
	dario.cat/mergo v1.0.2 // indirect
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/BobuSumisu/aho-corasick v1.0.3 // indirect
	github.com/Microsoft/go-winio v0.6.2 // indirect
	github.com/ProtonMail/go-crypto v1.1.6 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/base-ancestry v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/buildpacks v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/configuration v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/docker v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/environment v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/github v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/gitlab v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/inclusion-proof v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/jenkins v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/jwt v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/k8smanifest v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/lockfiles v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/oci v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/policyverify v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/sarif v0.0.0 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/sbom v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/secretscan v0.0.0 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/semgrep v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/slsa v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/system-packages v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/trivy v0.0.0-00010101000000-000000000000 // indirect
	github.com/aflock-ai/rookery/plugins/attestors/vex v0.0.0-00010101000000-000000000000 // indirect
	github.com/agnivade/levenshtein v1.2.1 // indirect
	github.com/aws/aws-sdk-go-v2 v1.41.7 // indirect
	github.com/aws/aws-sdk-go-v2/config v1.32.17 // indirect
	github.com/aws/aws-sdk-go-v2/credentials v1.19.16 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.18.23 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.4.23 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.7.23 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.4.24 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.9 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.13.23 // indirect
	github.com/aws/aws-sdk-go-v2/service/kms v1.51.1 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.0.11 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.30.17 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.35.21 // indirect
	github.com/aws/aws-sdk-go-v2/service/sts v1.42.1 // indirect
	github.com/aws/smithy-go v1.25.1 // indirect
	github.com/bahlo/generic-list-go v0.2.0 // indirect
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/bmatcuk/doublestar/v4 v4.8.0 // indirect
	github.com/buger/jsonparser v1.1.2 // indirect
	github.com/cenkalti/backoff/v4 v4.3.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/cilium/ebpf v0.22.0 // indirect
	github.com/clipperhouse/uax29/v2 v2.6.0 // indirect
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/coreos/go-oidc/v3 v3.18.0 // indirect
	github.com/cyphar/filepath-securejoin v0.6.1 // indirect
	github.com/danieljoos/wincred v1.2.3 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.0 // indirect
	github.com/digitorus/pkcs7 v0.0.0-20250730155240-ffadbf3f398c // indirect
	github.com/emirpasic/gods v1.18.1 // indirect
	github.com/fatih/color v1.18.0 // indirect
	github.com/gabriel-vasile/mimetype v1.4.13 // indirect
	github.com/go-git/gcfg v1.5.1-0.20230307220236-3a3c6141e376 // indirect
	github.com/go-git/go-billy/v5 v5.9.0 // indirect
	github.com/go-git/go-git/v5 v5.19.2 // indirect
	github.com/go-jose/go-jose/v4 v4.1.6 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/gobwas/glob v0.2.3 // indirect
	github.com/goccy/go-json v0.10.5 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/golang/groupcache v0.0.0-20241129210726-2c02b8208cf8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/grpc-ecosystem/grpc-gateway/v2 v2.29.0 // indirect
	github.com/hashicorp/errwrap v1.1.0 // indirect
	github.com/hashicorp/go-cleanhttp v0.5.2 // indirect
	github.com/hashicorp/go-multierror v1.1.1 // indirect
	github.com/hashicorp/go-retryablehttp v0.7.8 // indirect
	github.com/hashicorp/go-rootcerts v1.0.2 // indirect
	github.com/hashicorp/go-secure-stdlib/parseutil v0.2.0 // indirect
	github.com/hashicorp/go-secure-stdlib/strutil v0.1.2 // indirect
	github.com/hashicorp/go-sockaddr v1.0.7 // indirect
	github.com/hashicorp/go-version v1.7.0 // indirect
	github.com/hashicorp/hcl v1.0.1-vault-7 // indirect
	github.com/hashicorp/vault/api v1.22.0 // indirect
	github.com/hashicorp/vault/api/auth/kubernetes v0.10.0 // indirect
	github.com/invopop/jsonschema v0.13.0 // indirect
	github.com/jbenet/go-context v0.0.0-20150711004518-d14ea06fba99 // indirect
	github.com/jellydator/ttlcache/v3 v3.4.0 // indirect
	github.com/kevinburke/ssh_config v1.2.0 // indirect
	github.com/klauspost/cpuid/v2 v2.3.0 // indirect
	github.com/lestrrat-go/blackmagic v1.0.4 // indirect
	github.com/lestrrat-go/dsig v1.0.0 // indirect
	github.com/lestrrat-go/dsig-secp256k1 v1.0.0 // indirect
	github.com/lestrrat-go/httpcc v1.0.1 // indirect
	github.com/lestrrat-go/httprc/v3 v3.0.2 // indirect
	github.com/lestrrat-go/jwx/v3 v3.0.13 // indirect
	github.com/lestrrat-go/option/v2 v2.0.0 // indirect
	github.com/mailru/easyjson v0.9.0 // indirect
	github.com/mattn/go-colorable v0.1.14 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/mattn/go-runewidth v0.0.19 // indirect
	github.com/mattn/go-shellwords v1.0.12 // indirect
	github.com/mitchellh/go-homedir v1.1.0 // indirect
	github.com/mitchellh/mapstructure v1.5.1-0.20231216201459-8508981c8b6c // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/open-policy-agent/opa v1.13.1 // indirect
	github.com/pelletier/go-toml/v2 v2.2.4 // indirect
	github.com/pjbgf/sha1cd v0.6.0 // indirect
	github.com/pkg/browser v0.0.0-20240102092130-5ac0b6a4141c // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/prometheus/client_golang v1.23.2 // indirect
	github.com/prometheus/client_model v0.6.2 // indirect
	github.com/prometheus/common v0.67.5 // indirect
	github.com/prometheus/procfs v0.20.1 // indirect
	github.com/rcrowley/go-metrics v0.0.0-20250401214520-65e299d6c5c9 // indirect
	github.com/robfig/cron/v3 v3.0.1 // indirect
	github.com/rs/zerolog v1.33.0 // indirect
	github.com/ryanuber/go-glob v1.0.0 // indirect
	github.com/secure-systems-lab/go-securesystemslib v0.10.0 // indirect
	github.com/segmentio/asm v1.2.1 // indirect
	github.com/sergi/go-diff v1.4.0 // indirect
	github.com/sigstore/fulcio v1.8.6 // indirect
	github.com/sigstore/sigstore v1.10.6 // indirect
	github.com/sirupsen/logrus v1.9.4 // indirect
	github.com/skeema/knownhosts v1.3.1 // indirect
	github.com/tchap/go-patricia/v2 v2.3.3 // indirect
	github.com/tetratelabs/wazero v1.9.0 // indirect
	github.com/transparency-dev/merkle v0.0.2 // indirect
	github.com/valyala/fastjson v1.6.7 // indirect
	github.com/vektah/gqlparser/v2 v2.5.31 // indirect
	github.com/wasilibs/go-re2 v1.9.0 // indirect
	github.com/wasilibs/wazero-helpers v0.0.0-20240620070341-3dff1577cd52 // indirect
	github.com/wk8/go-ordered-map/v2 v2.1.8 // indirect
	github.com/xanzy/ssh-agent v0.3.3 // indirect
	github.com/xeipuuv/gojsonpointer v0.0.0-20190905194746-02993c407bfb // indirect
	github.com/xeipuuv/gojsonreference v0.0.0-20180127040603-bd5ef7bd5415 // indirect
	github.com/yashtewari/glob-intersection v0.2.0 // indirect
	github.com/zalando/go-keyring v0.2.8 // indirect
	github.com/zricethezav/gitleaks/v8 v8.30.0 // indirect
	go.opentelemetry.io/auto/sdk v1.2.1 // indirect
	go.opentelemetry.io/otel v1.47.0 // indirect
	go.opentelemetry.io/otel/log v1.47.0 // indirect
	go.opentelemetry.io/otel/metric v1.47.0 // indirect
	go.opentelemetry.io/otel/sdk v1.47.0 // indirect
	go.opentelemetry.io/otel/trace v1.47.0 // indirect
	go.step.sm/crypto v0.81.0 // indirect
	go.yaml.in/yaml/v2 v2.4.4 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/exp v0.0.0-20260410095643-746e56fc9e2f // indirect
	golang.org/x/mod v0.42.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/term v0.48.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	google.golang.org/genproto/googleapis/api v0.0.0-20260526163538-3dc84a4a5aaa // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
	google.golang.org/grpc v1.83.2 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
	gopkg.in/go-jose/go-jose.v2 v2.6.3 // indirect
	gopkg.in/ini.v1 v1.67.1 // indirect
	gopkg.in/warnings.v0 v0.1.2 // indirect
	sigs.k8s.io/yaml v1.6.0 // indirect
)

// Local development: point to local rookery checkout
replace github.com/aflock-ai/rookery/attestation => ../rookery/attestation

replace github.com/aflock-ai/rookery/plugins/attestors/base-ancestry => ../rookery/plugins/attestors/base-ancestry

replace github.com/aflock-ai/rookery/plugins/attestors/buildpacks => ../rookery/plugins/attestors/buildpacks

replace github.com/aflock-ai/rookery/plugins/attestors/commandrun => ../rookery/plugins/attestors/commandrun

replace github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf => ../rookery/plugins/attestors/commandrun/ebpf

replace github.com/aflock-ai/rookery/plugins/attestors/configuration => ../rookery/plugins/attestors/configuration

replace github.com/aflock-ai/rookery/plugins/attestors/environment => ../rookery/plugins/attestors/environment

replace github.com/aflock-ai/rookery/plugins/attestors/git => ../rookery/plugins/attestors/git

replace github.com/aflock-ai/rookery/plugins/attestors/github => ../rookery/plugins/attestors/github

replace github.com/aflock-ai/rookery/plugins/attestors/gitlab => ../rookery/plugins/attestors/gitlab

replace github.com/aflock-ai/rookery/plugins/attestors/githubaction => ../rookery/plugins/attestors/githubaction

replace github.com/aflock-ai/rookery/plugins/attestors/inclusion-proof => ../rookery/plugins/attestors/inclusion-proof

replace github.com/aflock-ai/rookery/plugins/attestors/material => ../rookery/plugins/attestors/material

replace github.com/aflock-ai/rookery/plugins/attestors/platform => ../rookery/plugins/attestors/platform

replace github.com/aflock-ai/rookery/platformauth => ../rookery/platformauth

replace github.com/aflock-ai/rookery/plugins/attestors/product => ../rookery/plugins/attestors/product

replace github.com/aflock-ai/rookery/plugins/attestors/sarif => ../rookery/plugins/attestors/sarif

replace github.com/aflock-ai/rookery/plugins/attestors/secretscan => ../rookery/plugins/attestors/secretscan

replace github.com/aflock-ai/rookery/plugins/attestors/slsa => ../rookery/plugins/attestors/slsa

replace github.com/aflock-ai/rookery/plugins/attestors/jwt => ../rookery/plugins/attestors/jwt

replace github.com/aflock-ai/rookery/plugins/attestors/aws-codebuild => ../rookery/plugins/attestors/aws-codebuild

replace github.com/aflock-ai/rookery/plugins/attestors/jenkins => ../rookery/plugins/attestors/jenkins

replace github.com/aflock-ai/rookery/plugins/attestors/oci => ../rookery/plugins/attestors/oci

replace github.com/aflock-ai/rookery/plugins/attestors/docker => ../rookery/plugins/attestors/docker

replace github.com/aflock-ai/rookery/plugins/attestors/k8smanifest => ../rookery/plugins/attestors/k8smanifest

replace github.com/aflock-ai/rookery/plugins/attestors/lockfiles => ../rookery/plugins/attestors/lockfiles

replace github.com/aflock-ai/rookery/plugins/attestors/policyverify => ../rookery/plugins/attestors/policyverify

replace github.com/aflock-ai/rookery/plugins/attestors/sbom => ../rookery/plugins/attestors/sbom

replace github.com/aflock-ai/rookery/plugins/attestors/system-packages => ../rookery/plugins/attestors/system-packages

replace github.com/aflock-ai/rookery/plugins/attestors/trivy => ../rookery/plugins/attestors/trivy

replace github.com/aflock-ai/rookery/plugins/attestors/vex => ../rookery/plugins/attestors/vex

replace github.com/aflock-ai/rookery/plugins/signers/file => ../rookery/plugins/signers/file

replace github.com/aflock-ai/rookery/plugins/signers/fulcio => ../rookery/plugins/signers/fulcio

replace github.com/aflock-ai/rookery/plugins/signers/kms/aws => ../rookery/plugins/signers/kms/aws

replace github.com/aflock-ai/rookery/plugins/signers/vault => ../rookery/plugins/signers/vault

replace github.com/aflock-ai/rookery/plugins/signers/vault-transit => ../rookery/plugins/signers/vault-transit

replace github.com/aflock-ai/rookery/presets/cicd => ../rookery/presets/cicd

replace github.com/aflock-ai/rookery/plugins/attestors/go-build => ../rookery/plugins/attestors/go-build

replace github.com/aflock-ai/rookery/plugins/attestors/govulncheck => ../rookery/plugins/attestors/govulncheck

replace github.com/aflock-ai/rookery/plugins/attestors/maven => ../rookery/plugins/attestors/maven

replace github.com/aflock-ai/rookery/plugins/attestors/test-results => ../rookery/plugins/attestors/test-results

// TestifySec-maintained slim fork of gitleaks/v8 (secretscan only needs
// /config, /detect, /report). Drops detect/sources → github.com/mholt/archives
// + compression zoo + sprig from the release binary (#6383, epic #6394).
// Mirrors cilock's own gitleaks-slim replace (#6385).
replace github.com/zricethezav/gitleaks/v8 => ../rookery/security-patches/gitleaks-slim

replace github.com/aflock-ai/rookery/plugins/attestors/semgrep => ../rookery/plugins/attestors/semgrep

// TestifySec forks of digitorus pkcs7 and timestamp (#24619), so CMS and RFC 3161
// changes (ML-DSA SignerInfo, no SHA-1) land in one place for every consumer.
// See security-patches/pkcs7/README.md and security-patches/timestamp/README.md.
replace github.com/digitorus/pkcs7 => ../rookery/security-patches/pkcs7

replace github.com/digitorus/timestamp => ../rookery/security-patches/timestamp
