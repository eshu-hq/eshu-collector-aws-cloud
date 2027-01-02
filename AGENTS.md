# Agent rules for eshu-collector-aws-cloud

- Read `README.md`, `CONTRIBUTING.md`, and the docs under `docs/` before
  changing code; follow the patterns already in the tree.
- Use `rg` for all searching. Keep every `.go` file at or under 500 lines.
- Follow the official Go style guide: godoc on exported symbols, wrapped
  errors, table-driven tests. Write the failing test first for behavior
  changes.
- Run `make ci` before pushing; it is the local mirror of the CI lanes.
  Coverage must stay at or above the floor in `.github/workflows/ci.yml`.
- Stdout carries exactly one JSON `collector.Result` document. All logs
  go to stderr as canonical JSON through the injected or context logger;
  never call `slog.Default()` in production code.
- Preserve the `service read` and `posture read` log messages and their
  field names verbatim; host scanners parse them.
- Metric labels and span attributes use closed sets only. Never put
  account IDs, ARNs, or secret values in telemetry labels.
- Dependencies come from the public module proxy only; `go.mod` must
  never carry a `replace` directive. Keep the import boundary in
  `boundary_test.go` strict.
- Never weaken security, redaction, or boundary tests to make a change
  pass. Never commit credentials or account-specific identifiers.
- Never push to `main`; branch, verify, and open a pull request instead.
- Do not add AI attribution to commits, comments, or docs. Keep issue and
  tracker references out of code comments and docs.

## Shared Dependencies & Anti-Duplication (eshu-sdk & eshu-parser)

- **Current shared modules in `go.mod`:** `github.com/eshu-hq/eshu-sdk/collector`, `github.com/eshu-hq/eshu-sdk/factschema`, `github.com/eshu-hq/eshu-sdk/otel`, `github.com/eshu-hq/eshu-sdk/runtimecontract`.
- **Pull as needed — never add unused deps, never reinvent:** only add a module to `go.mod` when this repository actually needs that capability, and consume the canonical module instead of writing local substitutes:
  - OpenTelemetry, Prometheus, W3C trace propagation, canonical stderr JSON logs (sanitized OTEL SDK errors): `github.com/eshu-hq/eshu-sdk/otel` (`BootstrapService`, `BootstrapCollector`)
  - Collector stdio protocol, `cli`, `result`, paging, streaming, scope cursors, SSRF HTTP transport, URL/value redaction, conformance: `github.com/eshu-hq/eshu-sdk/collector` (and `eshu-sdk/collectorpack` for declarative HTTP packs)
  - Typed fact payloads, JSON Schemas, `StableID`, `docfacts`, fixtures: `github.com/eshu-hq/eshu-sdk/factschema`
  - Shared runtime/auth, truth, scope, query contracts, telemetry constants, `redact`, `exactdeadcode`: `github.com/eshu-hq/eshu-sdk/runtimecontract`
  - `{data, truth, error}` wire envelopes, `httpwire.EnvelopeMIME`, `resultshape`, `codegraph` DTOs: `github.com/eshu-hq/eshu-sdk/wirecontract` (never deprecated `eshu-sdk/apicontract`)
  - Pure-Go analysis engines (`cfg`, `taint`, `summary`, `valueflow`), fingerprints, TOML/manifest/Terraform classifiers & provider schemas: `github.com/eshu-hq/eshu-sdk/parsercontract`, `github.com/eshu-hq/eshu-sdk/terraformschema`
  - Full tree-sitter/HCL/IaC/Dockerfile/lockfile/SCIP parsing (requires CGO): `github.com/eshu-hq/eshu-parser`
  - Rule packs, extension registry index, alpha reducer plugins, `workflow.v1` protocol: `eshu-sdk/rulepack`, `eshu-sdk/registry`, `eshu-sdk/reducer`, `eshu-sdk/workflowv1`
- **Repo boundaries & enforcement:** Pure-Go (`CGO_ENABLED=0`) boundary: never import CGO `github.com/eshu-hq/eshu-parser`, `github.com/tree-sitter/*`, or `go-sitter-forest` directly; use pure-Go `eshu-sdk/parsercontract` / `eshu-sdk/terraformschema` when parser contracts or provider schemas are needed. Pulling any unlisted `eshu-sdk/*` module also requires updating this repo's existing import allowlist test where present; `github.com/eshu-hq/eshu-mcp/localmcp` is outside standalone collector/service boundaries. Enforced mechanically by `shared_deps_boundary_test.go` (non-test Go files only; stdlib AST check banning deprecated `eshu-sdk/apicontract`, direct `go.opentelemetry.io/otel/exporters/*` or `sdk{metric,trace}.New*Provider` setup outside `eshu-sdk/otel`, direct `tree-sitter` / `go-sitter-forest` imports, and CGO `github.com/eshu-hq/eshu-parser` imports).
