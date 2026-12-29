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
