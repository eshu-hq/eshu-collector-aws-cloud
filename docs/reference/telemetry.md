# Telemetry

This one-shot collector emits telemetry three ways, all bounded and all
safe to leave on: canonical JSON logs on stderr, metric deltas inside the
result document, and optional OTLP spans. Stdout always carries exactly
one JSON `collector.Result` document and nothing else.

## Bootstrap model (hybrid export)

Each `--sdk-stdio` invocation bootstraps through
`eshu-sdk/otel.BootstrapCollector`:

- **Trace context** is extracted from the request's W3C `trace_context`
  carrier (`traceparent` / `tracestate`), falling back to the
  `TRACEPARENT` / `TRACESTATE` environment variables for hosts whose
  protocol cannot carry it. The claim runs as a child of the host span.
- **Metrics** record in-process against an OTEL `ManualReader`. On
  completion the snapshot is serialized into `Result.Telemetry`
  (counters and explicit-bucket histograms) for host-side cumulative
  replay. A snapshot-resume page never replays page-zero deltas: only
  the process that collected stamps telemetry.
- **Spans** export over OTLP only when `OTEL_EXPORTER_OTLP_ENDPOINT` is
  set (see env vars below). Flush is bounded (500 ms default) and
  non-fatal: an unreachable endpoint never fails or stalls a claim.
- **Logs** use the canonical `telemetrycontract` JSON logger on stderr.

## Metrics

All series use the manifest prefix `eshu_dp_aws_cloud_collector_`.
Labels come only from closed sets (configured service, bounded call
outcome, read/posture outcome, retry error class, posture stream, fact
kind, mode). Account IDs, ARNs, and secret values never appear in a
label, and neither does the AWS region: region and per-service latency
and retry breakdowns stay on spans and on the stderr structured logs so
the combined series count stays strictly below the SDK telemetry cap
(`MaxTelemetrySeries` = 256) even in a worst-case mixed-outcome claim.

Across all 30 supported services, any number of regions, every read and
posture outcome, every SDK retry error class, and all 26 declared live
fact kinds simultaneously, the proven mathematical worst-case series
count for one live claim is **137 series** (`137 < 256`):

- `claims_total`: 1 (one `mode` and final claim `outcome` per invocation)
- `aws_api_calls_total`: <= 60 (30 services x 2 bounded call outcomes: `ok`, `error`)
- `aws_api_throttles_total`: <= 30 (30 services)
- `aws_sdk_retries_total`: <= 7 (7 closed-set retry `error_class` values; per-service and per-region counts stay on the stderr `aws sdk retries` log lines)
- `pages_total`: <= 2 (`inspector2` x `coverage`, `findings`)
- `facts_emitted_total`: <= 26 live fact kinds declared in `manifest.yaml` (file mode emits at most 3 local fixture kinds instead)
- `warnings_total`: <= 1 (one `mode` per invocation)
- `read_duration_seconds`: <= 9 (7 service-read outcomes plus 2 posture-only outcomes `truncated` and `canceled`)
- `collect_duration_seconds`: 1 (one `mode` and final claim `outcome` per invocation)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `eshu_dp_aws_cloud_collector_claims_total` | counter | `mode`, `outcome` | One per collected claim |
| `eshu_dp_aws_cloud_collector_aws_api_calls_total` | counter | `service`, `outcome` | One per service-region read attempt (`outcome` is `ok` or `error`) |
| `eshu_dp_aws_cloud_collector_aws_api_throttles_total` | counter | `service` | Reads whose outcome class is `throttled` |
| `eshu_dp_aws_cloud_collector_aws_sdk_retries_total` | counter | `error_class` | Retried AWS SDK attempts per attempt error class (claim-wide tally: service reads, posture reads, and STS) |
| `eshu_dp_aws_cloud_collector_pages_total` | counter | `service`, `stream` | Inspector v2 posture pages (`coverage`, `findings`) |
| `eshu_dp_aws_cloud_collector_facts_emitted_total` | counter | `kind` | Facts collected for the claim by kind (all pages, stamped on page zero) |
| `eshu_dp_aws_cloud_collector_warnings_total` | counter | `mode` | Warning facts collected for the claim (all pages) |
| `eshu_dp_aws_cloud_collector_read_duration_seconds` | histogram | `outcome` | Service-read and posture-read duration across bounded outcome classes |
| `eshu_dp_aws_cloud_collector_collect_duration_seconds` | histogram | `mode`, `outcome` | Whole-claim collect duration |

## Spans

| Span | Attributes | Meaning |
| --- | --- | --- |
| `aws_cloud.collect` | `mode` | The whole claim collect |
| `aws_cloud.service_read` | `service`, `region`, `pass`, `outcome` | One service-region read attempt |

## Logs (stderr)

Structured `slog` records are one JSON object each with the canonical
schema fields
`timestamp`, `severity_text`, `message`, `service_name`
(`eshu-collector-aws-cloud`), `service_namespace` (`eshu`), `component`
(`dev.eshu.collector.aws-cloud`), `runtime_role` (`collector`), and — when a
trace is active — `trace_id` and `span_id`. The historical `msg` key is
emitted beside `message` with the same value, so existing scanners that
key on `msg` keep working unchanged.

The AWS timing lines keep their exact messages and fields:

- `service read`: `account_id`, `service`, `region`, `pass` (`initial`
  or `end_of_pass_retry`), `duration_ms`, `outcome`, `error_code`,
  `sdk_retries`.
- `posture read`: `account_id`, `service`, `region`, `duration_ms`,
  `coverage_pages`, `finding_pages`, `rows`, `outcome`, `stop_reason`,
  `error_code`, `sdk_retries`, plus the posture-cycle fields.

No production path writes through the process-default logger: a missing
injected logger discards records instead of emitting plain text, and
after bootstrap the default logger is the canonical one.

Two legacy stderr lines are not `slog` records and do not carry the
canonical schema; hosts already parse them as-is, so they are kept
verbatim:

- `collector health: {...}` — the per-invocation health and
  resource-use snapshot, a JSON object after the fixed prefix.
- `{"event":"scope_cursor", ...}` — the bounded host scope-cursor
  decision record (`cursor_decision`, optional `reason`).

## Environment variables

| Variable | Effect |
| --- | --- |
| `TRACEPARENT` / `TRACESTATE` | W3C trace-context fallback when the request carries none |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Enables OTLP span export (unset = no export) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc` (default) or `http/protobuf` |
| `OTEL_EXPORTER_OTLP_INSECURE` | `true` disables TLS for bare `host:port` endpoints |

## Redaction guarantees

Telemetry carries counts, durations, and closed-set classes only. It
never carries account IDs in metric labels, ARNs, tag values, policy
documents, finding payloads, or credential material. (Stderr log lines
keep their long-standing `account_id` field, which names the claim's own
configured account and is required by host timing scanners.) Secret
redaction of fact payloads is unchanged and independent of telemetry.
