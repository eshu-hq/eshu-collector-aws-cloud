# Boundaries

## What it reads, and what it won't

Live mode reads control-plane metadata and bounded, sanitized
security finding summaries (never raw finding descriptions, raw
request parameters, credentials, or session tokens): names,
ids, settings, and structured finding metadata, never raw contents.
Per `awscloud_doc.go` and `internal/live/doc.go`, it doesn't
read secret values, message bodies, or parameter values, doesn't
save raw policy documents, and calls no mutation APIs. Before any
reads, it checks with STS that the credentials belong to the target
account.

Environment values from ECS and Lambda, plus some account
contact fields, are redacted before any fact is built. GuardDuty
threat intel set lists, IP set lists, and filter criteria, Security Hub
raw descriptions, remediation text, notes, user-defined fields, product-field
dumps, and network/process payloads, Inspector v2 raw descriptions,
vulnerable package file paths, exploit prose, and code snippets, and
non-allowlisted Trusted Advisor resource metadata keys (such as `email`,
`phone`, `owner_name`, and raw positional columns) stay outside the contract.
SSM host inventory keeps six application row fields (name, version, release,
epoch, package ID, architecture) and three platform fields; hostnames, IP
addresses, URLs, summaries, publishers, install times, and every inventory
type other than `AWS:Application` stay outside the contract, and the
collector never creates or changes an inventory association.
Source URIs that embed credentials are refused outright.
Access is bounded by three allowlists: one account, named
regions, named services. Credentials come from the ambient
AWS chain only; the details are in
[configuration](../reference/configuration.md).

## What it never touches

The collector talks to AWS service APIs (reads only) and to
its own stdin and stdout. It never touches Postgres, the
graph, queues, leases, or any Eshu API, and it never starts
itself on a schedule. `doc.go` states the import boundary
and `boundary_test.go` enforces it: only the published SDK
modules get imported.
