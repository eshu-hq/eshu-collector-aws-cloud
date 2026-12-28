# Troubleshoot the AWS Cloud collector

A few failures come up again and again:

- The run fails immediately on config. Check the three
  allowlists first. Missing or empty `allowed_regions` or
  `allowed_services` fails the run by design, and an
  unsupported service name gets rejected by name. Fields are
  in [configuration](../reference/configuration.md).
- The STS check fails. Your credentials don't belong to the
  account in `target_scopes.account_id`, or the
  `assume_role` role lives in a different account than the
  scope. The collector won't read an account its credentials
  don't match.
- Everything comes back partial. Read the `aws_warning`
  facts. They name the denied calls. Either grant those
  reads or accept the gap, but don't read "unread" as
  "absent" or "off." Which denials degrade is explained in
  [contracts](../concepts/contracts.md).
- A big account keeps hitting the time limit. The claim stops reading
  shortly before `claimTimeoutSeconds` and returns a partial result.
  The service that was mid-read and every service not yet started
  carry a `loader_failed` warning (`DeadlineExceeded` or
  `ClaimBudgetExhausted`), and core keeps their previous facts. That
  needs an Eshu core that supports `loader-failed` carry-forward; with an older
  core the partial generation retracts the old facts. Read
  the `service read` log lines to see which services were slow, then
  see [Retry and throttling](../reference/configuration.md#retry-and-throttling).
  Narrowing the regions or services per claim, or raising the timeout,
  gets the slow services read.
- Only Inspector v2 vulnerability posture is cut (a `posture-truncated`
  warning). Everything else was collected: posture is read last. Fewer
  regions per claim gives it more time. See
  [Inspector v2 reads](../reference/configuration-scanners.md#inspector-v2-reads).
- `ssm_host_inventory` is on but no host shows up. Read the
  `ssm host inventory poll` log line and the `aws_warning` facts for
  that service; each warning carries a `reason` and a `host_count`.
  `missing or invalid capture time` means the node has no
  `AWS-GatherSoftwareInventory` association collecting applications, so
  there is nothing dated to admit. `host not SSM-managed` and `host is
  not online` mean the instance ID is wrong for that region or the agent
  is not reporting. `inventory read denied` means the role lacks
  `ssm:DescribeInstanceInformation` or `ssm:ListInventoryEntries`. A
  host emits its platform fact only together with an admitted
  application capture. Core also needs producer grants for both
  `aws_ssm_host_*` kinds. See
  [SSM host inventory](../reference/configuration-scanners.md#ssm-host-inventory).
- The host rejects pages. `limits.maxPageBytes` was raised
  without raising the host's stdout cap to match. They move
  together or not at all.
- File mode locally: `go run ./cmd/collector --input
  testdata/complete.json` should always work. If it doesn't,
  you've broken something basic. Start there.
