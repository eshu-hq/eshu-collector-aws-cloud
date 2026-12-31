# Architecture

## Place in Eshu

This collector is a leaf reader in Eshu. Core issues claims,
the host starts this binary once per claim, the collector
reads one AWS account and writes one result to stdout, and
the host commits the facts for core to store and answer
over. Keeping AWS reads in their own collector lets core
stay source-neutral, and lets this code ship and be pinned
on its own. The collector writes nothing to Eshu storage
itself.

Diagrams live in [diagrams](../diagrams/README.md). The
[top-level README](../../README.md) keeps one overview
diagram.

## Shape of the collector

- Image entry point `/usr/local/bin/collector --sdk-stdio`,
  speaking `collector-sdk/v1alpha1` or `v1alpha3` (paged
  results on `v1alpha3`).
- Manifest compatibility with core `>=0.1.1 <0.2.0`. Core `v0.1.0`
  rejects the host scope cursor; the floor assumes
  the next core release is the first to carry it.
  ([manifest.yaml](../../manifest.yaml)).
- Go `1.26.12` pinned in `go.mod` (module
  `github.com/eshu-hq/eshu-collector-aws-cloud`); SDK pins
  `eshu-sdk/collector` and `eshu-sdk/factschema v0.4.0`
  (see `go.mod` for exact versions).
- No endpoint, queue, or datastore handle. See
  [boundaries](../concepts/boundaries.md).

## Related repos

- [eshu](https://github.com/eshu-hq/eshu): core. It issues
  claims, stores the facts, and answers questions over them.
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk): the
  collector contract this binary speaks.
- [eshu-extension-host](https://github.com/eshu-hq/eshu-extension-host):
  the standalone host that can run component collectors like
  this one.
- [Collector Authoring Guide](https://github.com/eshu-hq/eshu/blob/main/docs/public/guides/collector-authoring.md)
  and [Community Extension Authoring](https://github.com/eshu-hq/eshu/blob/main/docs/public/extend/community-extension-authoring.md):
  canonical Eshu collector protocol and extension authoring docs.
