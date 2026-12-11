# Vendored aws_ssm_host v1 payload schemas

These two files are byte-for-byte copies of the `aws_ssm_host_application`
and `aws_ssm_host_platform` v1 payload schemas from `eshu-hq/eshu`
(`sdk/go/factschema/schema/`, added by commit `2bf7083bf1`, the
eshu-hq/eshu#9556 contracts).

They are here because the pinned `eshu-sdk/factschema` release
(`v0.1.0-rc.22`) ships no schema, kind constant, or decoder for either kind.
Every other core-owned kind this collector emits is validated against
`fixturepack.SchemaFor`; these two cannot be until an SDK release carries
them. The collector's tests validate emitted SSM host payloads against these
copies instead.

| File | sha256 |
|---|---|
| `aws_ssm_host_application.v1.schema.json` | `4a5022e217d0478c1b306d26ede7430663b7a1699a9c02e3521ff6aaaa5975be` |
| `aws_ssm_host_platform.v1.schema.json` | `a81891952f7ffd5040db002886c23bc9ce1646cbf5e9a21dbcf954d17586f697` |

`ssm_host_schema_test.go` pins those digests, so an edit here fails the
tests. `TestSSMHostSchemasStillAbsentFromFixturePack` fails as soon as the
pinned fixture pack ships either schema. When that happens:

1. Delete this directory and the vendored fallback in `coreKindSchema`
   (root) and `liveCoreKindSchema` (`internal/live`).
2. Add `payloadSchemaRef` for both kinds in `manifest.yaml`.
3. Move `AWSKindSSMHostApplication` and `AWSKindSSMHostPlatform` onto the SDK
   kind constants and encode through the SDK seam.
