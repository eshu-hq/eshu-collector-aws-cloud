// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Command collector is the standalone Eshu AWS Cloud collector binary. It
// reads control-plane metadata for one AWS claim and emits versioned fact
// families, either as a local single-shot run (flags: --input, --source-uri,
// --previous-digest, --max-*) or as an SDK stdio satellite (--sdk-stdio)
// that serves the host-negotiated wire contract: v1alpha1 single-shot
// passthrough, or v1alpha3 paged emission through the collect-once walk
// snapshot with wall-time-bounded collection and health telemetry on
// stderr.
package main
