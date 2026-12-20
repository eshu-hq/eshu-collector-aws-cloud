// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"testing"

	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// TestStubAWSConfigSurvivesResponseBeforeRequestBodyDrain is the regression
// test for the TestInspector2MultiPageOver2500FindingsRollupWithoutTruncation
// flake. net/http's request writer drains the body once more after the
// declared bytes (io.Copy to io.Discard), which prefers the body's WriterTo.
// smithy-go closes the request body as soon as response headers arrive
// (ClientHandler.Handle), so a response that arrives before that drain
// exposes the closed body's WriteTo. Up to smithy-go v1.29.0 that returned
// io.EOF as an error, and the transport closed the connection while the SDK
// was still reading a large response body ("use of closed network
// connection"). aws/smithy-go#728 fixed this in v1.31.2: a closed
// safeWriteToReadCloser returns (0, nil) from WriteTo.
//
// The first phase proves that fix deterministically against the real
// smithy-go request body (no synthetic body, no hideBodyWriterTo wrapper):
// Build the body the way the SDK does, close it the way ClientHandler does
// once headers arrive, then WriteTo must be a no-op. The second phase drives
// the real smithy ClientHandler against the stubAWSConfig server (which no
// longer hides WriterTo) with a large response; it is a live regression
// guard, not statistical proof — the original flake fired 3 times in
// 38,000 runs.
func TestStubAWSConfigSurvivesResponseBeforeRequestBodyDrain(t *testing.T) {
	t.Parallel()

	const responseBytes = 512 << 10
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Errorf("read stub request: %v", err)
		}
		if _, err := w.Write(bytes.Repeat([]byte("x"), responseBytes)); err != nil {
			t.Errorf("write stub response: %v", err)
		}
	}))
	endpoint, err := url.Parse(*cfg.BaseEndpoint)
	if err != nil {
		t.Fatalf("parse stub endpoint: %v", err)
	}
	payload := []byte(`{"nextToken":"1"}`)
	newSmithyRequest := func() *smithyhttp.Request {
		t.Helper()
		req, ok := smithyhttp.NewStackRequest().(*smithyhttp.Request)
		if !ok {
			t.Fatal("NewStackRequest did not return *smithyhttp.Request")
		}
		req.Method = http.MethodPost
		req.URL = endpoint
		smithyReq, err := req.SetStream(bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("set smithy request stream: %v", err)
		}
		return smithyReq
	}

	// Deterministic phase: a closed smithy body must drain as (0, nil).
	built := newSmithyRequest().Build(t.Context())
	writeTo, ok := built.Body.(io.WriterTo)
	if !ok {
		t.Fatalf("built smithy body = %T, want io.WriterTo", built.Body)
	}
	if err := built.Body.Close(); err != nil {
		t.Fatalf("close built smithy body: %v", err)
	}
	if n, err := writeTo.WriteTo(io.Discard); n != 0 || err != nil {
		t.Fatalf("closed smithy body WriteTo = %d, %v; want 0, nil (aws/smithy-go#728, v1.31.2+)", n, err)
	}

	// Live phase: the real smithy handler against the stub, no WriterTo
	// hiding, must deliver the whole large response.
	handler := smithyhttp.NewClientHandlerWithOptions(cfg.HTTPClient)
	out, _, err := handler.Handle(t.Context(), newSmithyRequest())
	if err != nil {
		t.Fatalf("smithy handler: %v", err)
	}
	resp, ok := out.(*smithyhttp.Response)
	if !ok {
		t.Fatalf("smithy handler returned %T, want *smithyhttp.Response", out)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()
	got, err := io.ReadAll(resp.Body)
	if err != nil || len(got) != responseBytes {
		t.Fatalf("read response = %d bytes, %v; want %d bytes and no error", len(got), err, responseBytes)
	}
}
