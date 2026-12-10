// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptrace"
	"testing"
	"time"
)

// smithyLikeBody mimics smithy-go's safeWriteToReadCloser: once the SDK
// closes it (it does so as soon as response headers arrive) WriteTo returns
// io.EOF as an error instead of (0, nil). The gate holds WriteTo back until
// the test says the response headers were already received, which is the
// interleaving a loaded machine produces by scheduling.
type smithyLikeBody struct {
	*bytes.Reader
	gate chan struct{}
}

func (b *smithyLikeBody) Close() error { return nil }

func (b *smithyLikeBody) WriteTo(w io.Writer) (int64, error) {
	<-b.gate
	return 0, io.EOF
}

// TestStubAWSConfigSurvivesResponseBeforeRequestBodyDrain is the regression
// test for the TestInspector2MultiPageOver2500FindingsRollupWithoutTruncation
// flake. net/http's request writer drains the body once more after the
// declared bytes (io.Copy to io.Discard), which prefers the body's WriterTo.
// smithy-go's closed body returns io.EOF from WriteTo, so a response that
// arrives before that drain made the transport close the connection while the
// SDK was still reading a large response body ("use of closed network
// connection"). The stub client must not expose that failure.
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

	body := &smithyLikeBody{Reader: bytes.NewReader([]byte(`{"nextToken":"1"}`)), gate: make(chan struct{})}
	wrote := make(chan struct{})
	trace := &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { close(wrote) }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), http.MethodPost, *cfg.BaseEndpoint, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.ContentLength = int64(body.Len())

	client, ok := cfg.HTTPClient.(*http.Client)
	if !ok {
		t.Fatalf("stub HTTPClient = %T, want *http.Client", cfg.HTTPClient)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do error = %v", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()
	// The response headers are in: the SDK would close the request body now.
	close(body.gate)
	select {
	case <-wrote:
	case <-time.After(10 * time.Second):
		t.Fatal("request write never finished")
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil || len(got) != responseBytes {
		t.Fatalf("read response = %d bytes, %v; want %d bytes and no error", len(got), err, responseBytes)
	}
}
