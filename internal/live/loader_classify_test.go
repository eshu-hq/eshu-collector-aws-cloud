// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// timeoutNetError satisfies net.Error the way a transport deadline does.
type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "i/o timeout" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return true }

func httpFailure(status int, err error) error {
	return &awshttp.ResponseError{ResponseError: &smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
		Err:      err,
	}}
}

// TestLoaderErrorClassTimeoutsAndServerFaults proves deadline, transport
// timeout, and AWS server-fault failures bound to network_timeout while the
// real code stays available for attributes.error_code; throttling and
// access denial keep their classes even on a 5xx status.
func TestLoaderErrorClassTimeoutsAndServerFaults(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		err       error
		wantClass string
		wantCode  string
	}{
		{"context deadline", fmt.Errorf("operation error X: %w", context.DeadlineExceeded), "network_timeout", "DeadlineExceeded"},
		{"transport timeout", fmt.Errorf("send request: %w", timeoutNetError{}), "network_timeout", "NetworkTimeout"},
		{"server fault code", &smithy.GenericAPIError{Code: "InternalFailure", Fault: smithy.FaultServer}, "network_timeout", "InternalFailure"},
		{"http 503 with unmodeled code", httpFailure(503, &smithy.GenericAPIError{Code: "ServiceUnavailable", Fault: smithy.FaultUnknown}), "network_timeout", "ServiceUnavailable"},
		{"http 500 without code", httpFailure(500, errors.New("upstream broke")), "network_timeout", "HTTP500"},
		{"throttle on 503 stays throttled", httpFailure(503, &smithy.GenericAPIError{Code: "Throttling", Fault: smithy.FaultServer}), "throttled", "Throttling"},
		{"denial on 5xx stays denied", httpFailure(500, &smithy.GenericAPIError{Code: "AccessDenied", Fault: smithy.FaultServer}), "access_denied", "AccessDenied"},
		{"client fault stays loader_error", &smithy.GenericAPIError{Code: "ValidationException", Fault: smithy.FaultClient}, "loader_error", "ValidationException"},
		{"http 400 without code stays loader_error", httpFailure(400, errors.New("bad")), "loader_error", "unknown"},
		{"cancellation stays loader_error", fmt.Errorf("op: %w", context.Canceled), "loader_error", "unknown"},
		{"plain error", errors.New("boom"), "loader_error", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			class, code := loaderErrorClass(tc.err)
			if class != tc.wantClass || code != tc.wantCode {
				t.Fatalf("loaderErrorClass = %s/%s, want %s/%s", class, code, tc.wantClass, tc.wantCode)
			}
			observation := loaderFailedObservation("sqs", "us-east-1", tc.err)
			if observation.ErrorClass != tc.wantClass || observation.Attributes["error_code"] != tc.wantCode {
				t.Fatalf("observation = %s / %v, want %s / %s", observation.ErrorClass, observation.Attributes["error_code"], tc.wantClass, tc.wantCode)
			}
		})
	}
}
