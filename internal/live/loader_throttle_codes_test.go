// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/smithy-go"
)

// pinnedSDKThrottleCodes is the exact retry.DefaultThrottleErrorCodes set at
// the pinned aws-sdk-go-v2 version (v1.49.1). The test below fails when an SDK
// bump changes the set, so the classifier union is reviewed deliberately.
var pinnedSDKThrottleCodes = []string{
	"BandwidthLimitExceeded", "EC2ThrottledException", "LimitExceededException",
	"PriorRequestNotComplete", "ProvisionedThroughputExceededException",
	"RequestLimitExceeded", "RequestThrottled", "RequestThrottledException",
	"SlowDown", "ThrottledException", "Throttling", "ThrottlingException",
	"TooManyRequestsException", "TransactionInProgressException",
}

// TestThrottlingCodesTrackSDKSet pins the SDK set at the pinned version and
// proves the classifier throttles exactly the SDK set plus the reviewed local
// extra, so the end-of-pass retry never disagrees with the SDK's own retryer.
func TestThrottlingCodesTrackSDKSet(t *testing.T) {
	t.Parallel()

	var sdk []string
	for code := range retry.DefaultThrottleErrorCodes {
		sdk = append(sdk, code)
	}
	sort.Strings(sdk)
	if strings.Join(sdk, ",") != strings.Join(pinnedSDKThrottleCodes, ",") {
		t.Fatalf("retry.DefaultThrottleErrorCodes = %v, pinned %v: review the union after the SDK bump", sdk, pinnedSDKThrottleCodes)
	}
	want := map[string]bool{"Throttled": true}
	for _, code := range pinnedSDKThrottleCodes {
		want[code] = true
	}
	for code := range want {
		if !isThrottlingCode(code) {
			t.Errorf("isThrottlingCode(%q) = false, want true", code)
		}
		class, got := loaderErrorClass(&smithy.GenericAPIError{Code: code, Fault: smithy.FaultClient})
		if class != "throttled" || got != code {
			t.Errorf("loaderErrorClass(%q) = %s/%s, want throttled with the code kept", code, class, got)
		}
	}
	for _, code := range []string{"ValidationException", "AccessDenied", "InternalFailure", ""} {
		if isThrottlingCode(code) {
			t.Errorf("isThrottlingCode(%q) = true, want false", code)
		}
	}
}

// TestLoaderErrorClassHTTP429 proves a 429 is throttled whatever its code,
// keeps a present code, reports HTTP429 when none arrived, and never outranks
// access denial.
func TestLoaderErrorClassHTTP429(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		err       error
		wantClass string
		wantCode  string
	}{
		{"429 with unlisted code", httpFailure(429, &smithy.GenericAPIError{Code: "SomeNewLimit", Fault: smithy.FaultClient}), "throttled", "SomeNewLimit"},
		{"429 without code", httpFailure(429, errors.New("slow down")), "throttled", "HTTP429"},
		{"429 with empty api code", httpFailure(429, &smithy.GenericAPIError{Code: " ", Fault: smithy.FaultClient}), "throttled", "HTTP429"},
		{"429 access denied stays denied", httpFailure(429, &smithy.GenericAPIError{Code: "AccessDenied", Fault: smithy.FaultClient}), "access_denied", "AccessDenied"},
		{"deadline beats 429", httpFailure(429, fmt.Errorf("op: %w", context.DeadlineExceeded)), "network_timeout", "DeadlineExceeded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			class, code := loaderErrorClass(tc.err)
			if class != tc.wantClass || code != tc.wantCode {
				t.Fatalf("loaderErrorClass = %s/%s, want %s/%s", class, code, tc.wantClass, tc.wantCode)
			}
		})
	}
}
