// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package trustedadvisor_test

import (
	"reflect"
	"strings"
	"testing"

	awsta "github.com/aws/aws-sdk-go-v2/service/trustedadvisor"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/trustedadvisor"
)

// TestTrustedAdvisorClientExposesReadOnlyOperationsOnly proves by reflection
// that the collector's Trusted Advisor client interface exposes strictly
// ListRecommendations and ListRecommendationResources and cannot call any
// mutating API such as UpdateRecommendationLifecycle or
// BatchUpdateRecommendationResourceExclusion.
func TestTrustedAdvisorClientExposesReadOnlyOperationsOnly(t *testing.T) {
	t.Parallel()

	clientType := reflect.TypeOf((*trustedadvisor.Client)(nil)).Elem()
	if clientType.Kind() != reflect.Interface {
		t.Fatalf("Client kind = %v, want interface", clientType.Kind())
	}

	want := map[string]bool{
		"ListRecommendations":         false,
		"ListRecommendationResources": false,
	}
	if got := clientType.NumMethod(); got != len(want) {
		t.Fatalf("Client exposes %d methods, want exactly %d", got, len(want))
	}

	forbiddenPrefixes := []string{"Update", "BatchUpdate", "Put", "Create", "Delete", "Modify", "Set"}
	for i := range clientType.NumMethod() {
		name := clientType.Method(i).Name
		for _, prefix := range forbiddenPrefixes {
			if strings.HasPrefix(name, prefix) {
				t.Fatalf("Client exposes forbidden mutating method %q", name)
			}
		}
		if _, ok := want[name]; !ok {
			t.Fatalf("Client exposes unexpected method %q", name)
		}
		want[name] = true
	}
	for name, seen := range want {
		if !seen {
			t.Fatalf("Client missing required read-only method %q", name)
		}
	}

	sdkClientType := reflect.TypeOf((*awsta.Client)(nil))
	if !sdkClientType.Implements(clientType) {
		t.Fatalf("*trustedadvisor.Client from aws-sdk-go-v2 does not implement trustedadvisor.Client")
	}
}
