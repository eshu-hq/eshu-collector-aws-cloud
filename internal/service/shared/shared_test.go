// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package shared

import (
	"reflect"
	"testing"
	"time"
)

// This file pins the union of the port-parity vectors the consolidated
// helpers carried in every internal/service/* package: each case below
// repeats a frozen in-tree literal or a verified canonical semantic from
// the per-service port reports.

func TestCloneStringMap(t *testing.T) {
	t.Parallel()
	if got := CloneStringMap(nil); got != nil {
		t.Fatalf("CloneStringMap(nil) = %#v, want nil", got)
	}
	if got := CloneStringMap(map[string]string{}); got != nil {
		t.Fatalf("CloneStringMap(empty) = %#v, want nil", got)
	}
	if got := CloneStringMap(map[string]string{"  ": "x"}); got != nil {
		t.Fatalf("CloneStringMap(blank keys) = %#v, want nil", got)
	}
	got := CloneStringMap(map[string]string{" k ": " v "})
	want := map[string]string{"k": " v "}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CloneStringMap() = %#v, want %#v (keys trimmed, values kept)", got, want)
	}
	got = CloneStringMap(map[string]string{"b": "1", "  ": "x", " a ": "2"})
	want = map[string]string{"a": "2", "b": "1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CloneStringMap() = %#v, want %#v (blank keys dropped)", got, want)
	}
}

func TestCloneStrings(t *testing.T) {
	t.Parallel()
	if got := CloneStrings(nil); got != nil {
		t.Fatalf("CloneStrings(nil) = %#v, want nil", got)
	}
	if got := CloneStrings([]string{"  ", ""}); got != nil {
		t.Fatalf("CloneStrings(blanks) = %#v, want nil", got)
	}
	got := CloneStrings([]string{" x ", "", "x"})
	want := []string{"x", "x"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CloneStrings() = %#v, want %#v (trimmed, duplicates kept)", got, want)
	}
	got = CloneStrings([]string{"b", "a", "b"})
	want = []string{"b", "a", "b"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CloneStrings() = %#v, want %#v (order kept, no de-duplication)", got, want)
	}
}

func TestFirstNonEmpty(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		values []string
		want   string
	}{
		{"none", nil, ""},
		{"blank only", []string{"", "  ", "\t"}, ""},
		{"first wins trimmed", []string{"", "  a ", "b"}, "a"},
		{"single", []string{"x"}, "x"},
		{"later values ignored", []string{"a", "b"}, "a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := FirstNonEmpty(tc.values...); got != tc.want {
				t.Fatalf("FirstNonEmpty(%q) = %q, want %q", tc.values, got, tc.want)
			}
		})
	}
}

func TestIsARN(t *testing.T) {
	t.Parallel()
	cases := []struct {
		value string
		want  bool
	}{
		{"arn:aws:s3:::b", true},
		{"  arn:aws:iam::123:role/x ", true},
		{"", false},
		{"   ", false},
		{"arn", false},
		{"ARN:aws:s3:::b", false},
		{"bucket", false},
	}
	for _, tc := range cases {
		if got := IsARN(tc.value); got != tc.want {
			t.Errorf("IsARN(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

func TestTimeOrNil(t *testing.T) {
	t.Parallel()
	if got := TimeOrNil(time.Time{}); got != nil {
		t.Fatalf("TimeOrNil(zero) = %#v, want nil", got)
	}
	in := time.Date(2026, 3, 4, 5, 6, 7, 0, time.FixedZone("X", 2*3600))
	want := time.Date(2026, 3, 4, 3, 6, 7, 0, time.UTC)
	if got, ok := TimeOrNil(in).(time.Time); !ok || !got.Equal(want) {
		t.Fatalf("TimeOrNil() = %#v, want %v", TimeOrNil(in), want)
	}
}

func TestARNForBucket(t *testing.T) {
	t.Parallel()
	if got, want := ARNForBucket("aws", "b"), "arn:aws:s3:::b"; got != want {
		t.Fatalf("ARNForBucket() = %q, want %q", got, want)
	}
	if got, want := ARNForBucket("aws-us-gov", "b"), "arn:aws-us-gov:s3:::b"; got != want {
		t.Fatalf("ARNForBucket(gov) = %q, want %q", got, want)
	}
	if got, want := ARNForBucket("aws-cn", "cn-bucket"), "arn:aws-cn:s3:::cn-bucket"; got != want {
		t.Fatalf("ARNForBucket(china) = %q, want %q", got, want)
	}
	if got, want := ARNForBucket("aws", "  b  "), "arn:aws:s3:::b"; got != want {
		t.Fatalf("ARNForBucket(padded) = %q, want %q", got, want)
	}
	if got := ARNForBucket("aws", "  "); got != "" {
		t.Fatalf("ARNForBucket(blank) = %q, want empty", got)
	}
	if got := ARNForBucket("aws", ""); got != "" {
		t.Fatalf("ARNForBucket(empty) = %q, want empty", got)
	}
	preformed := "arn:aws:s3:::already"
	if got := ARNForBucket("aws", preformed); got != preformed {
		t.Fatalf("ARNForBucket(preformed) = %q, want %q", got, preformed)
	}
}
