// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// inspector2StubCall is one ListFindings request the criteria stub served.
type inspector2StubCall struct {
	// resourceType and severity are the single EQUALS values of the request
	// criteria; empty when the criterion was absent.
	resourceType string
	severity     string
	token        string
	// sortOK reports that the request carried INSPECTOR_SCORE DESC sorting.
	sortOK bool
}

// inspector2CriteriaStub is a fake Inspector2 ListFindings endpoint. It
// applies the request's findingStatus, awsAccountId, resourceType, and
// severity criteria to a fixed finding set, sorts by Inspector score
// descending (missing score last, original order for ties), and pages the
// result. It fails the test on any criterion field it does not know, any
// non-EQUALS comparison, and any criterion field carrying more than one value,
// because the combine semantics of a multi-value list are undocumented.
type inspector2CriteriaStub struct {
	t        *testing.T
	findings []inspector2StubFinding
	// postureSize and emissionSize are the page sizes served for requests
	// of the posture and emission streams. They deliberately ignore the
	// client's maxResults, as AWS may return fewer items than requested.
	postureSize  int
	emissionSize int
	// ignoreResourceType makes the stub return findings of every type for a
	// resourceType request, modelling a server that drops the criterion.
	ignoreResourceType bool
	// fail, when set, may answer a call with an error instead of a page.
	fail func(call inspector2StubCall, callNumber int) (status int, code string, failed bool)
	// pageOverride, when set, may replace the served page for a call.
	pageOverride func(call inspector2StubCall) (body string, ok bool)

	mu    sync.Mutex
	calls []inspector2StubCall
}

type inspector2StubFinding struct {
	raw      json.RawMessage
	arn      string
	severity string
	status   string
	account  string
	score    *float64
	types    []string
}

func newInspector2CriteriaStub(t *testing.T, findingsJSON string, pageSize int) *inspector2CriteriaStub {
	t.Helper()
	var doc struct {
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(findingsJSON), &doc); err != nil {
		t.Fatalf("decode stub findings: %v", err)
	}
	stub := &inspector2CriteriaStub{t: t, postureSize: pageSize, emissionSize: pageSize}
	for _, raw := range doc.Findings {
		var f struct {
			FindingArn     string   `json:"findingArn"`
			Severity       string   `json:"severity"`
			Status         string   `json:"status"`
			AwsAccountId   string   `json:"awsAccountId"`
			InspectorScore *float64 `json:"inspectorScore"`
			Resources      []struct {
				Type string `json:"type"`
			} `json:"resources"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("decode stub finding: %v", err)
		}
		entry := inspector2StubFinding{raw: raw, arn: f.FindingArn, severity: f.Severity, status: f.Status, account: f.AwsAccountId, score: f.InspectorScore}
		for _, resource := range f.Resources {
			entry.types = append(entry.types, resource.Type)
		}
		stub.findings = append(stub.findings, entry)
	}
	return stub
}

// handle serves one decoded ListFindings request.
func (s *inspector2CriteriaStub) handle(w http.ResponseWriter, r *http.Request, body map[string]any) {
	s.t.Helper()
	criteria := stubMap(body["filterCriteria"])
	values := map[string]string{}
	for field, raw := range criteria {
		switch field {
		case "findingStatus", "awsAccountId", "resourceType", "severity":
		default:
			s.t.Errorf("ListFindings carries unexpected criterion %q: %v", field, raw)
			continue
		}
		list, isList := raw.([]any)
		if !isList || len(list) != 1 {
			s.t.Errorf("criterion %q has %d values, want exactly 1 (multi-value combine semantics are undocumented): %v", field, len(list), raw)
			continue
		}
		entry := stubMap(list[0])
		if entry["comparison"] != "EQUALS" {
			s.t.Errorf("criterion %q comparison = %v, want EQUALS", field, entry["comparison"])
		}
		values[field] = stubString(entry["value"])
	}
	token := stubString(body["nextToken"])
	sortCriteria := stubMap(body["sortCriteria"])
	call := inspector2StubCall{
		resourceType: values["resourceType"],
		severity:     values["severity"],
		token:        token,
		sortOK:       sortCriteria["field"] == "INSPECTOR_SCORE" && sortCriteria["sortOrder"] == "DESC",
	}
	s.mu.Lock()
	s.calls = append(s.calls, call)
	callNumber := len(s.calls)
	s.mu.Unlock()

	if s.fail != nil {
		if status, code, failed := s.fail(call, callNumber); failed {
			serveJSONError(s.t, w, status, code)
			return
		}
	}
	if s.pageOverride != nil {
		if page, ok := s.pageOverride(call); ok {
			serveJSON(s.t, page)(w, r)
			return
		}
	}

	var matched []inspector2StubFinding
	for _, f := range s.findings {
		if want := values["findingStatus"]; want != "" && f.status != want {
			continue
		}
		if want := values["awsAccountId"]; want != "" && f.account != want {
			continue
		}
		if want := values["severity"]; want != "" && f.severity != want {
			continue
		}
		if want := values["resourceType"]; want != "" && !s.ignoreResourceType && !containsString(f.types, want) {
			continue
		}
		matched = append(matched, f)
	}
	sort.SliceStable(matched, func(i, j int) bool {
		a, b := matched[i].score, matched[j].score
		switch {
		case a == nil:
			return false
		case b == nil:
			return true
		default:
			return *a > *b
		}
	})
	size := s.postureSize
	if !call.isPosture() {
		size = s.emissionSize
	}
	offset := 0
	if token != "" {
		parsed, err := strconv.Atoi(strings.TrimPrefix(token, "off:"))
		if err != nil {
			s.t.Errorf("unexpected nextToken %q", token)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		offset = parsed
	}
	end := offset + size
	next := ""
	if end < len(matched) {
		next = fmt.Sprintf("off:%d", end)
	} else {
		end = len(matched)
	}
	if offset > end {
		offset = end
	}
	page := struct {
		Findings  []json.RawMessage `json:"findings"`
		NextToken string            `json:"nextToken,omitempty"`
	}{Findings: []json.RawMessage{}, NextToken: next}
	for _, f := range matched[offset:end] {
		page.Findings = append(page.Findings, f.raw)
	}
	encoded, err := json.Marshal(page)
	if err != nil {
		s.t.Fatalf("encode stub page: %v", err)
	}
	serveJSON(s.t, string(encoded))(w, r)
}

// snapshot returns a copy of the calls served so far.
func (s *inspector2CriteriaStub) snapshot() []inspector2StubCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]inspector2StubCall(nil), s.calls...)
}

// isPosture reports a request of the posture stream, which carries neither a
// resourceType nor a severity criterion.
func (c inspector2StubCall) isPosture() bool { return c.resourceType == "" && c.severity == "" }

// emissionCalls returns the calls that carried a resourceType or severity
// criterion.
func (s *inspector2CriteriaStub) emissionCalls() []inspector2StubCall {
	var out []inspector2StubCall
	for _, call := range s.snapshot() {
		if !call.isPosture() {
			out = append(out, call)
		}
	}
	return out
}

// postureCalls returns the calls of the posture stream.
func (s *inspector2CriteriaStub) postureCalls() []inspector2StubCall {
	var out []inspector2StubCall
	for _, call := range s.snapshot() {
		if call.isPosture() {
			out = append(out, call)
		}
	}
	return out
}

// emissionPairs returns the distinct (resourceType, severity) pairs of the
// emission calls, in first-seen order, failing the test on a repeated pair
// with a first-page token because each stream must start exactly once.
func (s *inspector2CriteriaStub) emissionPairs() [][2]string {
	var pairs [][2]string
	seen := map[[2]string]bool{}
	for _, call := range s.emissionCalls() {
		pair := [2]string{call.resourceType, call.severity}
		if call.token == "" && seen[pair] {
			s.t.Errorf("stream %v started more than once", pair)
		}
		if !seen[pair] {
			seen[pair] = true
			pairs = append(pairs, pair)
		}
	}
	return pairs
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// stubFindingJSON renders one Inspector finding for the criteria stub.
func stubFindingJSON(id, severity string, score float64, resourceTypes ...string) string {
	resources := make([]string, 0, len(resourceTypes))
	for i, resourceType := range resourceTypes {
		resources = append(resources, fmt.Sprintf(`{"type":%q,"id":"res-%s-%d","region":"us-east-1"}`, resourceType, id, i))
	}
	return fmt.Sprintf(`{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/%s","type":"PACKAGE_VULNERABILITY","title":"t","severity":%q,"status":"ACTIVE","inspectorScore":%.1f,"firstObservedAt":1765375200,"lastObservedAt":1765378800,"resources":[%s]}`,
		id, severity, score, strings.Join(resources, ","))
}

func stubFindingsDoc(findings ...string) string {
	return `{"findings":[` + strings.Join(findings, ",") + `]}`
}

// stubMap returns v as a JSON object, or nil when it is not one.
func stubMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// stubString returns v as a string, or "" when it is not one.
func stubString(v any) string {
	if text, ok := v.(string); ok {
		return text
	}
	return ""
}
