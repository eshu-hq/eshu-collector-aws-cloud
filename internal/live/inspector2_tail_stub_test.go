// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// expiringContext is a collection context whose deadline the test fires by
// hand, so which read the claim budget dies in never depends on the wall clock.
// Err reports context.DeadlineExceeded once expire has been called, exactly as
// a real deadline does, and Deadline stays far away until then.
type expiringContext struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func newExpiringContext() *expiringContext {
	return &expiringContext{Context: context.Background(), done: make(chan struct{})}
}

func (c *expiringContext) expire() { c.once.Do(func() { close(c.done) }) }

func (c *expiringContext) Done() <-chan struct{} { return c.done }

func (c *expiringContext) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func (c *expiringContext) Deadline() (time.Time, bool) { return time.Now().Add(time.Hour), true }

// postureFindingJSON is one active EC2 finding that names a resource, so both
// the emission streams and the posture fold have something to hold on to.
func postureFindingJSON(t *testing.T, id, severity, instance string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"awsAccountId":    "123456789012",
		"findingArn":      "arn:aws:inspector2:us-east-1:123456789012:finding/" + id,
		"type":            "PACKAGE_VULNERABILITY",
		"title":           "t",
		"severity":        severity,
		"status":          "ACTIVE",
		"inspectorScore":  7.5,
		"firstObservedAt": 1765375200,
		"lastObservedAt":  1765378800,
		"resources": []map[string]any{
			{"type": "AWS_EC2_INSTANCE", "id": instance, "region": "us-east-1"},
		},
	})
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	return string(raw)
}

// findingsPage is one ListFindings response; an empty token ends the stream.
func findingsPage(token string, findings ...string) string {
	body := `{"findings":[` + strings.Join(findings, ",") + `]`
	if token != "" {
		body += `,"nextToken":"` + token + `"`
	}
	return body + "}"
}

// coveragePage is one ListCoverage response of active package-scanned EC2
// instances, owned by account; an empty token ends the stream.
func coveragePage(t *testing.T, account, token string, instances ...string) string {
	t.Helper()
	covered := make([]map[string]any, 0, len(instances))
	for _, instance := range instances {
		covered = append(covered, map[string]any{
			"accountId":    account,
			"resourceId":   instance,
			"resourceType": "AWS_EC2_INSTANCE",
			"scanType":     "PACKAGE",
			"scanStatus":   map[string]any{"statusCode": "ACTIVE", "reason": "SUCCESSFUL"},
		})
	}
	body := map[string]any{"coveredResources": covered}
	if token != "" {
		body["nextToken"] = token
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal coverage page: %v", err)
	}
	return string(raw)
}

// findingsRequest is the part of a ListFindings request body the stubs route
// on. The posture stream sends neither a resourceType nor a severity
// criterion; every emission stream with the default min_severity sends a
// severity.
type findingsRequest struct {
	FilterCriteria struct {
		Severity     []struct{ Value string } `json:"severity"`
		ResourceType []struct{ Value string } `json:"resourceType"`
	} `json:"filterCriteria"`
	NextToken string `json:"nextToken"`
}

// decodeFindingsRequest reads the whole request body, so the server notices a
// client abort while a handler is holding the response back.
func decodeFindingsRequest(t *testing.T, r *http.Request) findingsRequest {
	t.Helper()
	var request findingsRequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Errorf("read ListFindings body: %v", err)
		return request
	}
	if err := json.Unmarshal(body, &request); err != nil {
		t.Errorf("decode ListFindings body: %v", err)
	}
	return request
}

func (f findingsRequest) isPosture() bool {
	// Emission streams always send a severity at the default min_severity;
	// the posture fold never does, but the posture cycle sends one
	// resourceType per shard.
	return len(f.FilterCriteria.Severity) == 0
}

// coverageRequest is the part of a ListCoverage request body the stubs
// route on: the posture cycle sends one resourceType per shard.
type coverageRequest struct {
	FilterCriteria struct {
		ResourceType []struct{ Value string } `json:"resourceType"`
	} `json:"filterCriteria"`
	NextToken string `json:"nextToken"`
}

func decodeCoverageRequest(t *testing.T, r *http.Request) coverageRequest {
	t.Helper()
	var request coverageRequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Errorf("read ListCoverage body: %v", err)
		return request
	}
	if err := json.Unmarshal(body, &request); err != nil {
		t.Errorf("decode ListCoverage body: %v", err)
	}
	return request
}

// holdUntilClientGivesUp keeps a request unanswered until the client drops it.
func holdUntilClientGivesUp(r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(10 * time.Second):
	}
}

// tailStubCall describes one request the scripted Inspector2 endpoint served.
type tailStubCall struct {
	region string
	// kind is status, aggregation, coverage, posture, or emission:<severity>.
	kind string
	// n counts the requests of this region and kind, from 1.
	n int
	// resourceType is the one resourceType filter value of a coverage or
	// posture-cycle findings request, empty when the request sends none.
	resourceType string
	// nextToken is the request's pagination value.
	nextToken string
}

// tailStub is a scripted Inspector2 endpoint that logs every request in order.
// reply answers a request itself and reports true; false serves the default:
// an enabled account, one covered instance, one posture finding, and one HIGH
// emission finding.
type tailStub struct {
	t     *testing.T
	reply func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool

	mu     sync.Mutex
	log    []string
	counts map[string]int
}

func newTailStub(t *testing.T, reply func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool) *tailStub {
	return &tailStub{t: t, reply: reply, counts: map[string]int{}}
}

// note appends one event of a region to the log.
func (s *tailStub) note(region, event string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = append(s.log, region+" "+event)
}

func (s *tailStub) events() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.log)
}

// saw reports how many requests of kind a region received.
func (s *tailStub) saw(region, kind string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[region+" "+kind]
}

// signingRegion reads the region out of the SigV4 credential scope.
func signingRegion(r *http.Request) string {
	_, scope, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
	parts := strings.Split(scope, "/")
	if len(parts) < 3 {
		return ""
	}
	return parts[2]
}

func (s *tailStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	region := signingRegion(r)
	var kind, resourceType, nextToken string
	switch r.URL.Path {
	case "/status/batch/get":
		kind = "status"
	case "/findings/aggregation/list":
		kind = "aggregation"
	case "/coverage/list":
		kind = "coverage"
		request := decodeCoverageRequest(s.t, r)
		nextToken = request.NextToken
		if len(request.FilterCriteria.ResourceType) == 1 {
			resourceType = request.FilterCriteria.ResourceType[0].Value
		}
	case "/findings/list":
		request := decodeFindingsRequest(s.t, r)
		nextToken = request.NextToken
		if len(request.FilterCriteria.ResourceType) == 1 {
			resourceType = request.FilterCriteria.ResourceType[0].Value
		}
		kind = "posture"
		if !request.isPosture() {
			if len(request.FilterCriteria.Severity) != 1 {
				s.t.Errorf("emission request carries %d severity values", len(request.FilterCriteria.Severity))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			kind = "emission:" + request.FilterCriteria.Severity[0].Value
		}
	default:
		s.t.Errorf("unexpected Inspector2 path %q", r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// The body is read to the end, so an aborted client is noticed.
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		s.t.Errorf("drain %s body: %v", kind, err)
	}
	s.note(region, kind)
	s.mu.Lock()
	s.counts[region+" "+kind]++
	call := tailStubCall{region: region, kind: kind, n: s.counts[region+" "+kind], resourceType: resourceType, nextToken: nextToken}
	s.mu.Unlock()
	if s.reply != nil && s.reply(w, r, call) {
		return
	}
	s.serveDefault(w, r, call)
}

func (s *tailStub) serveDefault(w http.ResponseWriter, r *http.Request, call tailStubCall) {
	var body string
	switch call.kind {
	case "status":
		body = `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`
	case "aggregation":
		body = `{"aggregationType":"ACCOUNT","responses":[]}`
	case "coverage":
		body = coveragePage(s.t, "123456789012", "", "i-0covered")
	case "posture":
		body = findingsPage("", postureFindingJSON(s.t, "folded", "HIGH", "i-0folded"))
	case "emission:HIGH":
		body = findingsPage("", postureFindingJSON(s.t, "emitted", "HIGH", "i-0emitted"))
	default:
		body = findingsPage("")
	}
	serveJSON(s.t, body)(w, r)
}

// tailClaim is one claim of iam, inspector2, and lambda over a tailStub: iam
// and lambda are fakes that log their read, inspector2 is the production
// loader. The zero value reads us-east-1 under the default limits.
type tailClaim struct {
	regions  []string
	findings Inspector2FindingsConfig
	limits   collector.ResourceUse
	rotation ClaimRotationConfig
	logs     *syncBuffer
	// onLambda runs after the fake lambda loader logged its read.
	onLambda func(region string)
}

func (c tailClaim) run(ctx context.Context, t *testing.T, stub *tailStub) (Outcome, error) {
	t.Helper()
	if len(c.regions) == 0 {
		c.regions = []string{"us-east-1"}
	}
	if c.limits == (collector.ResourceUse{}) {
		c.limits = collector.DefaultResourceUse()
	}
	config := Config{
		AccountID: "123456789012", Regions: c.regions, Services: []string{"iam", "inspector2", "lambda"},
		Limits: c.limits, Retry: RetryConfig{MaxAttempts: 1}, Inspector2Findings: c.findings,
		ClaimRotation: c.rotation,
	}
	fake := func(service string, then func(string)) Loader {
		return func(_ context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			stub.note(cfg.Region, service)
			if then != nil {
				then(cfg.Region)
			}
			return []collector.Record{{ID: "arn:" + service + ":" + cfg.Region, Name: service}}, nil
		}
	}
	reader := findingRetryCollector(stubAWSConfig(t, stub))
	reader.Loaders = configureInspector2Loader(map[string]Loader{
		"iam":    fake("iam", nil),
		"lambda": fake("lambda", c.onLambda),
	}, config, cfgTimeFixed)
	if c.logs != nil {
		reader.Logger = slog.New(slog.NewJSONHandler(c.logs, nil))
	}
	return reader.CollectReport(ctx, config)
}

// inspector2Warnings returns the inspector2 warnings of an outcome.
func inspector2Warnings(outcome Outcome) []collector.WarningObservation {
	var out []collector.WarningObservation
	for _, warning := range outcome.WarningObservations {
		if warning.Boundary.ServiceKind == "inspector2" {
			out = append(out, warning)
		}
	}
	return out
}

// postureRows renders each posture as "id status reason truncated".
func postureRows(outcome Outcome) []string {
	var out []string
	for _, posture := range outcome.VulnerabilityPostures {
		truncated := posture.Truncated != nil && *posture.Truncated
		row := posture.ResourceID + " " + posture.ScanStatus + " " + posture.ScanStatusReason
		if truncated {
			row += " truncated"
		}
		out = append(out, row)
	}
	slices.Sort(out)
	return out
}
