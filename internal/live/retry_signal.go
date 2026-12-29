// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	awsmiddle "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/smithy-go"
	smithymiddle "github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// Bounded low-cardinality error classes for retried AWS SDK attempts. Every
// retried attempt maps into this closed set so logs never emit raw error
// strings or high-cardinality values.
const (
	retryErrorClassClosedConnection = "closed_connection"
	retryErrorClassThrottled        = "throttled"
	retryErrorClassTimeout          = "timeout"
	retryErrorClassTransient5xx     = "transient_5xx"
	retryErrorClassClockSkew        = "clock_skew"
	retryErrorClassNetworkError     = "network_error"
	retryErrorClassOther            = "other"
)

const (
	sdkRetryObserverMiddlewareID = "eshuSDKRetryObserver"
	retryServiceHostAuth         = "credential_endpoint"
)

// SDKRetryCount records the retried AWS SDK attempts for one (service, region,
// error_class) triple during a claim. Only attempts that the SDK retryer
// actually retried are counted; zero-retry calls contribute nothing.
type SDKRetryCount struct {
	Service    string
	Region     string
	ErrorClass string
	Count      int
}

type sdkRetryKey struct {
	service    string
	region     string
	errorClass string
}

// SDKRetries returns a sorted copy of the non-zero retried AWS SDK attempt
// buckets observed during the claim. Zero-retry claims return nil.
func (o Outcome) SDKRetries() []SDKRetryCount {
	return slices.Clone(o.sdkRetries)
}

// sdkRetryTally accumulates retried AWS SDK attempts for one claim across all
// clients, including STS credential exchanges and service reads.
type sdkRetryTally struct {
	mu     sync.Mutex
	counts map[sdkRetryKey]int
}

func (t *sdkRetryTally) record(service, region, errorClass string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.counts == nil {
		t.counts = make(map[sdkRetryKey]int)
	}
	t.counts[sdkRetryKey{service: service, region: region, errorClass: errorClass}]++
}

// snapshot returns all non-zero retry buckets sorted deterministically by
// region, service, and error_class.
func (t *sdkRetryTally) snapshot() []SDKRetryCount {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.counts) == 0 {
		return nil
	}
	out := make([]SDKRetryCount, 0, len(t.counts))
	for k, n := range t.counts {
		if n <= 0 {
			continue
		}
		out = append(out, SDKRetryCount{
			Service:    k.service,
			Region:     k.region,
			ErrorClass: k.errorClass,
			Count:      n,
		})
	}
	slices.SortFunc(out, func(a, b SDKRetryCount) int {
		if c := cmp.Compare(a.Region, b.Region); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Service, b.Service); c != 0 {
			return c
		}
		return cmp.Compare(a.ErrorClass, b.ErrorClass)
	})
	return out
}

type sdkRetryTallyContextKey struct{}

func contextWithSDKRetryTally(ctx context.Context, tally *sdkRetryTally) context.Context {
	if tally == nil {
		return ctx
	}
	return context.WithValue(ctx, sdkRetryTallyContextKey{}, tally)
}

func sdkRetryTallyFrom(ctx context.Context) *sdkRetryTally {
	if tally, ok := ctx.Value(sdkRetryTallyContextKey{}).(*sdkRetryTally); ok {
		return tally
	}
	return nil
}

type readRetryCounterContextKey struct{}

func contextWithReadRetryCounter(ctx context.Context, counter *atomic.Int64) context.Context {
	if counter == nil {
		return ctx
	}
	return context.WithValue(ctx, readRetryCounterContextKey{}, counter)
}

func readRetryCounterFrom(ctx context.Context) *atomic.Int64 {
	if counter, ok := ctx.Value(readRetryCounterContextKey{}).(*atomic.Int64); ok {
		return counter
	}
	return nil
}

// sdkRetryObserver is a Smithy Finalize middleware installed ahead of the SDK
// Retry middleware via aws.Config.APIOptions. It observes retry.GetAttemptResults
// after every operation completes (recovered or failed) without replacing the
// SDK HTTP client (*awshttp.BuildableClient) or wrapping the SDK retryer.
type sdkRetryObserver struct {
	tally              *sdkRetryTally
	fallbackRegion     string
	credentialEndpoint bool
}

func (*sdkRetryObserver) ID() string { return sdkRetryObserverMiddlewareID }

func (o *sdkRetryObserver) HandleFinalize(
	ctx context.Context,
	in smithymiddle.FinalizeInput,
	next smithymiddle.FinalizeHandler,
) (smithymiddle.FinalizeOutput, smithymiddle.Metadata, error) {
	out, metadata, err := next.HandleFinalize(ctx, in)
	results, ok := retry.GetAttemptResults(metadata)
	if !ok {
		return out, metadata, err
	}
	service := retryServiceHostAuth
	if !o.credentialEndpoint {
		service = normalizeSDKService(awsmiddle.GetServiceID(ctx))
	}
	region := resolveSDKRegion(ctx, o.fallbackRegion)
	for _, attempt := range results.Results {
		if !attempt.Retried {
			continue
		}
		o.record(ctx, service, region, classifySDKRetryError(attempt.Err))
	}
	return out, metadata, err
}

func (o *sdkRetryObserver) record(ctx context.Context, service, region, errorClass string) {
	tally := o.tally
	if tally == nil {
		tally = sdkRetryTallyFrom(ctx)
	}
	if tally != nil {
		tally.record(service, region, errorClass)
	}
	// Credential-endpoint retries (container credentials, IMDS) may run lazily
	// inside a service call's GetIdentity step while the caller's read counter
	// is on ctx. Keep them in the claim-wide retry tally under
	// service="credential_endpoint" without attributing them to the calling
	// service's service read sdk_retries count.
	if !o.credentialEndpoint {
		if counter := readRetryCounterFrom(ctx); counter != nil {
			counter.Add(1)
		}
	}
}

// isAWSServiceStack reports whether stack belongs to a generated AWS service
// client rather than a non-service credential endpoint (container credentials
// or EC2 IMDS). Generated AWS service clients always register
// InterceptBeforeRetryLoop in Finalize and overwrite awsmiddle.GetServiceID;
// container-credential and IMDS clients copy cfg.APIOptions without clearing
// the caller's service metadata on ctx.
func isAWSServiceStack(stack *smithymiddle.Stack) bool {
	_, ok := stack.Finalize.Get((*smithyhttp.InterceptBeforeRetryLoop)(nil).ID())
	return ok
}

// retryObserverOption returns an aws.Config.APIOptions mutator that installs
// sdkRetryObserver at the head of Finalize (outside the SDK Retry loop). Using
// Swap when already present keeps repeated stamping idempotent so retries are
// never double-counted.
func retryObserverOption(tally *sdkRetryTally, fallbackRegion string) func(*smithymiddle.Stack) error {
	region := strings.TrimSpace(fallbackRegion)
	return func(stack *smithymiddle.Stack) error {
		observer := &sdkRetryObserver{
			tally:              tally,
			fallbackRegion:     region,
			credentialEndpoint: !isAWSServiceStack(stack),
		}
		if _, exists := stack.Finalize.Get(observer.ID()); exists {
			_, err := stack.Finalize.Swap(observer.ID(), observer)
			return err
		}
		return stack.Finalize.Add(observer, smithymiddle.Before)
	}
}

// logSDKRetries emits one structured JSON record per non-zero
// (service, region, error_class) bucket recorded during a claim and stamps
// the same tally snapshot into aws_sdk_retries_total with each entry's
// actual error class. Clean runs with zero retried attempts emit no aws
// sdk retries records; per-read zero counts remain visible on every
// service read and posture read line.
func (c Collector) logSDKRetries(ctx context.Context, accountID string, tally *sdkRetryTally) {
	if tally == nil {
		return
	}
	entries := tally.snapshot()
	recordSDKRetriesTelemetry(ctx, entries)
	logger := c.logger()
	for _, entry := range entries {
		logger.LogAttrs(ctx, slog.LevelWarn, "aws sdk retries",
			slog.String("account_id", accountID),
			slog.String("service", entry.Service),
			slog.String("region", entry.Region),
			slog.String("error_class", entry.ErrorClass),
			slog.Int("retried_attempts", entry.Count),
		)
	}
}

// classifySDKRetryError maps an attempt error that the AWS SDK retried into a
// bounded low-cardinality class. Closed connections are checked first so the
// smithy-go closed-body WriteTo race ("use of closed network connection" during
// an HTTP 200 response read) is isolated from generic network errors.
func classifySDKRetryError(err error) string {
	if err == nil {
		return retryErrorClassOther
	}
	if isClosedConnectionError(err) {
		return retryErrorClassClosedConnection
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code := strings.TrimSpace(apiErr.ErrorCode())
		switch {
		case code != "" && (isThrottlingCode(code) || httpStatus(err) == http.StatusTooManyRequests):
			return retryErrorClassThrottled
		case isClockSkewError(err, code):
			return retryErrorClassClockSkew
		case code != "" && isTimeoutCode(code):
			return retryErrorClassTimeout
		}
	}
	if httpStatus(err) == http.StatusTooManyRequests {
		return retryErrorClassThrottled
	}
	if isClockSkewError(err, "") {
		return retryErrorClassClockSkew
	}
	if errors.Is(err, context.DeadlineExceeded) || isTransportTimeout(err) || httpStatus(err) == http.StatusRequestTimeout {
		return retryErrorClassTimeout
	}
	if isServerStatus(err) || (apiErr != nil && apiErr.ErrorFault() == smithy.FaultServer) {
		return retryErrorClassTransient5xx
	}
	if isSDKNetworkError(err) {
		return retryErrorClassNetworkError
	}
	return retryErrorClassOther
}

func isClosedConnectionError(err error) bool {
	return errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "use of closed network connection")
}

func isClockSkewError(err error, code string) bool {
	return code == "RequestTimeTooSkewed" || strings.Contains(err.Error(), "Probable clock skew error:")
}

func isSDKNetworkError(err error) bool {
	if isConnectionError(err) || peerClosedConnection(err) {
		return true
	}
	var send *smithyhttp.RequestSendError
	return errors.As(err, &send)
}

func resolveSDKRegion(ctx context.Context, fallback string) string {
	if region := strings.TrimSpace(awsmiddle.GetRegion(ctx)); region != "" {
		return region
	}
	if region := strings.TrimSpace(fallback); region != "" {
		return region
	}
	return "unknown"
}

// sdkServiceNames maps the compile-time AWS SDK v2 ServiceID constants imported
// by this collector to bounded, lowercase, space-free service labels.
var sdkServiceNames = map[string]string{
	"API Gateway":                 "apigateway",
	"ApiGatewayV2":                "apigatewayv2",
	"Auto Scaling":                "autoscaling",
	"CloudFront":                  "cloudfront",
	"CloudTrail":                  "cloudtrail",
	"CloudWatch Logs":             "cloudwatchlogs",
	"DynamoDB":                    "dynamodb",
	"EC2":                         "ec2",
	"ECR":                         "ecr",
	"ECS":                         "ecs",
	"EKS":                         "eks",
	"Elastic Load Balancing v2":   "elbv2",
	"EventBridge":                 "eventbridge",
	"GuardDuty":                   "guardduty",
	"IAM":                         "iam",
	"Inspector2":                  "inspector2",
	"KMS":                         "kms",
	"Lambda":                      "lambda",
	"OpenSearch":                  "opensearch",
	"RDS":                         "rds",
	"Resource Groups Tagging API": "resourcegroupstaggingapi",
	"Route 53":                    "route53",
	"S3":                          "s3",
	"Secrets Manager":             "secretsmanager",
	"SecurityHub":                 "securityhub",
	"Signin":                      "signin",
	"SNS":                         "sns",
	"SQS":                         "sqs",
	"SSM":                         "ssm",
	"SSO":                         "sso",
	"SSO OIDC":                    "ssooidc",
	"STS":                         "sts",
	"TrustedAdvisor":              "trustedadvisor",
	"WAFV2":                       "wafv2",
}

func normalizeSDKService(serviceID string) string {
	if name, ok := sdkServiceNames[strings.TrimSpace(serviceID)]; ok {
		return name
	}
	return "unknown"
}
