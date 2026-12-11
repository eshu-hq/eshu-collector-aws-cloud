// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"syscall"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const maxLivePaginationPages = 200

// loaderFailedObservation builds the typed warning for one ordinary
// service-loader failure (eshu-hq/eshu#11283). The message is a fixed
// template over the bounded error class; attributes carry the operation,
// resource, and effect identity the warning seam requires plus the raw
// smithy error code only, never message text or AWS identities.
func loaderFailedObservation(service, region string, err error) collector.WarningObservation {
	class, code := loaderErrorClass(err)
	return collector.WarningObservation{
		Boundary:    collector.Boundary{Region: region, ServiceKind: service},
		WarningKind: awsv1.WarningKindLoaderFailed, ErrorClass: class,
		Message:        service + "/" + region + " loader failed (" + class + ")",
		SourceRecordID: service + ":" + region,
		Attributes: map[string]any{
			"operation": "Load", "resource": "region:" + region,
			"effect": "loader-failed", "error_code": code,
		},
	}
}

// Reserved error codes for failures that carry no AWS API code. They are
// recorded in attributes.error_code so an operator can tell a client-side
// deadline from a server fault.
const (
	// errorCodeDeadlineExceeded marks a call cut off by the claim deadline.
	errorCodeDeadlineExceeded = "DeadlineExceeded"
	// errorCodeClaimBudgetExhausted marks a service-region pair never
	// attempted because the claim budget was already spent.
	errorCodeClaimBudgetExhausted = "ClaimBudgetExhausted"
	// errorCodeNetworkTimeout marks a transport-level timeout.
	errorCodeNetworkTimeout = "NetworkTimeout"
	// errorCodeConnectionError marks a connection-level failure (reset,
	// refused, unexpected EOF, temporary DNS) that outlasted the SDK's
	// attempts and carried no AWS code.
	errorCodeConnectionError = "ConnectionError"
)

// loaderErrorClass bounds any loader failure to one reviewed error class and
// the real error code. A context deadline anywhere in the chain wins first.
// Then API codes classify: access denial, throttling (the SDK throttle set or an HTTP 429, even on
// a 5xx status; a 429 without a code reports HTTP429),
// not-found, and timeout codes keep their classes. Remaining AWS server
// faults (fault=server or HTTP 5xx), transport timeouts, and connection
// failures the SDK treats as retryable (reset, refused, unexpected EOF,
// temporary DNS) bound to network_timeout, keeping the real code (or a
// reserved one when AWS sent none). Access denial and throttling outrank the
// connection check. Everything else stays loader_error with an unknown code.
func loaderErrorClass(err error) (class, code string) {
	// A call cut off by the claim deadline is a timeout even when the chain
	// also carries the API error of an earlier attempt: retrying it as
	// throttled would spend budget that is already gone.
	if errors.Is(err, context.DeadlineExceeded) {
		return awsv1.ErrorClassNetworkTimeout, errorCodeDeadlineExceeded
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code = strings.TrimSpace(apiErr.ErrorCode())
		switch {
		case code == "":
		case isAccessDeniedCode(code):
			return awsv1.ErrorClassAccessDenied, code
		case isThrottlingCode(code) || httpStatus(err) == http.StatusTooManyRequests:
			return awsv1.ErrorClassThrottled, code
		case isNotFoundCode(code):
			return awsv1.ErrorClassNotFound, code
		case isTimeoutCode(code):
			return awsv1.ErrorClassNetworkTimeout, code
		case apiErr.ErrorFault() == smithy.FaultServer || isServerStatus(err) || isConnectionError(err):
			return awsv1.ErrorClassNetworkTimeout, code
		default:
			return awsv1.ErrorClassLoaderError, code
		}
	}
	if httpStatus(err) == http.StatusTooManyRequests {
		return awsv1.ErrorClassThrottled, "HTTP429"
	}
	if isTransportTimeout(err) {
		return awsv1.ErrorClassNetworkTimeout, errorCodeNetworkTimeout
	}
	if status := httpStatus(err); status >= 500 && status <= 599 {
		return awsv1.ErrorClassNetworkTimeout, fmt.Sprintf("HTTP%d", status)
	}
	if isConnectionError(err) {
		return awsv1.ErrorClassNetworkTimeout, errorCodeConnectionError
	}
	return awsv1.ErrorClassLoaderError, "unknown"
}

// httpStatus reports the HTTP status of the failed response, or 0 when the
// error carries none.
func httpStatus(err error) int {
	var withStatus interface{ HTTPStatusCode() int }
	if errors.As(err, &withStatus) {
		return withStatus.HTTPStatusCode()
	}
	return 0
}

// isServerStatus reports whether the failed response was an HTTP 5xx.
func isServerStatus(err error) bool {
	status := httpStatus(err)
	return status >= 500 && status <= 599
}

// isTransportTimeout reports a net-level timeout such as a dial or read
// deadline. Context cancellation is deliberately excluded.
func isTransportTimeout(err error) bool {
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}

// isConnectionError reports a connection-level failure the SDK's own retryer
// treats as transient (retry.RetryableConnectionError: reset, refused, dial,
// temporary DNS) plus the ways a peer drops a connection that the SDK's
// retryer only catches through the wrapper below: a truncated response
// (io.ErrUnexpectedEOF), a close without an answer (bare io.EOF), a write to
// a closed socket (EPIPE), and net/http's own "server closed idle connection"
// error. net/http wraps a broken connection as "transport connection broken:
// <cause>"; the wrapper text is never matched, only an unwrapped cause is, so
// a protocol mismatch such as a malformed HTTP response stays a loader_error.
// When one reaches the classifier the SDK already spent its attempts, so the
// failure is an outage of the path to AWS, not a fault of the read itself.
//
// smithy-go wraps every HTTP client error in a RequestSendError whose
// ConnectionError method always reports true, so retry.RetryableConnectionError
// would mark any send failure retryable. The wrapper is peeled off and its
// cause classified instead, which keeps an untrusted certificate, an
// unsupported scheme, or an HTTP answer to an HTTPS client a loader_error.
func isConnectionError(err error) bool {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var send *smithyhttp.RequestSendError
	if errors.As(err, &send) {
		if peerClosedConnection(send.Err) {
			return true
		}
		err = send.Err
	}
	return retry.RetryableConnectionError{}.IsErrorRetryable(err) == aws.TrueTernary
}

// errServerClosedIdleText is the message of net/http's unexported
// errServerClosedIdle (net/http/transport.go, go1.26.12:
// errors.New("http: server closed idle connection")). The value is not
// exported and the transport can surface it unwrapped, so errors.Is cannot
// reach it and its text is the only identity.
const errServerClosedIdleText = "http: server closed idle connection"

// peerClosedConnection reports a send error that means the peer dropped the
// connection: a bare or truncated EOF, a write to a closed socket (EPIPE or
// ECONNRESET), or net/http's errServerClosedIdle. It matches unwrapped causes
// only, never the "transport connection broken" wrapper text.
func peerClosedConnection(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	return strings.Contains(err.Error(), errServerClosedIdleText)
}

// apiAccessDeniedCode reports the smithy API error code when err represents an
// AWS authorization/permission denial.
func apiAccessDeniedCode(err error) (string, bool) {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return "", false
	}
	code := strings.TrimSpace(apiErr.ErrorCode())
	if !isAccessDeniedCode(code) {
		return "", false
	}
	return code, true
}

// newPermissionDenial builds a structured optional-denial warning carrying the
// reviewed WarningKindPermissionDenied and ErrorClassAccessDenied taxonomy plus
// the raw smithy error code when present.
func newPermissionDenial(operation, resource, effect, errorCode string) optionalDenial {
	attrs := map[string]any{}
	if strings.TrimSpace(errorCode) != "" {
		attrs["error_code"] = strings.TrimSpace(errorCode)
	}
	return optionalDenial{
		operation:   operation,
		resource:    resource,
		effect:      effect,
		attributes:  attrs,
		warningKind: awsv1.WarningKindPermissionDenied,
		errorClass:  awsv1.ErrorClassAccessDenied,
	}
}

func newPaginationTruncatedDenial(operation, resource string, pages int) optionalDenial {
	return optionalDenial{
		operation:   operation,
		resource:    resource,
		effect:      "pagination-cap-truncated",
		message:     fmt.Sprintf("%s capped at %d page(s) for %s; remaining items omitted", operation, pages, resource),
		attributes:  map[string]any{"page_limit": pages},
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}
}

func newPaginationTokenCycleDenial(operation, resource string) optionalDenial {
	return optionalDenial{
		operation:   operation,
		resource:    resource,
		effect:      "pagination-token-cycle",
		message:     fmt.Sprintf("%s returned a repeated pagination cursor for %s; remaining items omitted", operation, resource),
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}
}

// isAccessDeniedCode recognizes the reviewed authorization-failure codes.
func isAccessDeniedCode(code string) bool {
	switch code {
	case "AccessDenied", "AccessDeniedException", "AccessDeniedFault",
		"AuthorizationError", "AuthorizationErrorException",
		"Unauthorized", "UnauthorizedException", "UnauthorizedOperation",
		"NotAuthorized", "NotAuthorizedException", "Forbidden", "ForbiddenException":
		return true
	default:
		return false
	}
}

// isThrottlingCode recognizes rate-limit codes: membership in the SDK's own
// retry.DefaultThrottleErrorCodes, read at runtime so the classifier and the
// SDK retryer cannot drift apart, plus the reviewed local extra "Throttled".
// An HTTP 429 with a code outside this set is handled by loaderErrorClass.
func isThrottlingCode(code string) bool {
	if code == "Throttled" {
		return true
	}
	_, ok := retry.DefaultThrottleErrorCodes[code]
	return ok
}

// isNotFoundCode recognizes the reviewed missing-resource shapes: the
// NotFound suffix family and the NoSuch prefix family.
func isNotFoundCode(code string) bool {
	return strings.HasSuffix(code, "NotFound") ||
		strings.HasSuffix(code, "NotFoundException") ||
		strings.HasPrefix(code, "NoSuch")
}

// isTimeoutCode recognizes the reviewed deadline shapes.
func isTimeoutCode(code string) bool {
	switch code {
	case "RequestTimeout", "RequestTimeoutException", "GatewayTimeout", "TimeoutError":
		return true
	default:
		return false
	}
}
