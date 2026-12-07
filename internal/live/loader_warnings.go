// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"errors"
	"fmt"
	"strings"

	"github.com/aws/smithy-go"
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

// loaderErrorClass bounds any loader failure to one reviewed error class
// from the smithy API code, defaulting to loader_error. Non-API failures
// (transports, plain errors, empty codes) stay loader_error with an
// unknown code.
func loaderErrorClass(err error) (class, code string) {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return awsv1.ErrorClassLoaderError, "unknown"
	}
	code = strings.TrimSpace(apiErr.ErrorCode())
	if code == "" {
		return awsv1.ErrorClassLoaderError, "unknown"
	}
	switch {
	case isAccessDeniedCode(code):
		return awsv1.ErrorClassAccessDenied, code
	case isThrottlingCode(code):
		return awsv1.ErrorClassThrottled, code
	case isNotFoundCode(code):
		return awsv1.ErrorClassNotFound, code
	case isTimeoutCode(code):
		return awsv1.ErrorClassNetworkTimeout, code
	default:
		return awsv1.ErrorClassLoaderError, code
	}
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

// isThrottlingCode recognizes the reviewed rate-limit codes.
func isThrottlingCode(code string) bool {
	switch code {
	case "Throttling", "ThrottlingException", "Throttled", "ThrottledException",
		"TooManyRequestsException", "RequestThrottled", "RequestThrottledException",
		"RequestLimitExceeded", "SlowDown", "PriorRequestNotComplete":
		return true
	default:
		return false
	}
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
