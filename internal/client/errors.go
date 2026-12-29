package client

import (
	"fmt"
	"net/http"
)

// APIError represents a Dynatrace API error response
type APIError struct {
	// Status is the HTTP status code of the failed response. It is not part of
	// the API payload; Dynatrace sometimes omits error.code, in which case the
	// HTTP status is the only usable classification.
	Status int `json:"-"`

	ErrorInfo struct {
		Code                 int                   `json:"code"`
		Message              string                `json:"message"`
		ConstraintViolations []ConstraintViolation `json:"constraintViolations,omitempty"`
	} `json:"error"`
}

// ConstraintViolation represents a validation error
type ConstraintViolation struct {
	Path              string `json:"path"`
	Message           string `json:"message"`
	ParameterLocation string `json:"parameterLocation"`
	Location          string `json:"location,omitempty"`
}

// StatusCode returns the HTTP status of the failed request, falling back to the
// code reported in the body when the status was not recorded.
func (e *APIError) StatusCode() int {
	if e.Status != 0 {
		return e.Status
	}
	return e.ErrorInfo.Code
}

// IsNotFound reports whether the request failed with HTTP 404.
func (e *APIError) IsNotFound() bool { return e.StatusCode() == http.StatusNotFound }

// IsForbidden reports whether the request failed with HTTP 403 (usually a
// missing OAuth scope).
func (e *APIError) IsForbidden() bool { return e.StatusCode() == http.StatusForbidden }

// IsUnauthorized reports whether the request failed with HTTP 401.
func (e *APIError) IsUnauthorized() bool { return e.StatusCode() == http.StatusUnauthorized }

// IsRateLimited reports whether the request failed with HTTP 429.
func (e *APIError) IsRateLimited() bool { return e.StatusCode() == http.StatusTooManyRequests }

// Error implements the error interface
func (e *APIError) Error() string {
	msg := fmt.Sprintf("Dynatrace API Error %d: %s", e.StatusCode(), e.ErrorInfo.Message)

	if len(e.ErrorInfo.ConstraintViolations) > 0 {
		msg += "\nValidation errors:"
		for _, cv := range e.ErrorInfo.ConstraintViolations {
			msg += fmt.Sprintf("\n  - %s: %s", cv.Path, cv.Message)
		}
	}

	return msg
}
