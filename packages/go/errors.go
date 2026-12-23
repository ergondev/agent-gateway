package agentgateway

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// GatewayErrorCode identifies a normalised error category.
type GatewayErrorCode string

const (
	ErrorCodeOAuthDirectHTTPForbidden GatewayErrorCode = "oauth_direct_http_forbidden"
	ErrorCodeCancelled                GatewayErrorCode = "cancelled"
	ErrorCodeTimeout                  GatewayErrorCode = "timeout"
	ErrorCodeRateLimited              GatewayErrorCode = "rate_limited"
	ErrorCodeOverload                 GatewayErrorCode = "overload"
	ErrorCodeAuthFailed               GatewayErrorCode = "auth_failed"
	ErrorCodeProviderUnavailable      GatewayErrorCode = "provider_unavailable"
	ErrorCodeInvalidRequest           GatewayErrorCode = "invalid_request"
	ErrorCodeUpstreamError            GatewayErrorCode = "upstream_error"
)

var retryableDefaults = map[GatewayErrorCode]bool{
	ErrorCodeOAuthDirectHTTPForbidden: false,
	ErrorCodeCancelled:                false,
	ErrorCodeTimeout:                  true,
	ErrorCodeRateLimited:              true,
	ErrorCodeOverload:                 true,
	ErrorCodeAuthFailed:               false,
	ErrorCodeProviderUnavailable:      true,
	ErrorCodeInvalidRequest:           false,
	ErrorCodeUpstreamError:            true,
}

// DefaultRetryable returns the spec-defined default retryability for a GatewayErrorCode.
func DefaultRetryable(code GatewayErrorCode) bool {
	return retryableDefaults[code]
}

// GatewayClientError is the normalised error type returned by all SDK operations and error events.
type GatewayClientError struct {
	Name       string           `json:"name,omitempty"`
	Code       GatewayErrorCode `json:"code"`
	Message    string           `json:"message"`
	Provider   string           `json:"provider,omitempty"`
	Model      string           `json:"model,omitempty"`
	StatusCode *int             `json:"statusCode,omitempty"`
	Retryable  bool             `json:"retryable"`
	Cause      error            `json:"-"`
}

// ErrorOption configures optional fields on GatewayClientError.
type ErrorOption func(*GatewayClientError)

// WithProvider sets the provider identifier on a GatewayClientError.
func WithProvider(provider string) ErrorOption {
	return func(e *GatewayClientError) {
		e.Provider = provider
	}
}

// WithModel sets the model identifier on a GatewayClientError.
func WithModel(model string) ErrorOption {
	return func(e *GatewayClientError) {
		e.Model = model
	}
}

// WithStatusCode sets the upstream HTTP status code on a GatewayClientError.
func WithStatusCode(status int) ErrorOption {
	return func(e *GatewayClientError) {
		s := status
		e.StatusCode = &s
	}
}

// WithRetryable overrides the default retryable flag on a GatewayClientError.
func WithRetryable(retryable bool) ErrorOption {
	return func(e *GatewayClientError) {
		e.Retryable = retryable
	}
}

// WithCause attaches an underlying cause error to a GatewayClientError.
func WithCause(cause error) ErrorOption {
	return func(e *GatewayClientError) {
		e.Cause = cause
	}
}

// NewGatewayClientError constructs a GatewayClientError with spec-compliant retryable defaults.
func NewGatewayClientError(code GatewayErrorCode, message string, opts ...ErrorOption) *GatewayClientError {
	err := &GatewayClientError{
		Name:      "GatewayClientError",
		Code:      code,
		Message:   message,
		Retryable: DefaultRetryable(code),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(err)
		}
	}
	return err
}

// Error implements the error interface.
func (e *GatewayClientError) Error() string {
	if e == nil {
		return ""
	}
	if e.Provider != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Provider, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap returns the underlying cause error.
func (e *GatewayClientError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// IsGatewayClientError extracts a *GatewayClientError from an error chain.
func IsGatewayClientError(err error) (*GatewayClientError, bool) {
	var gwErr *GatewayClientError
	if errors.As(err, &gwErr) {
		return gwErr, true
	}
	return nil, false
}

// ClassifyHTTPStatus maps an upstream HTTP status code to a GatewayErrorCode.
func ClassifyHTTPStatus(status int) GatewayErrorCode {
	switch status {
	case 401, 403:
		return ErrorCodeAuthFailed
	case 429:
		return ErrorCodeRateLimited
	case 503, 529:
		return ErrorCodeOverload
	case 408, 504:
		return ErrorCodeTimeout
	case 400, 404, 422:
		return ErrorCodeInvalidRequest
	default:
		return ErrorCodeUpstreamError
	}
}

var (
	reURLCreds     = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^/@\s:]+):([^/@\s]+)@`)
	reAuthHeader   = regexp.MustCompile(`(?i)(\b(?:authorization|proxy-authorization)\s*:\s*(?:(?:bearer|basic|token)\s+)?)\S+`)
	reAPIKeyHeader = regexp.MustCompile(`(?i)(\b(?:x-api-key|x-goog-api-key|api-key)\s*:\s*)\S+`)
	reJSONAPIKey   = regexp.MustCompile(`(?i)("(?:x-api-key|x-goog-api-key|api-key|api_key|authorization|proxy-authorization)"\s*:\s*")([^"]*)(")`)
	reBearerToken  = regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{6,}`)
	reProviderKey  = regexp.MustCompile(`\b(?:sk-(?:ant-(?:oat|ort|api\d*)|proj|live|test|)[A-Za-z0-9._-]{4,}|xai-[A-Za-z0-9._-]{6,}|ya29\.[A-Za-z0-9._-]+|gh[ouprs]_[A-Za-z0-9_]+|oauth2?_[A-Za-z0-9._-]+|aisg_[A-Za-z0-9._-]+|AIza[A-Za-z0-9_-]{10,})\b`)
)

// RedactSecrets removes credentials, URL userinfo, and explicit secret values from text.
func RedactSecrets(text string, extraSecrets ...string) string {
	result := text
	for _, secret := range extraSecrets {
		if len(secret) >= 4 {
			result = strings.ReplaceAll(result, secret, "[REDACTED]")
			trimmed := strings.TrimSpace(secret)
			if len(trimmed) >= 4 && trimmed != secret {
				result = strings.ReplaceAll(result, trimmed, "[REDACTED]")
			}
		}
	}
	result = reURLCreds.ReplaceAllString(result, "${1}[REDACTED]:[REDACTED]@")
	result = reJSONAPIKey.ReplaceAllString(result, "${1}[REDACTED]${3}")
	result = reAuthHeader.ReplaceAllString(result, "${1}[REDACTED]")
	result = reAPIKeyHeader.ReplaceAllString(result, "${1}[REDACTED]")
	result = reBearerToken.ReplaceAllString(result, "${1}[REDACTED]")
	result = reProviderKey.ReplaceAllString(result, "[REDACTED]")
	return result
}

// AbortError represents a caller-initiated abort error (used in cross-language conformance).
type AbortError struct {
	Message string
}

func (e *AbortError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "The operation was aborted"
}

// NormalizeErrorOptions supplies context when normalising arbitrary errors.
type NormalizeErrorOptions struct {
	Provider     string
	Model        string
	FallbackCode GatewayErrorCode
	Secrets      []string
}

// NormalizeError converts any error into a redacted *GatewayClientError.
func NormalizeError(err error, opts NormalizeErrorOptions) *GatewayClientError {
	if err == nil {
		code := opts.FallbackCode
		if code == "" {
			code = ErrorCodeUpstreamError
		}
		return NewGatewayClientError(code, "Unknown upstream error",
			WithProvider(opts.Provider),
			WithModel(opts.Model),
		)
	}

	if gwErr, ok := IsGatewayClientError(err); ok {
		redacted := RedactSecrets(gwErr.Message, opts.Secrets...)
		provider := gwErr.Provider
		if provider == "" {
			provider = opts.Provider
		}
		model := gwErr.Model
		if model == "" {
			model = opts.Model
		}
		causeNeedsDrop := gwErr.Cause != nil && RedactSecrets(gwErr.Cause.Error(), opts.Secrets...) != gwErr.Cause.Error()
		if redacted == gwErr.Message && provider == gwErr.Provider && model == gwErr.Model && !causeNeedsDrop {
			return gwErr
		}
		errOpts := []ErrorOption{
			WithProvider(provider),
			WithModel(model),
			WithRetryable(gwErr.Retryable),
		}
		if gwErr.StatusCode != nil {
			errOpts = append(errOpts, WithStatusCode(*gwErr.StatusCode))
		}
		return NewGatewayClientError(gwErr.Code, redacted, errOpts...)
	}

	safeMessage := RedactSecrets(err.Error(), opts.Secrets...)

	if errors.Is(err, context.Canceled) {
		if safeMessage == "" {
			safeMessage = "Request cancelled"
		}
		return NewGatewayClientError(ErrorCodeCancelled, safeMessage,
			WithProvider(opts.Provider),
			WithModel(opts.Model),
			WithCause(context.Canceled),
		)
	}

	var abortErr *AbortError
	if errors.As(err, &abortErr) {
		if safeMessage == "" {
			safeMessage = "Request cancelled"
		}
		return NewGatewayClientError(ErrorCodeCancelled, safeMessage,
			WithProvider(opts.Provider),
			WithModel(opts.Model),
			WithCause(&AbortError{Message: safeMessage}),
		)
	}

	if errors.Is(err, context.DeadlineExceeded) {
		if safeMessage == "" {
			safeMessage = "Request timed out"
		}
		return NewGatewayClientError(ErrorCodeTimeout, safeMessage,
			WithProvider(opts.Provider),
			WithModel(opts.Model),
			WithCause(context.DeadlineExceeded),
		)
	}

	lower := strings.ToLower(safeMessage)
	switch {
	case strings.Contains(lower, "rate limit") || strings.Contains(lower, "429"):
		return NewGatewayClientError(ErrorCodeRateLimited, safeMessage,
			WithProvider(opts.Provider),
			WithModel(opts.Model),
		)
	case strings.Contains(lower, "overload") || strings.Contains(lower, "529"):
		return NewGatewayClientError(ErrorCodeOverload, safeMessage,
			WithProvider(opts.Provider),
			WithModel(opts.Model),
		)
	case strings.Contains(lower, "unauthorized") || strings.Contains(lower, "authentication") || strings.Contains(lower, "invalid api key"):
		return NewGatewayClientError(ErrorCodeAuthFailed, safeMessage,
			WithProvider(opts.Provider),
			WithModel(opts.Model),
		)
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out"):
		return NewGatewayClientError(ErrorCodeTimeout, safeMessage,
			WithProvider(opts.Provider),
			WithModel(opts.Model),
		)
	}

	code := opts.FallbackCode
	if code == "" {
		code = ErrorCodeUpstreamError
	}
	if safeMessage == "" {
		safeMessage = "Upstream provider error"
	}
	return NewGatewayClientError(code, safeMessage,
		WithProvider(opts.Provider),
		WithModel(opts.Model),
	)
}
