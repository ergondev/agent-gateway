package agentgateway

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// OAuthTokenPrefixes lists known OAuth token prefixes rejected on direct HTTP calls.
var OAuthTokenPrefixes = []string{
	"sk-ant-oat",
	"sk-ant-ort",
	"ya29.",
	"oauth_",
	"oauth2_",
	"gho_",
	"ghu_",
	"aisg_",
}

// OAuthGuardInput contains all credential and transport fields inspected by AssertDirectHTTPAllowed.
type OAuthGuardInput struct {
	Provider                   string            `json:"provider"`
	Model                      string            `json:"model,omitempty"`
	AuthMode                   string            `json:"authMode,omitempty"`
	CredentialType             string            `json:"credentialType,omitempty"`
	CredentialTypes            []string          `json:"credentialTypes,omitempty"`
	APIKey                     string            `json:"apiKey,omitempty"`
	BaseURL                    string            `json:"baseUrl,omitempty"`
	Headers                    map[string]string `json:"headers,omitempty"`
	UnsafeAllowOAuthDirectHTTP bool              `json:"unsafeAllowOAuthDirectHttp,omitempty"`
}

var (
	reBearerPrefix  = regexp.MustCompile(`(?i)^bearer\s+`)
	reTokenSegments = regexp.MustCompile(`[;\s,&=#?]+`)
)

func stripBearerPrefix(value string) string {
	trimmed := strings.TrimSpace(value)
	if reBearerPrefix.MatchString(trimmed) {
		return strings.TrimSpace(reBearerPrefix.ReplaceAllString(trimmed, ""))
	}
	return trimmed
}

func decodeJWTPayload(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	payloadSeg := parts[1]
	if len(payloadSeg) < 4 {
		return nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(payloadSeg, "="))
	if err != nil {
		return nil
	}
	var parsed map[string]any
	if err := json.Unmarshal(decoded, &parsed); err != nil || parsed == nil {
		return nil
	}
	return parsed
}

// LooksLikeOAuthCredential reports whether rawValue matches a known OAuth token prefix or OAuth JWT shape.
func LooksLikeOAuthCredential(rawValue string) bool {
	if rawValue == "" {
		return false
	}
	token := stripBearerPrefix(rawValue)
	if token == "" {
		return false
	}
	lower := strings.ToLower(token)
	for _, prefix := range OAuthTokenPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}

	if payload := decodeJWTPayload(token); payload != nil {
		_, hasScope := payload["scope"]
		_, hasScp := payload["scp"]
		_, hasAzp := payload["azp"]
		_, hasClientID := payload["client_id"]
		_, hasOpenAIAuth := payload["https://api.openai.com/auth"]
		hasOAuthClaim := hasScope || hasScp || hasAzp || hasClientID || hasOpenAIAuth

		iss, _ := payload["iss"].(string)
		issLower := strings.ToLower(iss)
		isProviderOAuthIssuer := strings.Contains(issLower, "accounts.google.com") ||
			strings.Contains(issLower, "auth.openai.com") ||
			strings.Contains(issLower, "anthropic.com") ||
			strings.Contains(issLower, "oauth")

		if hasOAuthClaim || isProviderOAuthIssuer {
			return true
		}
	}

	return false
}

// ContainsEmbeddedOAuthToken checks rawValue and any delimiter-separated segments for OAuth tokens.
func ContainsEmbeddedOAuthToken(rawValue string) bool {
	if rawValue == "" {
		return false
	}
	if LooksLikeOAuthCredential(rawValue) {
		return true
	}
	for _, seg := range reTokenSegments.Split(rawValue, -1) {
		if len(seg) >= 5 && LooksLikeOAuthCredential(seg) {
			return true
		}
	}
	return false
}

func inspectURLForOAuth(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" {
		if ContainsEmbeddedOAuthToken(rawURL) {
			return "URL"
		}
		return ""
	}
	if parsed.User != nil {
		user := parsed.User.Username()
		pass, _ := parsed.User.Password()
		if ContainsEmbeddedOAuthToken(user) || ContainsEmbeddedOAuthToken(pass) {
			return "URL credentials"
		}
	}
	for key, values := range parsed.Query() {
		lowerKey := strings.ToLower(key)
		if lowerKey == "access_token" || lowerKey == "oauth_token" || lowerKey == "id_token" {
			return fmt.Sprintf("URL query parameter %q", key)
		}
		for _, v := range values {
			if ContainsEmbeddedOAuthToken(v) {
				return fmt.Sprintf("URL query parameter %q", key)
			}
		}
	}
	if parsed.Fragment != "" && ContainsEmbeddedOAuthToken(parsed.Fragment) {
		return "URL fragment"
	}
	return ""
}

// AssertDirectHTTPAllowed enforces the hard P0 OAuth guard for direct HTTP adapters.
// It rejects OAuth authMode, OAuth credentialTypes, or OAuth tokens in API keys, headers, or URLs
// unless UnsafeAllowOAuthDirectHTTP is explicitly set to true.
func AssertDirectHTTPAllowed(input OAuthGuardInput) error {
	if input.UnsafeAllowOAuthDirectHTTP {
		return nil
	}

	if strings.EqualFold(strings.TrimSpace(input.AuthMode), "oauth") {
		return NewGatewayClientError(
			ErrorCodeOAuthDirectHTTPForbidden,
			`Direct HTTP inference is forbidden for authMode "oauth". Use the official provider SDK or unmodified CLI adapter instead.`,
			WithProvider(input.Provider),
			WithModel(input.Model),
		)
	}

	allCredTypes := make([]string, 0, 1+len(input.CredentialTypes))
	if input.CredentialType != "" {
		allCredTypes = append(allCredTypes, input.CredentialType)
	}
	allCredTypes = append(allCredTypes, input.CredentialTypes...)
	for _, rawType := range allCredTypes {
		normalized := strings.ToLower(strings.TrimSpace(rawType))
		if normalized == "oauth" || normalized == "oauth2" {
			return NewGatewayClientError(
				ErrorCodeOAuthDirectHTTPForbidden,
				"Direct HTTP inference is forbidden for OAuth credentials. Use the official provider SDK or unmodified CLI adapter instead.",
				WithProvider(input.Provider),
				WithModel(input.Model),
			)
		}
	}

	if ContainsEmbeddedOAuthToken(input.APIKey) {
		return NewGatewayClientError(
			ErrorCodeOAuthDirectHTTPForbidden,
			"Detected an OAuth token in direct HTTP configuration. Direct HTTP calls with OAuth credentials are forbidden.",
			WithProvider(input.Provider),
			WithModel(input.Model),
		)
	}

	if urlHit := inspectURLForOAuth(input.BaseURL); urlHit != "" {
		return NewGatewayClientError(
			ErrorCodeOAuthDirectHTTPForbidden,
			fmt.Sprintf("Detected an OAuth token in %s. Direct HTTP calls with OAuth credentials are forbidden.", urlHit),
			WithProvider(input.Provider),
			WithModel(input.Model),
		)
	}

	for headerName, headerValue := range input.Headers {
		if ContainsEmbeddedOAuthToken(headerValue) {
			return NewGatewayClientError(
				ErrorCodeOAuthDirectHTTPForbidden,
				fmt.Sprintf("Detected an OAuth token in HTTP header %q. Direct HTTP calls with OAuth credentials are forbidden.", headerName),
				WithProvider(input.Provider),
				WithModel(input.Model),
			)
		}
	}

	return nil
}
