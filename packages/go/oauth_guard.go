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
	"ghs_",
	"ghr_",
	"aisg_",
	"1//",
}

// OAuthGuardInput contains all credential and transport fields inspected by AssertDirectHTTPAllowed.
type OAuthGuardInput struct {
	Provider                   string            `json:"provider"`
	Model                      string            `json:"model,omitempty"`
	AuthMode                   string            `json:"authMode,omitempty"`
	AuthModes                  []string          `json:"authModes,omitempty"`
	CredentialType             string            `json:"credentialType,omitempty"`
	CredentialTypes            []string          `json:"credentialTypes,omitempty"`
	APIKey                     string            `json:"apiKey,omitempty"`
	BaseURL                    string            `json:"baseUrl,omitempty"`
	Headers                    map[string]string `json:"headers,omitempty"`
	UnsafeAllowOAuthDirectHTTP bool              `json:"unsafeAllowOAuthDirectHttp,omitempty"`
}

var (
	reBearerPrefix      = regexp.MustCompile(`(?i)^bearer\s+`)
	reBasicAuthExact    = regexp.MustCompile(`(?i)^basic\s+([A-Za-z0-9+/=_-]{4,})$`)
	reBasicAuthEmbedded = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])basic[\s:]+([A-Za-z0-9+/=_-]{4,})`)
	reTokenSegments     = regexp.MustCompile(`[^A-Za-z0-9._~+-]+`)
)

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isTokenBodyChar(b byte) bool {
	return isASCIIAlphaNum(b) || b == '_' || b == '-' || b == '.'
}

func fromHexChar(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// bestEffortPercentDecode decodes valid %XX sequences while preserving malformed escapes like %zz.
func bestEffortPercentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHexChar(s[i+1])
			lo, ok2 := fromHexChar(s[i+2])
			if ok1 && ok2 {
				b.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func decodeBase64Flexible(encoded string) (string, bool) {
	trimmed := strings.TrimSpace(encoded)
	if len(trimmed) < 4 {
		return "", false
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) > 0 {
			return string(decoded), true
		}
	}
	return "", false
}

func stripBearerPrefix(value string) string {
	trimmed := strings.TrimSpace(value)
	if reBearerPrefix.MatchString(trimmed) {
		return strings.TrimSpace(reBearerPrefix.ReplaceAllString(trimmed, ""))
	}
	return trimmed
}

func hasOAuthPrefixAtBoundary(value string) bool {
	lower := strings.ToLower(value)
	for _, prefix := range OAuthTokenPrefixes {
		offset := 0
		for {
			idx := strings.Index(lower[offset:], prefix)
			if idx < 0 {
				break
			}
			pos := offset + idx
			boundaryBefore := pos == 0 || !isASCIIAlphaNum(lower[pos-1])
			if boundaryBefore {
				after := pos + len(prefix)
				if prefix == "1//" {
					if after < len(lower) && isTokenBodyChar(lower[after]) {
						return true
					}
				} else {
					return true
				}
			}
			offset = pos + 1
		}
	}
	return false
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

// LooksLikeOAuthCredential reports whether rawValue matches a known OAuth token prefix,
// Basic-encoded OAuth credential, or OAuth JWT shape.
func LooksLikeOAuthCredential(rawValue string) bool {
	if rawValue == "" {
		return false
	}
	trimmed := strings.TrimSpace(rawValue)
	if m := reBasicAuthExact.FindStringSubmatch(trimmed); len(m) == 2 {
		if decoded, ok := decodeBase64Flexible(m[1]); ok && containsEmbeddedOAuthToken(decoded, false) {
			return true
		}
	}

	token := stripBearerPrefix(trimmed)
	if token == "" {
		return false
	}
	lower := strings.ToLower(token)
	for _, prefix := range OAuthTokenPrefixes {
		if strings.HasPrefix(lower, prefix) {
			if prefix == "1//" {
				if len(lower) > len(prefix) && isTokenBodyChar(lower[len(prefix)]) {
					return true
				}
				continue
			}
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

func containsEmbeddedOAuthToken(rawValue string, allowBasicDecode bool) bool {
	if rawValue == "" {
		return false
	}

	candidates := []string{rawValue}
	decoded1 := bestEffortPercentDecode(rawValue)
	if decoded1 != rawValue {
		candidates = append(candidates, decoded1)
		decoded2 := bestEffortPercentDecode(decoded1)
		if decoded2 != decoded1 {
			candidates = append(candidates, decoded2)
		}
	}

	for _, candidate := range candidates {
		if LooksLikeOAuthCredential(candidate) {
			return true
		}
		if hasOAuthPrefixAtBoundary(candidate) {
			return true
		}
		if allowBasicDecode {
			for _, m := range reBasicAuthEmbedded.FindAllStringSubmatch(candidate, -1) {
				if len(m) == 2 {
					if decoded, ok := decodeBase64Flexible(m[1]); ok && containsEmbeddedOAuthToken(decoded, false) {
						return true
					}
				}
			}
		}
		for _, seg := range reTokenSegments.Split(candidate, -1) {
			if len(seg) >= 5 && LooksLikeOAuthCredential(seg) {
				return true
			}
		}
	}
	return false
}

// ContainsEmbeddedOAuthToken checks rawValue, percent-decoded variants, Basic auth payloads,
// boundary-delimited prefixes, and token segments for OAuth tokens.
func ContainsEmbeddedOAuthToken(rawValue string) bool {
	return containsEmbeddedOAuthToken(rawValue, true)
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
		if err != nil {
			return "malformed URL"
		}
		return ""
	}
	if parsed.User != nil {
		user := parsed.User.Username()
		pass, _ := parsed.User.Password()
		if ContainsEmbeddedOAuthToken(user) || ContainsEmbeddedOAuthToken(pass) || ContainsEmbeddedOAuthToken(parsed.User.String()) {
			return "URL credentials"
		}
	}
	for _, pathCandidate := range []string{parsed.Path, parsed.RawPath, parsed.EscapedPath()} {
		if pathCandidate == "" {
			continue
		}
		if ContainsEmbeddedOAuthToken(pathCandidate) {
			return "URL path"
		}
		for _, seg := range strings.Split(pathCandidate, "/") {
			if seg != "" && ContainsEmbeddedOAuthToken(seg) {
				return "URL path"
			}
		}
	}
	if parsed.RawQuery != "" {
		if ContainsEmbeddedOAuthToken(parsed.RawQuery) {
			return "URL query"
		}
		values, qErr := url.ParseQuery(parsed.RawQuery)
		for key, vals := range values {
			lowerKey := strings.ToLower(strings.TrimSpace(key))
			if lowerKey == "access_token" || lowerKey == "oauth_token" || lowerKey == "id_token" || ContainsEmbeddedOAuthToken(key) {
				return fmt.Sprintf("URL query parameter %q", key)
			}
			for _, v := range vals {
				if ContainsEmbeddedOAuthToken(v) {
					return fmt.Sprintf("URL query parameter %q", key)
				}
			}
		}
		if qErr != nil {
			return "malformed URL query"
		}
	}
	if (parsed.Fragment != "" && ContainsEmbeddedOAuthToken(parsed.Fragment)) ||
		(parsed.RawFragment != "" && ContainsEmbeddedOAuthToken(parsed.RawFragment)) {
		return "URL fragment"
	}
	return ""
}

func isAllowedDirectHTTPAuthMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "api_key", "local":
		return true
	default:
		return false
	}
}

func isAllowedDirectHTTPCredentialType(credType string) bool {
	switch strings.ToLower(strings.TrimSpace(credType)) {
	case "api_key", "local", "none":
		return true
	default:
		return false
	}
}

// AssertDirectHTTPAllowed enforces the hard P0 OAuth guard for direct HTTP adapters.
// It rejects non-allowlisted authMode values, non-allowlisted credentialTypes, or OAuth tokens
// in API keys, headers, or URLs unless UnsafeAllowOAuthDirectHTTP is explicitly set to true.
func AssertDirectHTTPAllowed(input OAuthGuardInput) error {
	if input.UnsafeAllowOAuthDirectHTTP {
		return nil
	}

	allAuthModes := make([]string, 0, 1+len(input.AuthModes))
	if input.AuthMode != "" {
		allAuthModes = append(allAuthModes, input.AuthMode)
	}
	allAuthModes = append(allAuthModes, input.AuthModes...)
	seenAuthModes := make(map[string]struct{}, len(allAuthModes))
	for _, rawMode := range allAuthModes {
		trimmed := strings.TrimSpace(rawMode)
		if trimmed == "" {
			continue
		}
		normalized := strings.ToLower(trimmed)
		if !isAllowedDirectHTTPAuthMode(normalized) {
			return NewGatewayClientError(
				ErrorCodeOAuthDirectHTTPForbidden,
				fmt.Sprintf("Direct HTTP inference is forbidden for authMode %q. Use the official provider SDK or unmodified CLI adapter instead.", trimmed),
				WithProvider(input.Provider),
				WithModel(input.Model),
			)
		}
		seenAuthModes[normalized] = struct{}{}
	}
	if len(seenAuthModes) > 1 {
		return NewGatewayClientError(
			ErrorCodeOAuthDirectHTTPForbidden,
			"Conflicting authMode values detected in direct HTTP configuration.",
			WithProvider(input.Provider),
			WithModel(input.Model),
		)
	}

	allCredTypes := make([]string, 0, 1+len(input.CredentialTypes))
	if input.CredentialType != "" {
		allCredTypes = append(allCredTypes, input.CredentialType)
	}
	allCredTypes = append(allCredTypes, input.CredentialTypes...)
	seenCredTypes := make(map[string]struct{}, len(allCredTypes))
	for _, rawType := range allCredTypes {
		trimmed := strings.TrimSpace(rawType)
		if trimmed == "" {
			continue
		}
		normalized := strings.ToLower(trimmed)
		if !isAllowedDirectHTTPCredentialType(normalized) {
			return NewGatewayClientError(
				ErrorCodeOAuthDirectHTTPForbidden,
				fmt.Sprintf("Direct HTTP inference is forbidden for credentialType %q. Use the official provider SDK or unmodified CLI adapter instead.", trimmed),
				WithProvider(input.Provider),
				WithModel(input.Model),
			)
		}
		seenCredTypes[normalized] = struct{}{}
	}
	if len(seenCredTypes) > 1 {
		return NewGatewayClientError(
			ErrorCodeOAuthDirectHTTPForbidden,
			"Conflicting credentialType values detected in direct HTTP configuration.",
			WithProvider(input.Provider),
			WithModel(input.Model),
		)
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
		if ContainsEmbeddedOAuthToken(headerName) || ContainsEmbeddedOAuthToken(headerValue) {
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
