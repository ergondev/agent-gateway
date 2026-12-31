package agentgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// HttpProtocolDialect identifies the wire protocol spoken by an HTTP inference endpoint.
type HttpProtocolDialect string

const (
	DialectOpenAI    HttpProtocolDialect = "openai"
	DialectAnthropic HttpProtocolDialect = "anthropic"
	DialectGemini    HttpProtocolDialect = "gemini"
)

// HttpProviderEndpointConfig configures a single provider endpoint for HttpApiAdapter.
type HttpProviderEndpointConfig struct {
	BaseURL          string
	APIKey           string
	Dialect          HttpProtocolDialect
	Headers          map[string]string
	CredentialType   string
	AnthropicVersion string
	// IsGateway explicitly marks this endpoint as an agent-gateway instance so
	// x-gateway-* attribution headers are sent. Defaults to false.
	IsGateway *bool
}

// HttpApiAdapterOptions configures HttpApiAdapter.
type HttpApiAdapterOptions struct {
	Providers      map[ProviderId]HttpProviderEndpointConfig
	DefaultBaseURL string
	DefaultAPIKey  string
	DefaultDialect HttpProtocolDialect
	DefaultHeaders map[string]string
	// DefaultIsGateway explicitly marks DefaultBaseURL as an agent-gateway instance
	// so x-gateway-* attribution headers are sent. Defaults to false.
	DefaultIsGateway bool
	Pricing        map[string]ModelPricing
	// DANGEROUS OVERRIDE: Allows direct HTTP requests with OAuth tokens or authMode "oauth".
	// Default: false (hard P0 OAuth guard active).
	UnsafeAllowOAuthDirectHTTP bool
	// Allow per-request adapterOptions["baseUrl"] overrides (default: false).
	// Even when true, configured API keys are never forwarded across origins,
	// and cloud metadata hosts are blocked.
	AllowPerRequestBaseURL bool
	MaxLineBytes           int
	MaxEventBytes          int
	MaxErrorBodyBytes      int
	// Injectable http.RoundTripper for deterministic tests.
	Transport http.RoundTripper
	Clock     ClockFn
}

const defaultMaxErrorBodyBytes = 8_192

var blockedMetadataHosts = map[string]struct{}{
	"169.254.169.254":          {},
	"169.254.170.2":            {},
	"169.254.170.23":           {},
	"100.100.100.200":          {},
	"192.0.0.192":              {},
	"fd00:ec2::254":            {},
	"metadata":                 {},
	"instance-data":            {},
	"metadata.google.internal": {},
	"metadata.goog":            {},
}

var blockedMetadataAddrs = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("169.254.170.2"),
	netip.MustParseAddr("169.254.170.23"),
	netip.MustParseAddr("100.100.100.200"),
	netip.MustParseAddr("192.0.0.192"),
	netip.MustParseAddr("fd00:ec2::254"),
}

var linkLocalIPv4Prefix = netip.MustParsePrefix("169.254.0.0/16")

func isBlockedMetadataAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	unmapped := addr.WithZone("").Unmap()
	if linkLocalIPv4Prefix.Contains(unmapped) {
		return true
	}
	for _, blocked := range blockedMetadataAddrs {
		if unmapped == blocked {
			return true
		}
	}
	return false
}

// parseLegacyIPv4 parses decimal, octal, hex, or short dotted IPv4 forms (inet_aton syntax).
func parseLegacyIPv4(host string) (netip.Addr, bool) {
	if host == "" || strings.ContainsRune(host, ':') || strings.ContainsRune(host, '_') {
		return netip.Addr{}, false
	}
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" || strings.HasPrefix(part, "+") || strings.HasPrefix(part, "-") {
			return netip.Addr{}, false
		}
		lower := strings.ToLower(part)
		var v uint64
		var err error
		switch {
		case strings.HasPrefix(lower, "0x"):
			v, err = strconv.ParseUint(lower[2:], 16, 64)
		case len(lower) > 1 && lower[0] == '0':
			v, err = strconv.ParseUint(lower[1:], 8, 64)
		default:
			v, err = strconv.ParseUint(lower, 10, 64)
		}
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var ip uint32
	switch len(vals) {
	case 1:
		if vals[0] > 0xffffffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0])
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		ip = uint32((vals[0] << 24) | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		ip = uint32((vals[0] << 24) | (vals[1] << 16) | vals[2])
	case 4:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
			return netip.Addr{}, false
		}
		ip = uint32((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3])
	}
	return netip.AddrFrom4([4]byte{
		byte(ip >> 24),
		byte(ip >> 16),
		byte(ip >> 8),
		byte(ip),
	}), true
}

func isNonCanonicalLegacyIPv4(rawHost string) bool {
	host := strings.TrimRight(strings.ToLower(strings.TrimSpace(rawHost)), ".")
	if host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	_, ok := parseLegacyIPv4(host)
	return ok
}

func isBlockedMetadataHost(rawHost string) bool {
	host := strings.ToLower(strings.TrimSpace(rawHost))
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimRight(host, ".")
	if host == "" {
		return false
	}
	if _, blocked := blockedMetadataHosts[host]; blocked {
		return true
	}
	if zoneIdx := strings.IndexByte(host, '%'); zoneIdx > 0 {
		host = host[:zoneIdx]
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return isBlockedMetadataAddr(addr)
	}
	if _, ok := parseLegacyIPv4(host); ok {
		// Reject all non-canonical decimal/octal/hex/short IPv4 forms as SSRF vectors.
		return true
	}
	return false
}

type metadataHostGuardTransport struct {
	base http.RoundTripper
}

func (t *metadataHostGuardTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r != nil && r.URL != nil && isBlockedMetadataHost(r.URL.Hostname()) {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			"Blocked connection to cloud metadata host",
		)
	}
	return t.base.RoundTrip(r)
}

func metadataGuardedTransport() *http.Transport {
	base, ok := http.DefaultTransport.(*http.Transport)
	var tr *http.Transport
	if ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			if isBlockedMetadataHost(host) {
				return NewGatewayClientError(
					ErrorCodeInvalidRequest,
					"Blocked connection to cloud metadata IP",
				)
			}
			if addr, err := netip.ParseAddr(host); err == nil && isBlockedMetadataAddr(addr) {
				return NewGatewayClientError(
					ErrorCodeInvalidRequest,
					"Blocked connection to cloud metadata IP",
				)
			}
			return nil
		},
	}
	tr.DialContext = dialer.DialContext
	return tr
}

var defaultMetadataGuardedTransport = metadataGuardedTransport()

type defaultEndpoint struct {
	BaseURL string
	Dialect HttpProtocolDialect
}

var defaultEndpoints = map[ProviderId]defaultEndpoint{
	ProviderOpenAI:        {BaseURL: "https://api.openai.com/v1", Dialect: DialectOpenAI},
	ProviderAnthropic:     {BaseURL: "https://api.anthropic.com", Dialect: DialectAnthropic},
	ProviderGemini:        {BaseURL: "https://generativelanguage.googleapis.com/v1beta", Dialect: DialectGemini},
	ProviderXAI:           {BaseURL: "https://api.x.ai/v1", Dialect: DialectOpenAI},
	ProviderZAI:           {BaseURL: "https://api.z.ai/api/paas/v4", Dialect: DialectOpenAI},
	ProviderOpenCode:      {BaseURL: "https://opencode.ai/zen/v1", Dialect: DialectOpenAI},
	ProviderSubq:          {BaseURL: "https://api.subq.ai/v1", Dialect: DialectOpenAI},
	ProviderBedrockMantle: {BaseURL: "https://bedrock-mantle.us-east-1.amazonaws.com/v1", Dialect: DialectOpenAI},
	ProviderLocal:         {BaseURL: "http://127.0.0.1:11434/v1", Dialect: DialectOpenAI},
}

var httpSupportedProviders = []ProviderId{
	ProviderOpenAI,
	ProviderAnthropic,
	ProviderGemini,
	ProviderXAI,
	ProviderZAI,
	ProviderOpenCode,
	ProviderSubq,
	ProviderBedrockMantle,
	ProviderLocal,
}

type resolvedEndpoint struct {
	BaseURL          string
	Dialect          HttpProtocolDialect
	APIKey           string
	Headers          map[string]string
	AuthModes        []string
	CredentialTypes  []string
	AnthropicVersion string
	IsGateway        bool
}

const maxAttributionHeaderBytes = 128

func isAllowedAttributionByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == ':' || b == '/' || b == '-'
}

func validateAttributionHeaderValue(headerName, rawValue string) (string, error) {
	for i := 0; i < len(rawValue); i++ {
		b := rawValue[i]
		if b < 0x20 || b == 0x7f {
			return "", NewGatewayClientError(
				ErrorCodeInvalidRequest,
				fmt.Sprintf("Invalid attribution header %q: contains forbidden control or newline character", headerName),
			)
		}
	}
	trimmed := strings.TrimSpace(rawValue)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxAttributionHeaderBytes {
		return "", NewGatewayClientError(
			ErrorCodeInvalidRequest,
			fmt.Sprintf("Invalid attribution header %q: exceeds max length of %d bytes", headerName, maxAttributionHeaderBytes),
		)
	}
	for i := 0; i < len(trimmed); i++ {
		if !isAllowedAttributionByte(trimmed[i]) {
			return "", NewGatewayClientError(
				ErrorCodeInvalidRequest,
				fmt.Sprintf("Invalid attribution header %q: may only contain printable ASCII slug characters [A-Za-z0-9._:/-]", headerName),
			)
		}
	}
	return trimmed, nil
}

// HttpApiAdapter performs direct HTTP streaming for genuine paid API keys and local endpoints ONLY.
// It enforces the hard P0 OAuth guard before any network I/O occurs.
type HttpApiAdapter struct {
	opts HttpApiAdapterOptions
}

// NewHttpApiAdapter creates an HttpApiAdapter.
func NewHttpApiAdapter(opts HttpApiAdapterOptions) *HttpApiAdapter {
	return &HttpApiAdapter{opts: opts}
}

func (a *HttpApiAdapter) Name() string { return "http-api" }

func (a *HttpApiAdapter) SupportedProviders() []ProviderId {
	out := make([]ProviderId, len(httpSupportedProviders))
	copy(out, httpSupportedProviders)
	return out
}

func (a *HttpApiAdapter) SupportedAuthModes() []AuthMode {
	return []AuthMode{AuthModeAPIKey, AuthModeLocal}
}

func parseAndValidateBaseURL(rawURL string, isPerRequestOverride bool, provider ProviderId, model string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			fmt.Sprintf("Invalid HTTP baseUrl for provider %q", provider),
			WithProvider(string(provider)),
			WithModel(model),
		)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			fmt.Sprintf("Unsupported HTTP baseUrl scheme %q for provider %q", parsed.Scheme, provider),
			WithProvider(string(provider)),
			WithModel(model),
		)
	}
	if isBlockedMetadataHost(parsed.Hostname()) || (isPerRequestOverride && isNonCanonicalLegacyIPv4(parsed.Hostname())) {
		msg := fmt.Sprintf("Blocked metadata host in baseUrl for provider %q", provider)
		if isPerRequestOverride {
			msg = fmt.Sprintf("Blocked metadata host in per-request baseUrl for provider %q", provider)
		}
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			msg,
			WithProvider(string(provider)),
			WithModel(model),
		)
	}
	return parsed, nil
}

func extractAdapterOptionString(val any) (string, bool) {
	if val == nil {
		return "", false
	}
	if s, ok := val.(string); ok {
		return s, true
	}
	rv := reflect.ValueOf(val)
	if rv.Kind() == reflect.String {
		return rv.String(), true
	}
	return "", false
}

func urlOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	} else if addr, ok := parseLegacyIPv4(host); ok {
		host = addr.String()
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func (a *HttpApiAdapter) resolveEndpoint(req InferenceRequest) (*resolvedEndpoint, error) {
	providerCfg, hasProviderCfg := a.opts.Providers[req.Provider]
	defaults := defaultEndpoints[req.Provider]
	adapterOpts := req.AdapterOptions

	configuredBaseURL := providerCfg.BaseURL
	usedDefaultBaseURL := false
	if configuredBaseURL == "" && a.opts.DefaultBaseURL != "" {
		configuredBaseURL = a.opts.DefaultBaseURL
		usedDefaultBaseURL = true
	}
	if configuredBaseURL == "" {
		configuredBaseURL = defaults.BaseURL
	}

	var requestedBaseURL string
	hasRequestedBaseURL := false
	if adapterOpts != nil {
		if raw, exists := adapterOpts["baseUrl"]; exists && raw != nil {
			s, ok := extractAdapterOptionString(raw)
			if !ok {
				return nil, NewGatewayClientError(
					ErrorCodeInvalidRequest,
					"adapterOptions.baseUrl must be a string",
					WithProvider(string(req.Provider)),
					WithModel(req.Model),
				)
			}
			requestedBaseURL = s
			hasRequestedBaseURL = true
		}
	}

	if hasRequestedBaseURL && !a.opts.AllowPerRequestBaseURL {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			"Per-request adapterOptions.baseUrl overrides are disabled. Configure Providers[<id>].BaseURL or set AllowPerRequestBaseURL: true.",
			WithProvider(string(req.Provider)),
			WithModel(req.Model),
		)
	}

	baseURL := configuredBaseURL
	if hasRequestedBaseURL {
		baseURL = requestedBaseURL
	}
	if baseURL == "" {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			fmt.Sprintf("No HTTP baseUrl configured for provider %q", req.Provider),
			WithProvider(string(req.Provider)),
			WithModel(req.Model),
		)
	}

	parsedTarget, err := parseAndValidateBaseURL(baseURL, hasRequestedBaseURL, req.Provider, req.Model)
	if err != nil {
		return nil, err
	}

	dialect := providerCfg.Dialect
	if dialect == "" {
		dialect = a.opts.DefaultDialect
	}
	if dialect == "" {
		dialect = defaults.Dialect
	}
	if dialect == "" {
		dialect = DialectOpenAI
	}

	var requestedAPIKey string
	hasRequestedAPIKey := false
	if adapterOpts != nil {
		if raw, exists := adapterOpts["apiKey"]; exists && raw != nil {
			s, ok := extractAdapterOptionString(raw)
			if !ok {
				return nil, NewGatewayClientError(
					ErrorCodeInvalidRequest,
					"adapterOptions.apiKey must be a string",
					WithProvider(string(req.Provider)),
					WithModel(req.Model),
				)
			}
			requestedAPIKey = s
			hasRequestedAPIKey = true
		}
	}

	configuredAPIKey := providerCfg.APIKey
	if configuredAPIKey == "" && a.opts.DefaultAPIKey != "" {
		// Only apply DefaultAPIKey when routing to DefaultBaseURL or an explicitly configured provider.
		if usedDefaultBaseURL || hasProviderCfg {
			configuredAPIKey = a.opts.DefaultAPIKey
		}
	}

	// Detect cross-origin override or missing configured base URL when per-request baseUrl is supplied.
	dropConfiguredAuthAndHeaders := false
	if hasRequestedBaseURL {
		if configuredBaseURL == "" {
			dropConfiguredAuthAndHeaders = true
		} else {
			parsedConfigured, parseErr := url.Parse(configuredBaseURL)
			if parseErr != nil || urlOrigin(parsedConfigured) != urlOrigin(parsedTarget) {
				dropConfiguredAuthAndHeaders = true
			}
		}
	}

	if dropConfiguredAuthAndHeaders {
		configuredAPIKey = ""
	}

	apiKey := configuredAPIKey
	if hasRequestedAPIKey {
		apiKey = requestedAPIKey
	}

	headers := make(map[string]string)
	if !dropConfiguredAuthAndHeaders {
		for k, v := range a.opts.DefaultHeaders {
			headers[k] = v
		}
		for k, v := range providerCfg.Headers {
			headers[k] = v
		}
	}
	if adapterOpts != nil {
		switch rawHeaders := adapterOpts["headers"].(type) {
		case map[string]string:
			for k, v := range rawHeaders {
				headers[k] = v
			}
		case map[string]any:
			for k, v := range rawHeaders {
				if s, ok := extractAdapterOptionString(v); ok {
					headers[k] = s
				}
			}
		}
	}

	var credTypes []string
	if providerCfg.CredentialType != "" {
		credTypes = append(credTypes, providerCfg.CredentialType)
	}
	var authModes []string
	if adapterOpts != nil {
		for _, key := range []string{"credentialType", "credential_type"} {
			if raw, exists := adapterOpts[key]; exists && raw != nil {
				if s, ok := extractAdapterOptionString(raw); ok {
					if s != "" {
						credTypes = append(credTypes, s)
					}
				} else {
					credTypes = append(credTypes, fmt.Sprintf("%v", raw))
				}
			}
		}
		for _, key := range []string{"authMode", "auth_mode"} {
			if raw, exists := adapterOpts[key]; exists && raw != nil {
				if s, ok := extractAdapterOptionString(raw); ok {
					if s != "" {
						authModes = append(authModes, s)
					}
				} else {
					authModes = append(authModes, fmt.Sprintf("%v", raw))
				}
			}
		}
	}

	anthropicVersion := providerCfg.AnthropicVersion
	if anthropicVersion == "" {
		anthropicVersion = "2023-06-01"
	}

	isGateway := false
	if !dropConfiguredAuthAndHeaders {
		if providerCfg.IsGateway != nil {
			isGateway = *providerCfg.IsGateway
		} else if a.opts.DefaultBaseURL != "" && a.opts.DefaultIsGateway {
			if parsedDefault, parseErr := url.Parse(a.opts.DefaultBaseURL); parseErr == nil && urlOrigin(parsedDefault) == urlOrigin(parsedTarget) {
				isGateway = true
			}
		}
	}

	return &resolvedEndpoint{
		BaseURL:          strings.TrimRight(baseURL, "/"),
		Dialect:          dialect,
		APIKey:           apiKey,
		Headers:          headers,
		AuthModes:        authModes,
		CredentialTypes:  credTypes,
		AnthropicVersion: anthropicVersion,
		IsGateway:        isGateway,
	}, nil
}

func hasHeaderCaseInsensitive(headers map[string]string, target string) bool {
	for k := range headers {
		if strings.EqualFold(k, target) {
			return true
		}
	}
	return false
}

func (a *HttpApiAdapter) buildRequest(req InferenceRequest, endpoint *resolvedEndpoint) (targetURL string, headers map[string]string, body []byte, err error) {
	system, messages := NormalizeMessages(req)
	headers = map[string]string{
		"content-type": "application/json",
		"accept":       "text/event-stream",
	}
	for k, v := range endpoint.Headers {
		headers[k] = v
	}
	if endpoint.IsGateway && req.Metadata != nil {
		attrs := [][2]string{
			{"x-gateway-project", req.Metadata.Project},
			{"x-gateway-issue", req.Metadata.Issue},
			{"x-gateway-agent", req.Metadata.Agent},
			{"x-gateway-session", req.Metadata.SessionID},
		}
		for _, pair := range attrs {
			headerName, rawValue := pair[0], pair[1]
			if rawValue == "" {
				continue
			}
			validated, err := validateAttributionHeaderValue(headerName, rawValue)
			if err != nil {
				return "", nil, nil, err
			}
			if validated != "" && !hasHeaderCaseInsensitive(headers, headerName) {
				headers[headerName] = validated
			}
		}
	}

	switch endpoint.Dialect {
	case DialectAnthropic:
		if endpoint.APIKey != "" && !hasHeaderCaseInsensitive(headers, "x-api-key") {
			headers["x-api-key"] = endpoint.APIKey
		}
		if !hasHeaderCaseInsensitive(headers, "anthropic-version") {
			headers["anthropic-version"] = endpoint.AnthropicVersion
		}
		maxTokens := 4096
		if req.MaxTokens != nil {
			maxTokens = *req.MaxTokens
		}
		msgs := make([]map[string]any, 0, len(messages))
		for _, m := range messages {
			role := "user"
			if m.Role == RoleAssistant {
				role = "assistant"
			}
			msgs = append(msgs, map[string]any{
				"role":    role,
				"content": ContentToPlainText(m.Content),
			})
		}
		payload := map[string]any{
			"model":      req.Model,
			"stream":     true,
			"max_tokens": maxTokens,
			"messages":   msgs,
		}
		if system != "" {
			payload["system"] = system
		}
		if req.Temperature != nil {
			payload["temperature"] = *req.Temperature
		}
		if len(req.Tools) > 0 {
			tools := make([]map[string]any, 0, len(req.Tools))
			for _, t := range req.Tools {
				tools = append(tools, map[string]any{
					"name":         t.Name,
					"description":  t.Description,
					"input_schema": t.InputSchema,
				})
			}
			payload["tools"] = tools
		}
		if req.ReasoningEffort != "" && req.ReasoningEffort != ReasoningEffortNone {
			payload["thinking"] = map[string]any{"type": "enabled", "budget_tokens": 2048}
		}
		if strings.HasSuffix(endpoint.BaseURL, "/v1/messages") {
			targetURL = endpoint.BaseURL
		} else {
			targetURL = endpoint.BaseURL + "/v1/messages"
		}
		body, err = json.Marshal(payload)
		return targetURL, headers, body, err

	case DialectGemini:
		if endpoint.APIKey != "" && !hasHeaderCaseInsensitive(headers, "x-goog-api-key") {
			headers["x-goog-api-key"] = endpoint.APIKey
		}
		contents := make([]map[string]any, 0, len(messages))
		for _, m := range messages {
			role := "user"
			if m.Role == RoleAssistant {
				role = "model"
			}
			contents = append(contents, map[string]any{
				"role":  role,
				"parts": []map[string]any{{"text": ContentToPlainText(m.Content)}},
			})
		}
		payload := map[string]any{
			"contents": contents,
		}
		if system != "" {
			payload["systemInstruction"] = map[string]any{
				"parts": []map[string]any{{"text": system}},
			}
		}
		genCfg := map[string]any{}
		if req.Temperature != nil {
			genCfg["temperature"] = *req.Temperature
		}
		if req.MaxTokens != nil {
			genCfg["maxOutputTokens"] = *req.MaxTokens
		}
		if req.ResponseFormat != nil {
			switch req.ResponseFormat.Type {
			case "json_object":
				genCfg["responseMimeType"] = "application/json"
			case "json_schema":
				genCfg["responseMimeType"] = "application/json"
				if req.ResponseFormat.JSONSchema != nil {
					genCfg["responseSchema"] = req.ResponseFormat.JSONSchema.Schema
				}
			}
		}
		if len(genCfg) > 0 {
			payload["generationConfig"] = genCfg
		}
		if len(req.Tools) > 0 {
			decls := make([]map[string]any, 0, len(req.Tools))
			for _, t := range req.Tools {
				decls = append(decls, map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  t.InputSchema,
				})
			}
			payload["tools"] = []map[string]any{{"functionDeclarations": decls}}
		}
		targetURL = fmt.Sprintf("%s/models/%s:streamGenerateContent?alt=sse", endpoint.BaseURL, url.PathEscape(req.Model))
		body, err = json.Marshal(payload)
		return targetURL, headers, body, err

	default:
		// OpenAI-compatible dialect
		if endpoint.APIKey != "" && !hasHeaderCaseInsensitive(headers, "authorization") {
			headers["authorization"] = "Bearer " + endpoint.APIKey
		}
		openAIMsgs := make([]map[string]any, 0, len(messages)+1)
		if system != "" {
			openAIMsgs = append(openAIMsgs, map[string]any{"role": "system", "content": system})
		}
		for _, m := range messages {
			msg := map[string]any{
				"role":    string(m.Role),
				"content": ContentToPlainText(m.Content),
			}
			if m.Name != "" {
				msg["name"] = m.Name
			}
			if m.ToolCallID != "" {
				msg["tool_call_id"] = m.ToolCallID
			}
			openAIMsgs = append(openAIMsgs, msg)
		}
		payload := map[string]any{
			"model":          req.Model,
			"stream":         true,
			"stream_options": map[string]any{"include_usage": true},
			"messages":       openAIMsgs,
		}
		if req.Temperature != nil {
			payload["temperature"] = *req.Temperature
		}
		if req.MaxTokens != nil {
			payload["max_tokens"] = *req.MaxTokens
		}
		if req.ReasoningEffort != "" && req.ReasoningEffort != ReasoningEffortNone {
			payload["reasoning_effort"] = string(req.ReasoningEffort)
		}
		if len(req.Tools) > 0 {
			tools := make([]map[string]any, 0, len(req.Tools))
			for _, t := range req.Tools {
				fn := map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  t.InputSchema,
				}
				if t.Strict != nil {
					fn["strict"] = *t.Strict
				}
				tools = append(tools, map[string]any{
					"type":     "function",
					"function": fn,
				})
			}
			payload["tools"] = tools
		}
		if req.ResponseFormat != nil {
			switch req.ResponseFormat.Type {
			case "json_object":
				payload["response_format"] = map[string]any{"type": "json_object"}
			case "json_schema":
				if req.ResponseFormat.JSONSchema != nil {
					strict := true
					if req.ResponseFormat.JSONSchema.Strict != nil {
						strict = *req.ResponseFormat.JSONSchema.Strict
					}
					payload["response_format"] = map[string]any{
						"type": "json_schema",
						"json_schema": map[string]any{
							"name":        req.ResponseFormat.JSONSchema.Name,
							"description": req.ResponseFormat.JSONSchema.Description,
							"schema":      req.ResponseFormat.JSONSchema.Schema,
							"strict":      strict,
						},
					}
				}
			}
		}
		if strings.HasSuffix(endpoint.BaseURL, "/chat/completions") {
			targetURL = endpoint.BaseURL
		} else {
			targetURL = endpoint.BaseURL + "/chat/completions"
		}
		body, err = json.Marshal(payload)
		return targetURL, headers, body, err
	}
}

func mapOpenAIFinishReason(reason string) FinishReason {
	switch reason {
	case "stop":
		return FinishReasonStop
	case "length":
		return FinishReasonLength
	case "tool_calls", "function_call":
		return FinishReasonToolCalls
	case "content_filter":
		return FinishReasonContentFilter
	default:
		return FinishReasonUnknown
	}
}

func mapAnthropicStopReason(reason string) FinishReason {
	switch reason {
	case "end_turn", "stop_sequence":
		return FinishReasonStop
	case "max_tokens":
		return FinishReasonLength
	case "tool_use":
		return FinishReasonToolCalls
	case "refusal":
		return FinishReasonContentFilter
	default:
		return FinishReasonUnknown
	}
}

func mapGeminiFinishReason(reason string) FinishReason {
	switch reason {
	case "STOP":
		return FinishReasonStop
	case "MAX_TOKENS":
		return FinishReasonLength
	case "SAFETY", "RECITATION", "PROHIBITED_CONTENT":
		return FinishReasonContentFilter
	default:
		return FinishReasonUnknown
	}
}

func readBoundedErrorBody(r io.Reader, maxBytes int) string {
	if r == nil {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxErrorBodyBytes
	}
	limited := io.LimitReader(r, int64(maxBytes))
	data, _ := io.ReadAll(limited)
	return string(data)
}

func appendHeaderSecrets(dst []string, headerVal string) []string {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "" {
		return dst
	}
	dst = append(dst, trimmed)
	// Strip auth schemes like "Bearer <token>", "Token <token>", "ApiKey <token>", "Basic <b64>".
	if scheme, rest, ok := strings.Cut(trimmed, " "); ok {
		restTrimmed := strings.TrimSpace(rest)
		if restTrimmed != "" {
			dst = append(dst, restTrimmed)
			if strings.EqualFold(scheme, "basic") {
				if decoded, ok := decodeBase64Flexible(restTrimmed); ok {
					dst = append(dst, decoded)
					if user, pass, hasColon := strings.Cut(decoded, ":"); hasColon {
						if len(user) >= 4 {
							dst = append(dst, user)
						}
						if len(pass) >= 4 {
							dst = append(dst, pass)
						}
					}
				}
			}
		}
	}
	return dst
}

func appendURLSecrets(dst []string, rawURL string) []string {
	if rawURL == "" {
		return dst
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed == nil {
		return dst
	}
	if parsed.User != nil {
		if u := parsed.User.Username(); len(u) >= 4 {
			dst = append(dst, u)
		}
		if p, ok := parsed.User.Password(); ok && len(p) >= 4 {
			dst = append(dst, p)
		}
	}
	if parsed.RawQuery != "" {
		vals, _ := url.ParseQuery(parsed.RawQuery)
		for _, vs := range vals {
			for _, v := range vs {
				if len(v) >= 4 {
					dst = append(dst, v)
					if esc := url.QueryEscape(v); esc != v && len(esc) >= 4 {
						dst = append(dst, esc)
					}
				}
			}
		}
	}
	return dst
}

func collectHTTPSecrets(endpoint *resolvedEndpoint, opts HttpApiAdapterOptions, providerCfg HttpProviderEndpointConfig) []string {
	secrets := make([]string, 0, 8+len(endpoint.Headers))
	for _, k := range []string{endpoint.APIKey, opts.DefaultAPIKey, providerCfg.APIKey} {
		if k != "" {
			secrets = append(secrets, k)
		}
	}
	for _, v := range endpoint.Headers {
		secrets = appendHeaderSecrets(secrets, v)
	}
	for _, v := range opts.DefaultHeaders {
		secrets = appendHeaderSecrets(secrets, v)
	}
	for _, v := range providerCfg.Headers {
		secrets = appendHeaderSecrets(secrets, v)
	}
	secrets = appendURLSecrets(secrets, endpoint.BaseURL)
	return secrets
}

// Stream performs a direct HTTP streaming inference request and returns a channel of StreamEvents.
func (a *HttpApiAdapter) Stream(ctx context.Context, req InferenceRequest) <-chan StreamEvent {
	ch := make(chan StreamEvent, 32)

	go func() {
		defer close(ch)

		if ctx == nil {
			ctx = context.Background()
		}
		reqCtx, cancel := withRequestTimeout(ctx, req.TimeoutMs)
		defer cancel()

		events := NewEventFactory(req.Provider, req.Model, a.opts.Clock)

		if err := ValidateInferenceRequest(req); err != nil {
			gwErr, _ := IsGatewayClientError(err)
			sendEvent(reqCtx, ch, events.Error(gwErr))
			return
		}

		endpoint, err := a.resolveEndpoint(req)
		if err != nil {
			gwErr, _ := IsGatewayClientError(err)
			sendEvent(reqCtx, ch, events.Error(gwErr))
			return
		}

		secretsToRedact := collectHTTPSecrets(endpoint, a.opts, a.opts.Providers[req.Provider])

		// Hard P0 OAuth guard: runs BEFORE any network I/O.
		if err := AssertDirectHTTPAllowed(OAuthGuardInput{
			Provider:                   string(req.Provider),
			Model:                      req.Model,
			AuthMode:                   string(req.AuthMode),
			AuthModes:                  endpoint.AuthModes,
			CredentialTypes:            endpoint.CredentialTypes,
			APIKey:                     endpoint.APIKey,
			BaseURL:                    endpoint.BaseURL,
			Headers:                    endpoint.Headers,
			UnsafeAllowOAuthDirectHTTP: a.opts.UnsafeAllowOAuthDirectHTTP,
		}); err != nil {
			gwErr, _ := IsGatewayClientError(err)
			sendEvent(reqCtx, ch, events.Error(gwErr))
			return
		}

		// Reject CR/LF in API key or header names/values.
		if strings.ContainsAny(endpoint.APIKey, "\r\n") {
			sendEvent(reqCtx, ch, events.Error(NewGatewayClientError(
				ErrorCodeInvalidRequest,
				fmt.Sprintf("Invalid API key for provider %q: header values must not contain CR or LF characters", req.Provider),
				WithProvider(string(req.Provider)),
				WithModel(req.Model),
			)))
			return
		}
		for hName, hVal := range endpoint.Headers {
			if strings.ContainsAny(hName, "\r\n") || strings.ContainsAny(hVal, "\r\n") {
				cleanName := strings.NewReplacer("\r", "", "\n", "").Replace(hName)
				sendEvent(reqCtx, ch, events.Error(NewGatewayClientError(
					ErrorCodeInvalidRequest,
					fmt.Sprintf("Invalid HTTP header %q: must not contain CR or LF characters", cleanName),
					WithProvider(string(req.Provider)),
					WithModel(req.Model),
				)))
				return
			}
		}

		if err := reqCtx.Err(); err != nil {
			trySendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}

		targetURL, headers, bodyBytes, err := a.buildRequest(req, endpoint)
		if err != nil {
			sendEvent(reqCtx, ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}

		httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
		if err != nil {
			sendEvent(reqCtx, ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}
		for k, v := range headers {
			httpReq.Header.Set(k, v)
		}

		effectiveAuthMode := req.AuthMode
		if effectiveAuthMode == "" {
			if req.Provider == ProviderLocal {
				effectiveAuthMode = AuthModeLocal
			} else {
				effectiveAuthMode = AuthModeAPIKey
			}
		}
		var reqID string
		if req.Metadata != nil {
			reqID = req.Metadata.RequestID
		}
		if !sendEvent(reqCtx, ch, events.Start(effectiveAuthMode, reqID)) {
			return
		}

		var transport http.RoundTripper = defaultMetadataGuardedTransport
		if a.opts.Transport != nil {
			transport = &metadataHostGuardTransport{base: a.opts.Transport}
		}
		httpClient := &http.Client{
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		resp, err := httpClient.Do(httpReq)
		if err != nil {
			trySendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}
		defer func() { _ = resp.Body.Close() }()
		stopBodyClose := context.AfterFunc(reqCtx, func() {
			_ = resp.Body.Close()
		})
		defer stopBodyClose()

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			sendEvent(reqCtx, ch, events.Error(NewGatewayClientError(
				ErrorCodeUpstreamError,
				fmt.Sprintf("HTTP %d redirect from %s rejected to prevent credential forwarding", resp.StatusCode, req.Provider),
				WithProvider(string(req.Provider)),
				WithModel(req.Model),
				WithStatusCode(resp.StatusCode),
				WithRetryable(false),
			)))
			return
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			rawBody := readBoundedErrorBody(resp.Body, a.opts.MaxErrorBodyBytes)
			errorBody := RedactSecrets(rawBody, secretsToRedact...)
			if len(errorBody) > 500 {
				errorBody = errorBody[:500]
			}
			if errorBody == "" {
				errorBody = http.StatusText(resp.StatusCode)
			}
			code := ClassifyHTTPStatus(resp.StatusCode)
			sendEvent(reqCtx, ch, events.Error(NewGatewayClientError(
				code,
				fmt.Sprintf("HTTP %d from %s: %s", resp.StatusCode, req.Provider, errorBody),
				WithProvider(string(req.Provider)),
				WithModel(req.Model),
				WithStatusCode(resp.StatusCode),
			)))
			return
		}

		var (
			ttftMs       *int64
			usage        = EmptyUsage()
			finishReason = FinishReasonStop
			pendingTools = make(map[int]*pendingToolDelta)
			emittedError bool
		)
		recordFirstToken := func() {
			if ttftMs == nil {
				v := events.Elapsed()
				ttftMs = &v
			}
		}

		errAbortStream := errors.New("stream error emitted")
		emit := func(ev StreamEvent) error {
			if !sendEvent(reqCtx, ch, ev) {
				if err := reqCtx.Err(); err != nil {
					return err
				}
				return context.Canceled
			}
			return nil
		}

		sseErr := parseSSEStream(reqCtx, resp.Body, sseParseOptions{
			MaxLineBytes:  a.opts.MaxLineBytes,
			MaxEventBytes: a.opts.MaxEventBytes,
		}, func(sse sseMessage) error {
			data := strings.TrimSpace(sse.Data)
			if data == "" || data == "[DONE]" {
				return nil
			}
			var parsed map[string]any
			if err := json.Unmarshal([]byte(data), &parsed); err != nil || parsed == nil {
				return nil
			}

			switch endpoint.Dialect {
			case DialectAnthropic:
				eventType := sse.Event
				if eventType == "" {
					eventType, _ = asString(parsed["type"])
				}
				idx := 0
				if v, ok := asInt64(parsed["index"]); ok {
					idx = int(v)
				}
				switch eventType {
				case "message_start":
					if msg, ok := asMap(parsed["message"]); ok {
						if u, ok := asMap(msg["usage"]); ok {
							patch := PartialUsageMetrics{}
							hasAny := false
							if v, ok := asInt64(u["input_tokens"]); ok {
								patch.InputTokens = int64Ptr(v)
								hasAny = true
							}
							if v, ok := asInt64(u["cache_read_input_tokens"]); ok {
								patch.CacheReadTokens = int64Ptr(v)
								hasAny = true
							}
							if v, ok := asInt64(u["cache_creation_input_tokens"]); ok {
								patch.CacheWriteTokens = int64Ptr(v)
								hasAny = true
							}
							if hasAny {
								usage = MergeUsage(usage, patch)
								if err := emit(events.Usage(patch)); err != nil {
									return err
								}
							}
						}
					}
				case "content_block_start":
					if block, ok := asMap(parsed["content_block"]); ok {
						if bType, _ := asString(block["type"]); bType == "tool_use" {
							id, _ := asString(block["id"])
							if id == "" {
								id = fmt.Sprintf("tool_%d", idx)
							}
							name, _ := asString(block["name"])
							if name == "" {
								name = "unknown"
							}
							pendingTools[idx] = &pendingToolDelta{id: id, name: name}
						}
					}
				case "content_block_delta":
					if delta, ok := asMap(parsed["delta"]); ok {
						deltaType, _ := asString(delta["type"])
						switch deltaType {
						case "thinking_delta":
							if t, ok := asString(delta["thinking"]); ok {
								recordFirstToken()
								if err := emit(events.ThinkingDelta(t, intPtr(idx))); err != nil {
									return err
								}
							}
						case "text_delta":
							if t, ok := asString(delta["text"]); ok {
								recordFirstToken()
								if err := emit(events.TextDelta(t, intPtr(idx))); err != nil {
									return err
								}
							}
						case "input_json_delta":
							if pj, ok := asString(delta["partial_json"]); ok {
								recordFirstToken()
								if pending, exists := pendingTools[idx]; exists {
									pending.argumentsJSON.WriteString(pj)
									if err := emit(events.ToolCallDelta(idx, pending.id, pending.name, pj)); err != nil {
										return err
									}
								}
							}
						}
					}
				case "content_block_stop":
					if pending, exists := pendingTools[idx]; exists {
						delete(pendingTools, idx)
						argsJSON := pending.argumentsJSON.String()
						if argsJSON == "" {
							argsJSON = "{}"
						}
						if err := emit(events.ToolCall(ToolCall{
							ID:            pending.id,
							Name:          pending.name,
							ArgumentsJSON: argsJSON,
							Arguments:     safeParseJSON(argsJSON),
						}, intPtr(idx))); err != nil {
							return err
						}
					}
				case "message_delta":
					if delta, ok := asMap(parsed["delta"]); ok {
						if sr, ok := asString(delta["stop_reason"]); ok {
							finishReason = mapAnthropicStopReason(sr)
						}
					}
					if u, ok := asMap(parsed["usage"]); ok {
						if v, ok := asInt64(u["output_tokens"]); ok {
							patch := PartialUsageMetrics{OutputTokens: int64Ptr(v)}
							usage = MergeUsage(usage, patch)
							if err := emit(events.Usage(patch)); err != nil {
								return err
							}
						}
					}
				case "error":
					msg := "Anthropic streaming error"
					if errObj, ok := asMap(parsed["error"]); ok {
						if m, ok := asString(errObj["message"]); ok && m != "" {
							msg = m
						}
					}
					emittedError = true
					_ = emit(events.Error(NormalizeError(errors.New(msg), NormalizeErrorOptions{
						Provider: string(req.Provider),
						Model:    req.Model,
						Secrets:  secretsToRedact,
					})))
					return errAbortStream
				}

			case DialectGemini:
				if candidates, ok := parsed["candidates"].([]any); ok && len(candidates) > 0 {
					if candidate, ok := asMap(candidates[0]); ok {
						if content, ok := asMap(candidate["content"]); ok {
							if parts, ok := content["parts"].([]any); ok {
								for i, rawPart := range parts {
									part, ok := asMap(rawPart)
									if !ok {
										continue
									}
									isThought, _ := part["thought"].(bool)
									if isThought {
										if t, ok := asString(part["text"]); ok {
											recordFirstToken()
											if err := emit(events.ThinkingDelta(t, intPtr(i))); err != nil {
												return err
											}
										}
									} else if t, ok := asString(part["text"]); ok {
										recordFirstToken()
										if err := emit(events.TextDelta(t, intPtr(i))); err != nil {
											return err
										}
									} else if fc, ok := asMap(part["functionCall"]); ok {
										recordFirstToken()
										args := fc["args"]
										if args == nil {
											args = map[string]any{}
										}
										var argsJSON string
										var parsedArgs any
										if s, ok := asString(args); ok {
											argsJSON = s
											parsedArgs = safeParseJSON(s)
										} else {
											b, _ := json.Marshal(args)
											argsJSON = string(b)
											parsedArgs = args
										}
										id, _ := asString(fc["id"])
										if id == "" {
											id = fmt.Sprintf("gemini_tool_%d", i)
										}
										name, _ := asString(fc["name"])
										if name == "" {
											name = "unknown"
										}
										if err := emit(events.ToolCall(ToolCall{
											ID:            id,
											Name:          name,
											ArgumentsJSON: argsJSON,
											Arguments:     parsedArgs,
										}, intPtr(i))); err != nil {
											return err
										}
									}
								}
							}
						}
						if fr, ok := asString(candidate["finishReason"]); ok && fr != "" {
							finishReason = mapGeminiFinishReason(fr)
						}
					}
				}
				if usageMeta, ok := asMap(parsed["usageMetadata"]); ok {
					patch := PartialUsageMetrics{}
					hasAny := false
					if v, ok := asInt64(usageMeta["promptTokenCount"]); ok {
						patch.InputTokens = int64Ptr(v)
						hasAny = true
					}
					if v, ok := asInt64(usageMeta["candidatesTokenCount"]); ok {
						patch.OutputTokens = int64Ptr(v)
						hasAny = true
					}
					if v, ok := asInt64(usageMeta["thoughtsTokenCount"]); ok {
						patch.ReasoningTokens = int64Ptr(v)
						hasAny = true
					}
					if v, ok := asInt64(usageMeta["cachedContentTokenCount"]); ok {
						patch.CacheReadTokens = int64Ptr(v)
						hasAny = true
					}
					if hasAny {
						usage = MergeUsage(usage, patch)
						if err := emit(events.Usage(patch)); err != nil {
							return err
						}
					}
				}

			default:
				// OpenAI-compatible SSE chunk
				if choices, ok := parsed["choices"].([]any); ok && len(choices) > 0 {
					if choice, ok := asMap(choices[0]); ok {
						if delta, ok := asMap(choice["delta"]); ok {
							reasoning, _ := asString(delta["reasoning_content"])
							if reasoning == "" {
								reasoning, _ = asString(delta["reasoning"])
							}
							if reasoning != "" {
								recordFirstToken()
								if err := emit(events.ThinkingDelta(reasoning, nil)); err != nil {
									return err
								}
							}
							if content, ok := asString(delta["content"]); ok && content != "" {
								recordFirstToken()
								if err := emit(events.TextDelta(content, nil)); err != nil {
									return err
								}
							}
							if tcs, ok := delta["tool_calls"].([]any); ok {
								for _, rawTC := range tcs {
									tc, ok := asMap(rawTC)
									if !ok {
										continue
									}
									idx := 0
									if v, ok := asInt64(tc["index"]); ok {
										idx = int(v)
									}
									pending, exists := pendingTools[idx]
									if !exists {
										id, _ := asString(tc["id"])
										if id == "" {
											id = fmt.Sprintf("call_%d", idx)
										}
										pending = &pendingToolDelta{id: id}
										pendingTools[idx] = pending
									} else if id, ok := asString(tc["id"]); ok && id != "" {
										pending.id = id
									}
									var argDelta string
									if fn, ok := asMap(tc["function"]); ok {
										if name, ok := asString(fn["name"]); ok && name != "" {
											pending.name = name
										}
										argDelta, _ = asString(fn["arguments"])
									}
									pending.argumentsJSON.WriteString(argDelta)
									recordFirstToken()
									if err := emit(events.ToolCallDelta(idx, pending.id, pending.name, argDelta)); err != nil {
										return err
									}
								}
							}
						}
						if fr, ok := asString(choice["finish_reason"]); ok && fr != "" {
							finishReason = mapOpenAIFinishReason(fr)
						}
					}
				}
				if rawUsage, ok := asMap(parsed["usage"]); ok {
					patch := PartialUsageMetrics{}
					hasAny := false
					if v, ok := asInt64(rawUsage["prompt_tokens"]); ok {
						patch.InputTokens = int64Ptr(v)
						hasAny = true
					}
					if v, ok := asInt64(rawUsage["completion_tokens"]); ok {
						patch.OutputTokens = int64Ptr(v)
						hasAny = true
					}
					if compDetails, ok := asMap(rawUsage["completion_tokens_details"]); ok {
						if v, ok := asInt64(compDetails["reasoning_tokens"]); ok {
							patch.ReasoningTokens = int64Ptr(v)
							hasAny = true
						}
					}
					if promptDetails, ok := asMap(rawUsage["prompt_tokens_details"]); ok {
						if v, ok := asInt64(promptDetails["cached_tokens"]); ok {
							patch.CacheReadTokens = int64Ptr(v)
							hasAny = true
						}
					}
					if hasAny {
						usage = MergeUsage(usage, patch)
						if err := emit(events.Usage(patch)); err != nil {
							return err
						}
					}
				}
			}

			return nil
		})

		if emittedError {
			return
		}
		if sseErr != nil {
			trySendEvent(ch, events.Error(NormalizeError(sseErr, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}
		if err := reqCtx.Err(); err != nil {
			trySendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}

		// Emit completed OpenAI-style streamed tool calls in deterministic index order.
		if len(pendingTools) > 0 {
			indices := make([]int, 0, len(pendingTools))
			for idx := range pendingTools {
				indices = append(indices, idx)
			}
			sort.Ints(indices)
			for _, idx := range indices {
				pending := pendingTools[idx]
				name := pending.name
				if name == "" {
					name = "unknown"
				}
				argsJSON := pending.argumentsJSON.String()
				if argsJSON == "" {
					argsJSON = "{}"
				}
				if !sendEvent(reqCtx, ch, events.ToolCall(ToolCall{
					ID:            pending.id,
					Name:          name,
					ArgumentsJSON: argsJSON,
					Arguments:     safeParseJSON(argsJSON),
				}, intPtr(idx))) {
					return
				}
			}
		}

		if pricing, ok := a.opts.Pricing[req.Model]; ok {
			computed := ComputeCostUSDMicros(usage, &pricing)
			if computed != usage.CostUsdMicros {
				patch := PartialUsageMetrics{CostUsdMicros: int64Ptr(computed)}
				usage = MergeUsage(usage, patch)
				if !sendEvent(reqCtx, ch, events.Usage(patch)) {
					return
				}
			}
		}

		timing := TimingMetrics{
			StartedAtMs: events.StartedAtMs,
			TtftMs:      ttftMs,
			DurationMs:  events.Elapsed(),
		}
		sendEvent(reqCtx, ch, events.Done(finishReason, &usage, &timing))
	}()

	return ch
}
