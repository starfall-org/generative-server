package execution

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
)

// SafeHTTPClient pins each connection to a checked DNS result and disables
// redirects and proxy environment variables. Loopback is operator opt-in only.
func SafeHTTPClient(allowLoopback bool) *http.Client {
	dialer := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	blocked := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("2001:db8::/32")}
	tr := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 45 * time.Second}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("endpoint resolution failed")
		}
		localName := strings.EqualFold(host, "localhost")
		if literal, err := netip.ParseAddr(host); err == nil && literal.IsLoopback() {
			localName = true
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			permitted := ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast()
			for _, p := range blocked {
				if p.Contains(ip) {
					permitted = false
				}
			}
			if allowLoopback && localName && ip.IsLoopback() {
				permitted = true
			}
			if !permitted {
				return nil, errors.New("endpoint address not permitted")
			}
		}
		var last error
		for _, ip := range ips {
			c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	return &http.Client{Transport: tr, Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ValidAuthKey prevents overriding transport-controlled headers or injecting
// malformed header/query syntax via mobile runtime settings.
func ValidAuthKey(method, key string) bool {
	if key == "" || len(key) > 128 {
		return false
	}
	if method == "custom_header" && !httpguts.ValidHeaderFieldName(key) {
		return false
	}
	if method != "custom_header" && strings.ContainsAny(key, "\r\n\x00") {
		return false
	}
	if method == "custom_header" {
		switch strings.ToLower(key) {
		case "host", "content-length", "transfer-encoding", "connection", "proxy-authorization", "proxy-authenticate", "trailer", "upgrade", "te":
			return false
		}
	}
	return true
}

type wireAuthTransport struct {
	base               http.RoundTripper
	method, key, value string
	headers            map[string]string
}

func (t *wireAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header = req.Header.Clone()
	if r.URL.Query().Get("key") == "unused" {
		q := r.URL.Query()
		q.Del("key")
		r.URL.RawQuery = q.Encode()
	}
	r.Header.Del("Authorization")
	r.Header.Del("X-Api-Key")
	r.Header.Del("X-Goog-Api-Key")
	q := r.URL.Query()

	switch t.method {
	case "bearer_token", "oauth":
		r.Header.Set("Authorization", "Bearer "+t.value)
	case "custom_header":
		r.Header.Set(t.key, t.value)
	case "query_param":
		q.Set(t.key, t.value)
	}
	r.URL.RawQuery = q.Encode()
	for k, v := range t.headers {
		r.Header.Set(k, v)
	}
	return t.base.RoundTrip(r)
}
func WithWireAuth(client *http.Client, method, key, value string) *http.Client {
	if method == "" || method == "platform_default" {
		return client
	}
	clone := *client
	clone.Transport = &wireAuthTransport{base: client.Transport, method: method, key: key, value: value}
	return &clone
}

// ProviderHTTPClient routes a generation request through the same guarded
// transport in both runtime sources. Explicit proxies require operator opt-in:
// an external proxy controls destination resolution, not our pinned dialer.
func ProviderHTTPClient(s State, allowLocal, allowProxy bool) (*http.Client, error) {
	client := SafeHTTPClient(allowLocal)
	if s.Proxy != nil {
		if !allowProxy {
			field := "provider.config.httpProxy"
			if strings.HasPrefix(s.Proxy.Scheme, "socks") {
				field = "provider.config.socksProxy"
			}
			return nil, &ConfigurationError{"provider_proxy_requires_operator_opt_in", field}
		}
		client.Transport.(*http.Transport).Proxy = http.ProxyURL(s.Proxy)
	}
	client = WithWireAuth(client, s.WireAuthMethod, s.WireAuthKey, s.WireAuthValue)
	client.Transport = &providerRouteTransport{base: client.Transport, headers: s.Headers, endpoint: s.Endpoint, platform: s.Provider.Platform, baseQuery: s.BaseQuery}
	return client, nil
}

type providerRouteTransport struct {
	base                          http.RoundTripper
	headers                       map[string]string
	endpoint, platform, baseQuery string
}

func (t *providerRouteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header = req.Header.Clone()
	if t.baseQuery != "" {
		q := r.URL.Query()
		values, err := url.ParseQuery(t.baseQuery)
		if err != nil {
			return nil, errors.New("invalid provider query")
		}
		for k, vs := range values {
			for _, v := range vs {
				q.Add(k, v)
			}
		}
		r.URL.RawQuery = q.Encode()
	}
	if t.endpoint != "" {
		target := t.endpoint
		if t.platform == "gemini" {
			path := r.URL.Path
			if i := strings.LastIndex(path, "/models/"); i >= 0 {
				model, method, ok := strings.Cut(path[i+8:], ":")
				if ok {
					target = strings.ReplaceAll(strings.ReplaceAll(target, "{model}", url.PathEscape(model)), "{method}", url.PathEscape(method))
				}
			}
		}
		u, err := url.Parse(target)
		if err != nil {
			return nil, errors.New("invalid custom endpoint")
		}
		q := u.Query()
		for k, vs := range r.URL.Query() {
			for _, v := range vs {
				q.Add(k, v)
			}
		}
		u.RawQuery = q.Encode()
		r.URL = u
		r.Host = ""
	}
	// Android custom headers override the generated authorization headers.
	if wire, ok := t.base.(*wireAuthTransport); ok {
		copyWire := *wire
		copyWire.headers = t.headers
		return copyWire.RoundTrip(r)
	}
	for k, v := range t.headers {
		r.Header.Set(k, v)
	}
	return t.base.RoundTrip(r)
}

func validProviderHeaderValue(value string) bool { return httpguts.ValidHeaderFieldValue(value) }
