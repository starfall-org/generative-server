package execution

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func mobileStateForTest(t *testing.T, raw string) State {
	t.Helper()
	var p MobileProvider
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	s, err := ResolveMobileProvider(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMobileProviderProxyAndHeaders(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "provider.example" || r.URL.Path != "/generate" ||
			r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" ||
			r.Header.Get("X-Provider") != "custom-header" ||
			r.URL.Query().Get("tenant") != "example" {
			t.Error("proxy request did not preserve selected endpoint, headers or credentials")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()
	state := mobileStateForTest(t, `{"type":"openai","modelId":"m","baseUrl":"https://provider.example/v1","config":{"headers":{"X-Provider":"custom-header"},"httpProxy":{"url":"`+proxy.URL+`","username":"user","password":"pass"}}}`)
	var ce *ConfigurationError
	if _, err := ProviderHTTPClient(state, true, false); !errors.As(err, &ce) || ce.Field != "provider.config.httpProxy" {
		t.Fatalf("proxy must require explicit opt-in: %v", err)
	}
	client, err := ProviderHTTPClient(state, true, true)
	if err != nil {
		t.Fatal(err)
	}
	// HTTP to the test proxy only; the target is never dialed directly.
	resp, err := client.Get("http://provider.example/generate?tenant=example")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("proxy status %d", resp.StatusCode)
	}
	socks := mobileStateForTest(t, `{"type":"openai","modelId":"m","config":{"socksProxy":{"host":"localhost","port":"1080","username":"user","password":"pass"}}}`)
	if socks.Proxy.Scheme != "socks5" || socks.Proxy.Host != "localhost:1080" {
		t.Fatal("SOCKS5 config not resolved")
	}
	if _, err := ProviderHTTPClient(socks, true, false); !errors.As(err, &ce) || ce.Field != "provider.config.socksProxy" {
		t.Fatalf("SOCKS5 proxy must require explicit opt-in: %v", err)
	}
}

func TestMobileProviderConfigurationErrors(t *testing.T) {
	for _, tt := range []struct{ config, model, field string }{
		{`{}`, `{"top_k":2}`, "provider.modelConfig.top_k"},
		{`{}`, `{"enabled_model_tools":["tool"]}`, "provider.modelConfig.enabled_model_tools"},
		{`{"httpProxy":{"host":"localhost","port":"bad"}}`, `{}`, "provider.config.httpProxy"},
		{`{"headers":{"Host":"bad"}}`, `{}`, "provider.config.headers"},
		{`{}`, `{"reasoning_effort":"unknown"}`, "provider.modelConfig.reasoning_effort"},
	} {
		var p MobileProvider
		if err := json.Unmarshal([]byte(`{"type":"openai","modelId":"m","config":`+tt.config+`,"modelConfig":`+tt.model+`}`), &p); err != nil {
			t.Fatal(err)
		}
		_, err := ResolveMobileProvider(p)
		var ce *ConfigurationError
		if !errors.As(err, &ce) || ce.Field != tt.field {
			t.Errorf("expected %s, got %v", tt.field, err)
		}
	}
}
