package http

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"nudgebee/forager/pkg/proxy"
)

func TestCheckReadOnlyRequest(t *testing.T) {
	tests := []struct {
		name    string
		dsType  string
		action  string
		method  string
		url     string
		refused bool
	}{
		{"argocd GET", "argocd", "", "GET", "/api/v1/applications?fields=items.metadata.name&project=x", false},
		{"argocd HEAD", "argocd", "", "HEAD", "/api/v1/applications", false},
		{"empty method is GET", "argocd", "", "", "/api/v1/applications", false},
		{"argocd POST", "argocd", "", "POST", "/api/v1/applications/a/sync", true},
		{"lowercase post", "argocd", "", "post", "/api/v1/applications/a/sync", true},
		{"argocd DELETE", "argocd", "", "DELETE", "/api/v1/applications/a", true},
		{"argocd PATCH", "argocd", "", "PATCH", "/api/v1/applications/a", true},
		{"argocd PUT", "argocd", "", "PUT", "/api/v1/applications/a", true},
		{"stream endpoint", "argocd", "", "GET", "/api/v1/stream/applications", true},
		{"encoded stream endpoint", "argocd", "", "GET", "/api/v1/str%65am/applications", true},
		{"stream in another case", "argocd", "", "GET", "/api/v1/Stream/applications", true},
		{"stream as part of a name", "argocd", "", "GET", "/api/v1/applications/streamer", false},
		{"refresh", "argocd", "", "GET", "/api/v1/applications/a?refresh=hard", true},
		{"encoded refresh", "argocd", "", "GET", "/api/v1/applications/a?%72efresh=hard", true},
		{"refresh in another case", "argocd", "", "GET", "/api/v1/applications/a?Refresh=normal", true},
		{"follow logs", "argocd", "", "GET", "/api/v1/applications/a/logs?follow=true&container=c", true},
		{"logs without follow", "argocd", "", "GET", "/api/v1/applications/a/logs?container=c&tailLines=100", false},
		{"bad query escape", "argocd", "", "GET", "/api/v1/applications?a=%zz", true},
		{"argocd vm_service_map", "argocd", ActionVMServiceMap, "GET", "/", true},
		{"rabbitmq GET", "rabbitmq", "", "GET", "/api/queues/%2F", false},
		{"rabbitmq POST", "rabbitmq", "", "POST", "/api/exchanges/%2F/amq.default/publish", true},
		{"rabbitmq DELETE", "rabbitmq", "", "DELETE", "/api/queues/%2F/q", true},
		{"rabbitmq path rules are argocd only", "rabbitmq", "", "GET", "/api/stream?refresh=1", false},
		{"rabbitmq vm_service_map", "rabbitmq", ActionVMServiceMap, "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkReadOnlyRequest(tt.dsType, tt.action, tt.method, tt.url)
			if tt.refused {
				if !errors.Is(err, proxy.ErrRequestRefused) {
					t.Fatalf("expected ErrRequestRefused, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected allowed, got %v", err)
			}
		})
	}
}

func newTypedProxy(t *testing.T, srv *httptest.Server, dsType string, extra map[string]any, creds map[string]string) *Proxy {
	t.Helper()
	cfg := map[string]any{"base_url": srv.URL, "datasource_type": dsType}
	for k, v := range extra {
		cfg[k] = v
	}
	p := New(testLogger())
	if err := p.Configure(cfg, creds); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	return p
}

func TestProxy_ReadOnlyTypeRefusalSendsNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	p := newTypedProxy(t, srv, "argocd", nil, nil)

	for _, req := range []*proxy.ActionRequest{
		{Method: "POST", URL: "/api/v1/applications/a/sync"},
		{Method: "GET", URL: "/api/v1/applications/a?%72efresh=hard"},
		{Method: "GET", URL: "/api/v1/stream/applications"},
	} {
		if _, err := p.HandleRequest(context.Background(), req); !errors.Is(err, proxy.ErrRequestRefused) {
			t.Fatalf("%s %s: expected ErrRequestRefused, got %v", req.Method, req.URL, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("refused requests reached the upstream %d times", n)
	}

	if _, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Method: "GET", URL: "/api/v1/applications"}); err != nil {
		t.Fatalf("GET: %v", err)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("expected the GET to reach the upstream once, got %d", n)
	}
}

func TestProxy_ReadOnlyTypeProbeIsChecked(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	for name, probe := range map[string]map[string]any{
		"POST probe":    {"path": "/api/v1/applications/a/sync", "method": "POST", "body": "{}"},
		"stream probe":  {"path": "/api/v1/stream/applications"},
		"refresh probe": {"path": "/api/v1/applications/a?refresh=hard"},
	} {
		t.Run(name, func(t *testing.T) {
			p := New(testLogger())
			err := p.Configure(map[string]any{"base_url": srv.URL, "datasource_type": "argocd", "probe": probe}, nil)
			if !errors.Is(err, proxy.ErrRequestRefused) {
				t.Fatalf("expected the probe to be refused at configure, got %v", err)
			}
		})
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a refused probe reached the upstream %d times", n)
	}

	p := newTypedProxy(t, srv, "rabbitmq", map[string]any{"probe": map[string]any{"path": "/api/overview"}}, nil)
	if err := p.HealthCheck(context.Background()); err != nil {
		t.Fatalf("a GET probe on a read-only type must still run: %v", err)
	}
}

func TestProxy_ReadOnlyTypeSendsUppercaseMethod(t *testing.T) {
	var gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		w.WriteHeader(200)
	}))
	defer srv.Close()
	p := newTypedProxy(t, srv, "argocd", nil, nil)
	if _, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Method: "get", URL: "/api/v1/applications"}); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodGet {
		t.Fatalf("upstream got method %q, want GET", gotMethod)
	}
}

func TestProxy_GenericHTTPKeepsWrites(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	p := newTypedProxy(t, srv, "http", nil, nil)
	if _, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Method: "POST", URL: "/x?refresh=1"}); err != nil {
		t.Fatalf("a plain http datasource must keep its methods: %v", err)
	}
}

func TestProxy_ReadOnlyTypeRedirectIsChecked(t *testing.T) {
	var streamHit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/stream/") {
			streamHit.Store(true)
			w.WriteHeader(200)
			return
		}
		http.Redirect(w, r, "/api/v1/stream/applications", http.StatusFound)
	}))
	defer srv.Close()
	p := newTypedProxy(t, srv, "argocd", map[string]any{"follow_redirects": true}, nil)

	_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Method: "GET", URL: "/api/v1/applications"})
	if !errors.Is(err, proxy.ErrRequestRefused) {
		t.Fatalf("expected the redirect to be refused, got %v", err)
	}
	if streamHit.Load() {
		t.Fatal("the redirect reached a stream endpoint")
	}
}

func TestProxy_ReadOnlyTypeResponseLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, readOnlyMaxResponseBytes+1))
	}))
	defer srv.Close()

	for name, extra := range map[string]map[string]any{
		"default":                       nil,
		"configured above":              {"max_response_bytes": 100 << 20},
		"configured above, pushed JSON": {"max_response_bytes": float64(100 << 20)},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTypedProxy(t, srv, "rabbitmq", extra, nil)
			if p.maxRespBytes != readOnlyMaxResponseBytes {
				t.Fatalf("maxRespBytes = %d, want %d", p.maxRespBytes, readOnlyMaxResponseBytes)
			}
			_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{URL: "/api/queues"})
			if !errors.Is(err, proxy.ErrResponseTooLarge) {
				t.Fatalf("expected ErrResponseTooLarge, got %v", err)
			}
		})
	}

	p := newTypedProxy(t, srv, "rabbitmq", map[string]any{"max_response_bytes": 1000}, nil)
	if p.maxRespBytes != 1000 {
		t.Fatalf("a smaller configured limit must stay: got %d", p.maxRespBytes)
	}
}

func TestProxy_RabbitMQHealth(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		wantErr bool
		badCred bool
	}{
		{"whoami 200", 200, false, false},
		{"wrong password", 401, true, true},
		{"server error", 503, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotPath, gotUser string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				gotUser, _, _ = r.BasicAuth()
				w.WriteHeader(tt.status)
			}))
			defer srv.Close()
			p := newTypedProxy(t, srv, "rabbitmq", map[string]any{"auth_type": "basic"}, map[string]string{"username": "monitor", "password": "pw"})

			err := p.HealthCheck(context.Background())
			if (err != nil) != tt.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tt.wantErr)
			}
			if gotPath != "/api/whoami" || gotUser != "monitor" {
				t.Fatalf("health check sent path=%q user=%q", gotPath, gotUser)
			}
			var pe *ProbeError
			if tt.badCred && (!errors.As(err, &pe) || !pe.BadCredentials) {
				t.Fatalf("expected a bad-credentials ProbeError, got %v", err)
			}
		})
	}
}

func TestProxy_ArgoCDHealth(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		wantErr bool
	}{
		{"logged in", 200, `{"loggedIn":true,"username":"nudgebee","iss":"argocd"}`, false},
		{"token not accepted", 200, `{"loggedIn":false}`, true},
		{"unauthorized", 401, `{"error":"invalid session"}`, true},
		{"not json", 200, `<html>login</html>`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotPath, gotAuth string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				gotAuth = r.Header.Get("Authorization")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			p := newTypedProxy(t, srv, "argocd", map[string]any{"auth_type": "bearer"}, map[string]string{"bearer_token": "tok"})

			err := p.HealthCheck(context.Background())
			if (err != nil) != tt.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tt.wantErr)
			}
			if gotPath != "/api/v1/session/userinfo" || gotAuth != "Bearer tok" {
				t.Fatalf("health check sent path=%q auth=%q", gotPath, gotAuth)
			}
		})
	}
}
