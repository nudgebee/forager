package http

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"nudgebee/forager/pkg/proxy"
)

// readOnlyTypes are datasource types this proxy serves for reads only. Their
// credential lives on this machine and may be an admin token the server
// cannot narrow, so this rule, not the caller, keeps them read-only.
var readOnlyTypes = map[string]bool{
	"argocd":   true,
	"rabbitmq": true,
}

// readOnlyMaxResponseBytes keeps a read-only type's reply under what the relay
// transport carries once base64-encoded (about 12 MiB), so an oversized reply
// fails here with a clear error instead of somewhere in transit.
const readOnlyMaxResponseBytes int64 = 8 << 20

func isReadOnlyType(dsType string) bool {
	return readOnlyTypes[strings.ToLower(dsType)]
}

// argocdRefusedQueryKeys are query parameters that turn an Argo CD GET into
// something other than a bounded read: refresh starts a reconcile, follow
// streams logs until the client goes away.
var argocdRefusedQueryKeys = map[string]bool{
	"refresh": true,
	"follow":  true,
}

// checkReadOnlyRequest refuses anything but a bounded read for a read-only
// type. Path and query are checked decoded, because the request URL is
// forwarded as sent and the upstream decodes it: a raw substring match would
// miss %73tream or %72efresh.
func checkReadOnlyRequest(dsType, action, method, reqURL string) error {
	dsType = strings.ToLower(dsType)
	if action == ActionVMServiceMap {
		return refuse(dsType, "action %s is not available", action)
	}
	m := strings.ToUpper(method)
	if m == "" {
		m = http.MethodGet
	}
	if m != http.MethodGet && m != http.MethodHead {
		return refuse(dsType, "method %s is not allowed, only GET and HEAD", m)
	}
	if dsType != "argocd" {
		return nil
	}

	ref, err := url.Parse(reqURL)
	if err != nil {
		return refuse(dsType, "request url does not parse")
	}
	for _, seg := range strings.Split(ref.Path, "/") {
		if strings.EqualFold(seg, "stream") {
			return refuse(dsType, "stream endpoints are not allowed")
		}
	}
	query, err := url.ParseQuery(ref.RawQuery)
	if err != nil {
		return refuse(dsType, "query string does not parse")
	}
	for key := range query {
		if argocdRefusedQueryKeys[strings.ToLower(key)] {
			return refuse(dsType, "query parameter %q is not allowed", key)
		}
	}
	return nil
}

func refuse(dsType, format string, args ...any) error {
	return fmt.Errorf("%w: %s is read-only through forager: %s", proxy.ErrRequestRefused, dsType, fmt.Sprintf(format, args...))
}

// readOnlyTypeHealthCheck proves the configured credential works. Each check
// needs a 2xx, so a wrong password or token reads unhealthy rather than
// reachable.
func (p *Proxy) readOnlyTypeHealthCheck(ctx context.Context, client *http.Client, dsType, authType string, creds map[string]string) error {
	switch strings.ToLower(dsType) {
	case "rabbitmq":
		return p.runProbe(ctx, client, &probeSpec{Path: "/api/whoami", Method: http.MethodGet}, authType, creds)
	case "argocd":
		return p.argocdHealthCheck(ctx, client, authType, creds)
	}
	return fmt.Errorf("no health check for datasource type %q", dsType)
}

// argocdHealthCheck asks Argo CD who the token belongs to. userinfo needs no
// RBAC permission, so a read-only token passes; it answers 200 with
// loggedIn:false for a token it does not accept, so the body is checked too.
func (p *Proxy) argocdHealthCheck(ctx context.Context, client *http.Client, authType string, creds map[string]string) error {
	p.mu.RLock()
	base := p.baseParsed
	p.mu.RUnlock()

	target, err := p.resolveTargetURL(base, "/api/v1/session/userinfo")
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	p.injectAuthWith(req, authType, creds)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("health check failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &ProbeError{
			Status:         resp.StatusCode,
			BadCredentials: resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden,
		}
	}
	var info struct {
		LoggedIn bool `json:"loggedIn"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info); err != nil {
		return fmt.Errorf("health check: argocd userinfo did not return JSON: %w", err)
	}
	if !info.LoggedIn {
		return &ProbeError{Status: resp.StatusCode, BadCredentials: true}
	}
	return nil
}
