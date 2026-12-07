package supervisor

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
	"strings"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/render"
)

func newOxiDNSAPIClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{
		Transport: tr,
	}
}

func oxiDNSAPIBaseURL(listen string) (string, error) {
	trimmed := strings.TrimSpace(listen)
	if trimmed == "" {
		return "", errors.New("API_LISTEN is empty")
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid API_LISTEN %q: %w", listen, err)
	}
	if host == "" {
		host = "127.0.0.1"
	} else if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
		if ip.Is6() {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

func doOxiDNSAPIRequest(ctx context.Context, client *http.Client, cfg config.Config, method, endpoint string) (int, string, error) {
	return doOxiDNSAPIJSONRequest(ctx, client, cfg, method, endpoint, nil)
}

func doOxiDNSAPIJSONRequest(ctx context.Context, client *http.Client, cfg config.Config, method, endpoint string, body []byte) (int, string, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return 0, "", err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg.APIUser != "" {
		req.SetBasicAuth(cfg.APIUser, cfg.APIPass)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, strings.TrimSpace(string(raw)), nil
}

type matcherRuntimeStatusPayload struct {
	OK   bool   `json:"ok"`
	Mode string `json:"mode"`
}

func getOxiDNSMatcherMode(ctx context.Context, client *http.Client, cfg config.Config, baseURL, tag string) (string, int, error) {
	endpoint := fmt.Sprintf("%s/api/plugins/%s/status", baseURL, url.PathEscape(tag))
	status, body, err := doOxiDNSAPIRequest(ctx, client, cfg, http.MethodGet, endpoint)
	if err != nil {
		return "", 0, fmt.Errorf("get matcher %s mode: %w", tag, err)
	}
	if status < 200 || status >= 300 {
		return "", status, fmt.Errorf("get matcher %s mode: HTTP %d: %s", tag, status, body)
	}
	var payload matcherRuntimeStatusPayload
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return "", status, fmt.Errorf("parse matcher %s status: %w", tag, err)
	}
	if !payload.OK {
		return "", status, fmt.Errorf("parse matcher %s status: ok=false", tag)
	}
	mode := strings.TrimSpace(payload.Mode)
	if mode == "" {
		return "", status, fmt.Errorf("parse matcher %s status: missing mode", tag)
	}
	return mode, status, nil
}

func setOxiDNSMatcherMode(ctx context.Context, client *http.Client, cfg config.Config, baseURL, tag, mode string) (int, error) {
	endpoint := fmt.Sprintf("%s/api/plugins/%s/mode", baseURL, url.PathEscape(tag))
	rawBody, err := json.Marshal(struct {
		Mode string `json:"mode"`
	}{Mode: mode})
	if err != nil {
		return 0, err
	}
	status, body, err := doOxiDNSAPIJSONRequest(ctx, client, cfg, http.MethodPost, endpoint, rawBody)
	if err != nil {
		return 0, fmt.Errorf("set matcher %s mode=%s: %w", tag, mode, err)
	}
	if status < 200 || status >= 300 {
		return status, fmt.Errorf("set matcher %s mode=%s: HTTP %d: %s", tag, mode, status, body)
	}
	return status, nil
}

func reloadOxiDNSProvider(ctx context.Context, client *http.Client, cfg config.Config, baseURL, tag string) (int, error) {
	endpoint := fmt.Sprintf("%s/api/plugins/%s/reload", baseURL, url.PathEscape(tag))
	status, body, err := doOxiDNSAPIRequest(ctx, client, cfg, http.MethodPost, endpoint)
	if err != nil {
		return 0, fmt.Errorf("reload %s: %w", tag, err)
	}
	if status == http.StatusConflict {
		if !sleepContext(ctx, providerBusyRetryDelay) {
			return status, fmt.Errorf("reload %s: %w", tag, ctx.Err())
		}
		status, body, err = doOxiDNSAPIRequest(ctx, client, cfg, http.MethodPost, endpoint)
		if err != nil {
			return 0, fmt.Errorf("reload %s (retry): %w", tag, err)
		}
	}
	if status < 200 || status >= 300 {
		return status, fmt.Errorf("reload %s: HTTP %d: %s", tag, status, body)
	}
	return status, nil
}

func flushActiveOxiDNSCaches(ctx context.Context, client *http.Client, cfg config.Config, baseURL string) ([]string, error) {
	tags := render.ActiveCacheTags(cfg)
	flushed := make([]string, 0, len(tags))
	var firstErr error
	for _, tag := range tags {
		endpoint := fmt.Sprintf("%s/api/plugins/%s/flush", baseURL, url.PathEscape(tag))
		status, body, err := doOxiDNSAPIRequest(ctx, client, cfg, http.MethodGet, endpoint)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("flush %s: %w", tag, err)
			}
			continue
		}
		if status < 200 || status >= 300 {
			if firstErr == nil {
				firstErr = fmt.Errorf("flush %s: HTTP %d: %s", tag, status, body)
			}
			continue
		}
		flushed = append(flushed, tag)
	}
	return flushed, firstErr
}

func sendControlReq(ctx context.Context, ch chan<- controlReq, rollback bool) error {
	req := controlReq{rollback: rollback, reply: make(chan error, 1)}
	return sendControl(ctx, ch, req)
}

func sendControlReqWithRollback(ctx context.Context, ch chan<- controlReq, rollbackFn func() error) error {
	req := controlReq{rollbackFn: rollbackFn, reply: make(chan error, 1)}
	return sendControl(ctx, ch, req)
}

func sendControl(ctx context.Context, ch chan<- controlReq, req controlReq) error {
	select {
	case ch <- req:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-req.reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
