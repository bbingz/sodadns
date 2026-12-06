package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/render"
)

const (
	ruleDownloadTimeout  = 60 * time.Second
	ruleValidateTimeout  = 30 * time.Second
	socks5DialTimeout    = 30 * time.Second
	maxRuleRedirects     = 10
	maxDatRuleBytes      = 64 << 20
	maxChecksumBodyBytes = 64 << 10
)

type ruleDownloadTarget struct {
	name         string
	url          string
	providerTags []string
}

type ruleUpdater struct {
	cfg           config.Config
	logOut        io.Writer
	apiMu         *sync.Mutex
	reloadTimeout time.Duration
	httpClient    *http.Client
	apiClient     *http.Client
	restartOxiCh  chan<- controlReq
	sigTrigger    <-chan os.Signal
	manualTrigger <-chan struct{}
	status        *statusStore
	now           func() time.Time
}

func newRuleUpdater(
	cfg config.Config,
	logOut io.Writer,
	apiMu *sync.Mutex,
	reloadTimeout time.Duration,
	restartOxiCh chan<- controlReq,
	sigTrigger <-chan os.Signal,
	manualTrigger <-chan struct{},
) *ruleUpdater {
	if apiMu == nil {
		apiMu = &sync.Mutex{}
	}
	if reloadTimeout <= 0 {
		reloadTimeout = defaultReloadTimeout
	}
	return &ruleUpdater{
		cfg:           cfg,
		logOut:        logOut,
		apiMu:         apiMu,
		reloadTimeout: reloadTimeout,
		httpClient:    newRuleDownloadHTTPClient(cfg),
		apiClient:     newOxiDNSAPIClient(),
		restartOxiCh:  restartOxiCh,
		sigTrigger:    sigTrigger,
		manualTrigger: manualTrigger,
		now:           time.Now,
	}
}

func (u *ruleUpdater) targets() []ruleDownloadTarget {
	return []ruleDownloadTarget{
		{
			name:         "geoip.dat",
			url:          u.cfg.GeoIPURL,
			providerTags: []string{"geoip_cn"},
		},
		{
			name:         "geosite.dat",
			url:          u.cfg.GeoSiteURL,
			providerTags: []string{"geosite_cn", "geosite_nocn"},
		},
	}
}

func (u *ruleUpdater) run(ctx context.Context) {
	if tr, ok := u.httpClient.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	if tr, ok := u.apiClient.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}

	loc := time.Local
	if tz := strings.TrimSpace(u.cfg.TZ); tz != "" {
		if loaded, err := time.LoadLocation(tz); err == nil {
			loc = loaded
		}
	}

	var (
		timer   *time.Timer
		timerCh <-chan time.Time
	)
	armTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		now := u.now().In(loc)
		next, ok := u.cfg.Update.NextRun(now)
		if !ok {
			timerCh = nil
			return
		}
		delay := next.Sub(now)
		if delay < time.Millisecond {
			delay = time.Millisecond
		}
		if timer == nil {
			timer = time.NewTimer(delay)
		} else {
			timer.Reset(delay)
		}
		timerCh = timer.C
	}
	armTimer()
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	manualCh := u.manualTrigger
	for {
		select {
		case <-ctx.Done():
			return
		case <-timerCh:
			u.runOnce(ctx)
			armTimer()
		case <-u.sigTrigger:
			u.runOnce(ctx)
		case _, ok := <-manualCh:
			if !ok {
				manualCh = nil
				continue
			}
			u.runOnce(ctx)
		}
	}
}

func (u *ruleUpdater) runOnce(ctx context.Context) {
	var (
		reloadedTags []string
		errs         []string
	)
	for _, target := range u.targets() {
		if ctx.Err() != nil {
			return
		}
		if strings.TrimSpace(target.url) == "" {
			continue
		}
		promoted, err := u.updateTarget(ctx, target)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			redactedErr := config.RedactSecretsInText(err.Error())
			errs = append(errs, fmt.Sprintf("%s: %s", target.name, redactedErr))
			u.logf("warning: update %s from %s failed (keeping existing rules): %s",
				target.name,
				config.RedactUpstreamValue(target.url),
				redactedErr,
			)
			continue
		}
		if promoted {
			reloadedTags = append(reloadedTags, target.providerTags...)
		}
	}

	if ctx.Err() != nil {
		return
	}
	if len(reloadedTags) > 0 {
		if err := u.applyUpdatedRules(ctx, reloadedTags); err != nil {
			if ctx.Err() != nil {
				return
			}
			errs = append(errs, config.RedactSecretsInText(err.Error()))
		}
	}
	_ = u.status.RecordRuleUpdate(u.now().UTC(), strings.Join(errs, "; "))
}

func (u *ruleUpdater) updateTarget(ctx context.Context, target ruleDownloadTarget) (bool, error) {
	tmpDir, err := os.MkdirTemp("", "sodadns-ruleupdate-*")
	if err != nil {
		return false, fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	stagedPath := filepath.Join(tmpDir, target.name)
	dlCtx, dlCancel := context.WithTimeout(ctx, ruleDownloadTimeout)
	defer dlCancel()

	actualHex, err := u.downloadFileToPath(dlCtx, target.url, stagedPath, maxDatRuleBytes)
	if err != nil {
		return false, err
	}

	if err := u.verifyOptionalChecksum(dlCtx, target, actualHex); err != nil {
		return false, err
	}

	valCtx, valCancel := context.WithTimeout(ctx, ruleValidateTimeout)
	defer valCancel()

	promoted, err := render.ValidateAndPromoteDatRule(valCtx, u.cfg, target.name, stagedPath)
	if err != nil {
		return false, err
	}
	if promoted {
		u.logf("updated %s (sha256=%s)", target.name, actualHex)
	}
	return promoted, nil
}

func (u *ruleUpdater) downloadFileToPath(ctx context.Context, rawURL, dstPath string, maxBytes int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", errors.New(config.RedactSecretsInText(err.Error()))
	}
	resp, err := u.httpClient.Do(req)
	if err != nil {
		return "", errors.New(config.RedactSecretsInText(err.Error()))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", fmt.Errorf("create staged file: %w", err)
	}
	hasher := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, hasher), io.LimitReader(resp.Body, maxBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return "", fmt.Errorf("read response body: %w", copyErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close staged file: %w", closeErr)
	}
	if n == 0 {
		return "", errors.New("empty response body")
	}
	if n > maxBytes {
		return "", fmt.Errorf("response exceeds %d byte limit", maxBytes)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func (u *ruleUpdater) verifyOptionalChecksum(ctx context.Context, target ruleDownloadTarget, actualHex string) error {
	checksumURL, err := deriveChecksumURL(target.url)
	if err != nil {
		u.logf("note: %s checksum URL invalid; proceeding with export-dat verification", target.name)
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		u.logf("note: %s checksum request skipped; proceeding with export-dat verification", target.name)
		return nil
	}
	resp, err := u.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		u.logf("note: %s checksum unavailable (%s); proceeding with export-dat verification",
			target.name, config.RedactSecretsInText(err.Error()))
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		u.logf("note: %s checksum unavailable (HTTP %d); proceeding with export-dat verification", target.name, resp.StatusCode)
		return nil
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumBodyBytes+1))
	if err != nil {
		u.logf("note: %s checksum read failed (%v); proceeding with export-dat verification", target.name, err)
		return nil
	}
	if int64(len(raw)) > maxChecksumBodyBytes {
		u.logf("note: %s checksum body oversized; proceeding with export-dat verification", target.name)
		return nil
	}

	expectedHex, ok := parseSHA256Checksum(string(raw), target.name)
	if !ok {
		u.logf("note: %s checksum response contained no valid sha256 entry; proceeding with export-dat verification", target.name)
		return nil
	}
	if !strings.EqualFold(expectedHex, actualHex) {
		return fmt.Errorf("sha256 mismatch: got %s, want %s", actualHex, expectedHex)
	}
	return nil
}

func (u *ruleUpdater) applyUpdatedRules(ctx context.Context, reloadedTags []string) error {
	u.apiMu.Lock()
	defer u.apiMu.Unlock()

	if !u.cfg.APIEnable {
		if u.restartOxiCh == nil {
			return nil
		}
		if err := sendControlReq(ctx, u.restartOxiCh, false); err != nil {
			if ctx.Err() == nil {
				u.logf("warning: failed to restart oxidns after rule update: %v", err)
			}
			return fmt.Errorf("restart oxidns: %w", err)
		}
		u.logf("updated rules and restarted oxidns (%s)", strings.Join(reloadedTags, ", "))
		return nil
	}

	reloadCtx, cancel := context.WithTimeout(ctx, u.reloadTimeout)
	defer cancel()

	baseURL, err := oxiDNSAPIBaseURL(u.cfg.APIListen)
	if err != nil {
		u.logf("warning: provider reload skipped (%v)", err)
		return fmt.Errorf("api url: %w", err)
	}

	var (
		succeeded []string
		errs      []string
	)
	for _, tag := range reloadedTags {
		if _, err := reloadOxiDNSProvider(reloadCtx, u.apiClient, u.cfg, baseURL, tag); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			u.logf("warning: reload provider %s failed: %v", tag, err)
			errs = append(errs, fmt.Sprintf("reload provider %s: %v", tag, err))
			continue
		}
		succeeded = append(succeeded, tag)
	}
	if len(succeeded) == 0 {
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}

	flushed, err := flushActiveOxiDNSCaches(reloadCtx, u.apiClient, u.cfg, baseURL)
	if err != nil {
		if ctx.Err() == nil {
			u.logf("reloaded providers (%s) (cache flush failed: %v)", strings.Join(succeeded, ", "), err)
		}
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}
	u.logf("reloaded providers (%s) and flushed caches (%s)", strings.Join(succeeded, ", "), strings.Join(flushed, ", "))
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (u *ruleUpdater) logf(format string, args ...any) {
	if u.logOut == nil {
		return
	}
	fmt.Fprintf(u.logOut, "[rules] "+format+"\n", args...)
}

func deriveChecksumURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	u.Path += ".sha256sum"
	if u.RawPath != "" {
		u.RawPath += ".sha256sum"
	}
	return u.String(), nil
}

func parseSHA256Checksum(body, ruleName string) (string, bool) {
	var lines []string
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, trimmed)
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && isHex64(fields[0]) {
			name := strings.TrimPrefix(fields[1], "*")
			name = strings.ReplaceAll(name, "\\", "/")
			if path.Base(name) == ruleName {
				return strings.ToLower(fields[0]), true
			}
		}
	}
	if len(lines) == 1 {
		fields := strings.Fields(lines[0])
		if len(fields) == 1 && isHex64(fields[0]) {
			return strings.ToLower(fields[0]), true
		}
	}
	return "", false
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}

func newRuleDownloadHTTPClient(cfg config.Config) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.SOCKS5 != "" {
		proxyRaw := cfg.SOCKS5
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS5Context(ctx, proxyRaw, network, addr)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   ruleDownloadTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRuleRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRuleRedirects)
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("redirect to disallowed scheme %q", req.URL.Scheme)
			}
			return nil
		},
	}
}

func parseSOCKS5DialConfig(raw string) (proxyAddr, user, pass string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", errors.New("socks5 proxy address is empty")
	}
	proxyAddr = s
	if at := strings.LastIndex(s, "@"); at >= 0 {
		userInfo := s[:at]
		proxyAddr = s[at+1:]
		colon := strings.Index(userInfo, ":")
		if colon <= 0 || colon == len(userInfo)-1 {
			return "", "", "", errors.New("socks5 credentials must be non-empty user:pass")
		}
		user = userInfo[:colon]
		pass = userInfo[colon+1:]
		if len(user) > 255 || len(pass) > 255 {
			return "", "", "", errors.New("socks5 username/password exceeds 255 bytes")
		}
	}
	if _, _, splitErr := net.SplitHostPort(proxyAddr); splitErr != nil {
		return "", "", "", errors.New("socks5 proxy must be host:port")
	}
	return proxyAddr, user, pass, nil
}

func dialSOCKS5Context(ctx context.Context, rawProxy, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("socks5 unsupported network %q", network)
	}
	proxyAddr, user, pass, err := parseSOCKS5DialConfig(rawProxy)
	if err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("socks5 invalid target address: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks5 invalid target port %q", portStr)
	}

	dialer := &net.Dialer{
		Timeout:   socks5DialTimeout,
		KeepAlive: 30 * time.Second,
	}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", proxyAddr, err)
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(socks5DialTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	fail := func(err error) (net.Conn, error) {
		stopCancel()
		_ = conn.Close()
		return nil, err
	}

	var greeting []byte
	if user != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fail(fmt.Errorf("socks5 greeting write: %w", err))
	}

	methodReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodReply); err != nil {
		return fail(fmt.Errorf("socks5 greeting read: %w", err))
	}
	if methodReply[0] != 0x05 {
		return fail(fmt.Errorf("socks5 unexpected version 0x%02x", methodReply[0]))
	}

	switch methodReply[1] {
	case 0x00:
	case 0x02:
		if user == "" {
			return fail(errors.New("socks5 proxy requires authentication"))
		}
		authReq := make([]byte, 0, 3+len(user)+len(pass))
		authReq = append(authReq, 0x01, byte(len(user)))
		authReq = append(authReq, user...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, pass...)
		if _, err := conn.Write(authReq); err != nil {
			return fail(fmt.Errorf("socks5 auth write: %w", err))
		}
		authReply := make([]byte, 2)
		if _, err := io.ReadFull(conn, authReply); err != nil {
			return fail(fmt.Errorf("socks5 auth read: %w", err))
		}
		if authReply[0] != 0x01 || authReply[1] != 0x00 {
			return fail(errors.New("socks5 authentication failed"))
		}
	case 0xFF:
		return fail(errors.New("socks5 proxy rejected all authentication methods"))
	default:
		return fail(fmt.Errorf("socks5 unsupported auth method 0x%02x", methodReply[1]))
	}

	connectReq := make([]byte, 0, 7+len(host))
	connectReq = append(connectReq, 0x05, 0x01, 0x00)
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			connectReq = append(connectReq, 0x01)
			connectReq = append(connectReq, a4[:]...)
		} else {
			a16 := ip.As16()
			connectReq = append(connectReq, 0x04)
			connectReq = append(connectReq, a16[:]...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fail(errors.New("socks5 target domain length out of range"))
		}
		connectReq = append(connectReq, 0x03, byte(len(host)))
		connectReq = append(connectReq, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	connectReq = append(connectReq, portBuf[:]...)

	if _, err := conn.Write(connectReq); err != nil {
		return fail(fmt.Errorf("socks5 connect write: %w", err))
	}

	replyHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, replyHdr); err != nil {
		return fail(fmt.Errorf("socks5 connect reply read: %w", err))
	}
	if replyHdr[0] != 0x05 {
		return fail(fmt.Errorf("socks5 invalid connect reply version 0x%02x", replyHdr[0]))
	}
	if replyHdr[1] != 0x00 {
		return fail(fmt.Errorf("socks5 connect failed: reply code 0x%02x", replyHdr[1]))
	}

	var drainLen int
	switch replyHdr[3] {
	case 0x01:
		drainLen = 4 + 2
	case 0x04:
		drainLen = 16 + 2
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return fail(fmt.Errorf("socks5 connect reply domain len: %w", err))
		}
		drainLen = int(lenBuf[0]) + 2
	default:
		return fail(fmt.Errorf("socks5 invalid reply address type 0x%02x", replyHdr[3]))
	}
	if _, err := io.ReadFull(conn, make([]byte, drainLen)); err != nil {
		return fail(fmt.Errorf("socks5 connect reply addr read: %w", err))
	}

	if !stopCancel() {
		_ = conn.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
