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
	"sync/atomic"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/render"
)

const (
	ruleDownloadTimeout  = 60 * time.Second
	ruleChecksumTimeout  = 15 * time.Second
	ruleValidateTimeout  = 30 * time.Second
	socks5DialTimeout    = 15 * time.Second
	maxRuleRedirects     = 10
	maxDatRuleBytes      = 64 << 20
	maxChecksumBodyBytes = 64 << 10
)

var errRedirectPolicy = errors.New("redirect policy violation")

type retryableTransferError struct {
	err error
}

func (e retryableTransferError) Error() string {
	return e.err.Error()
}

func (e retryableTransferError) Unwrap() error {
	return e.err
}

func isRetryableTransferError(err error) bool {
	var re retryableTransferError
	return errors.As(err, &re)
}

var defaultRuleRetryDelays = []time.Duration{
	15 * time.Minute,
	60 * time.Minute,
}

type ruleDownloadTarget struct {
	name         string
	url          string
	providerTags []string
}

type stagedRuleCandidate struct {
	target     ruleDownloadTarget
	stagedPath string
	actualHex  string
}

type promotedRuleItem struct {
	target   ruleDownloadTarget
	backedUp bool
}

type ruleUpdater struct {
	cfg                config.Config
	logOut             io.Writer
	apiMu              *sync.Mutex
	rulesGen           *atomic.Uint64
	reloadTimeout      time.Duration
	downloadTimeout    time.Duration
	checksumTimeout    time.Duration
	httpClient         *http.Client
	fallbackHTTPClient *http.Client
	apiClient          *http.Client
	restartOxiCh       chan<- controlReq
	sigTrigger         <-chan os.Signal
	manualTrigger      <-chan struct{}
	status             *statusStore
	preferBackup       func() bool
	now                func() time.Time
	jitterOffset       time.Duration
	retryDelays        []time.Duration
	pendingReload      map[string][]string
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
	hostname, _ := os.Hostname()
	var fallbackHTTPClient *http.Client
	if fb := cfg.EffectiveSOCKS5Fallback(); fb != "" {
		fallbackHTTPClient = newRuleDownloadHTTPClientForProxy(fb, ruleDownloadTimeout, socks5DialTimeout)
	}
	return &ruleUpdater{
		cfg:                cfg,
		logOut:             logOut,
		apiMu:              apiMu,
		rulesGen:           new(atomic.Uint64),
		reloadTimeout:      reloadTimeout,
		downloadTimeout:    ruleDownloadTimeout,
		checksumTimeout:    ruleChecksumTimeout,
		httpClient:         newRuleDownloadHTTPClient(cfg),
		fallbackHTTPClient: fallbackHTTPClient,
		apiClient:          newOxiDNSAPIClient(),
		restartOxiCh:       restartOxiCh,
		sigTrigger:         sigTrigger,
		manualTrigger:      manualTrigger,
		now:                time.Now,
		jitterOffset:       config.DeterministicJitter(hostname, cfg.UpdateJitter),
		retryDelays:        append([]time.Duration(nil), defaultRuleRetryDelays...),
		pendingReload:      make(map[string][]string),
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
	if u.fallbackHTTPClient != nil {
		if tr, ok := u.fallbackHTTPClient.Transport.(*http.Transport); ok {
			defer tr.CloseIdleConnections()
		}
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
		timer        *time.Timer
		timerCh      <-chan time.Time
		retryAttempt int
	)
	armTimer := func(afterFailure bool) {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		now := u.now().In(loc)
		next, ok := u.cfg.Update.NextRunWithOffset(now, u.jitterOffset)
		if !ok {
			timerCh = nil
			retryAttempt = 0
			return
		}
		delay := next.Sub(now)
		if afterFailure && retryAttempt < len(u.retryDelays) {
			retryDelay := u.retryDelays[retryAttempt]
			retryAttempt++
			if retryDelay > 0 && retryDelay < delay {
				delay = retryDelay
				u.logf("scheduling rule update retry %d/%d in %s", retryAttempt, len(u.retryDelays), delay)
			} else {
				retryAttempt = 0
			}
		} else {
			retryAttempt = 0
		}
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
	armTimer(false)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	sigCh := u.sigTrigger
	manualCh := u.manualTrigger
	for {
		select {
		case <-ctx.Done():
			return
		case <-timerCh:
			hadErr := u.runOnce(ctx)
			if ctx.Err() != nil {
				return
			}
			armTimer(hadErr)
		case _, ok := <-sigCh:
			if !ok {
				sigCh = nil
				continue
			}
			retryAttempt = 0
			hadErr := u.runOnce(ctx)
			if ctx.Err() != nil {
				return
			}
			armTimer(hadErr)
		case _, ok := <-manualCh:
			if !ok {
				manualCh = nil
				continue
			}
			retryAttempt = 0
			hadErr := u.runOnce(ctx)
			if ctx.Err() != nil {
				return
			}
			armTimer(hadErr)
		}
	}
}

func (u *ruleUpdater) runOnce(ctx context.Context) bool {
	var (
		stagedBatch []stagedRuleCandidate
		cleanupDirs []string
		errs        []string
	)
	defer func() {
		for _, dir := range cleanupDirs {
			_ = os.RemoveAll(dir)
		}
	}()

	proxyState := &ruleProxyState{
		preferBackup: u.preferBackup != nil && u.preferBackup(),
	}
	for _, target := range u.targets() {
		if ctx.Err() != nil {
			return true
		}
		if strings.TrimSpace(target.url) == "" {
			continue
		}
		cand, tmpDir, changed, err := u.stageTarget(ctx, target, proxyState)
		if tmpDir != "" {
			cleanupDirs = append(cleanupDirs, tmpDir)
		}
		if err != nil {
			if ctx.Err() != nil {
				return true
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
		if changed {
			stagedBatch = append(stagedBatch, cand)
		}
	}

	if ctx.Err() != nil {
		return true
	}

	applyErrs := u.promoteAndApplyLocked(ctx, stagedBatch)
	if ctx.Err() != nil {
		return true
	}
	errs = append(errs, applyErrs...)

	_ = u.status.RecordRuleUpdate(u.now().UTC(), strings.Join(errs, "; "))
	return len(errs) > 0
}

func (u *ruleUpdater) createStagingDir() (string, error) {
	if u.cfg.Paths.RunDir != "" && os.MkdirAll(u.cfg.Paths.RunDir, 0o755) == nil {
		return os.MkdirTemp(u.cfg.Paths.RunDir, ".tmp-ruleupdate-*")
	}
	return os.MkdirTemp("", "sodadns-ruleupdate-*")
}

func (u *ruleUpdater) effectiveDownloadTimeout() time.Duration {
	if u.downloadTimeout > 0 {
		return u.downloadTimeout
	}
	return ruleDownloadTimeout
}

func (u *ruleUpdater) effectiveChecksumTimeout() time.Duration {
	if u.checksumTimeout > 0 {
		return u.checksumTimeout
	}
	return ruleChecksumTimeout
}

type ruleProxyState struct {
	preferBackup  bool
	primaryFailed bool
	backupFailed  bool
}

func (u *ruleUpdater) stageTarget(ctx context.Context, target ruleDownloadTarget, proxyState *ruleProxyState) (stagedRuleCandidate, string, bool, error) {
	tmpDir, err := u.createStagingDir()
	if err != nil {
		return stagedRuleCandidate{}, "", false, fmt.Errorf("create staging dir: %w", err)
	}

	stagedPath := filepath.Join(tmpDir, target.name)
	actualHex, err := u.downloadFileWithFallback(ctx, target.name, target.url, stagedPath, maxDatRuleBytes, proxyState)
	if err != nil {
		return stagedRuleCandidate{}, tmpDir, false, err
	}

	if err := u.verifyOptionalChecksumWithFallback(ctx, target, actualHex, proxyState); err != nil {
		return stagedRuleCandidate{}, tmpDir, false, err
	}

	valCtx, valCancel := context.WithTimeout(ctx, ruleValidateTimeout)
	defer valCancel()

	changed, err := render.ValidateStagedDatRule(valCtx, u.cfg, target.name, stagedPath)
	if err != nil {
		return stagedRuleCandidate{}, tmpDir, false, err
	}
	if !changed {
		return stagedRuleCandidate{}, tmpDir, false, nil
	}
	return stagedRuleCandidate{
		target:     target,
		stagedPath: stagedPath,
		actualHex:  actualHex,
	}, tmpDir, true, nil
}

func doWithSOCKS5Fallback[T any](
	u *ruleUpdater,
	parentCtx context.Context,
	opDesc string,
	cancelPrefix string,
	state *ruleProxyState,
	attempt func(*http.Client) (T, error),
) (T, error) {
	var zero T
	wrapCancel := func(err error) error {
		if cancelPrefix != "" {
			return fmt.Errorf("%s: %w", cancelPrefix, err)
		}
		return err
	}

	if u.fallbackHTTPClient == nil {
		res, err := attempt(u.httpClient)
		if err != nil {
			if parentCtx.Err() != nil {
				return zero, wrapCancel(parentCtx.Err())
			}
			return zero, errors.New(config.RedactSecretsInText(err.Error()))
		}
		return res, nil
	}

	firstIsBackup := state != nil && state.preferBackup
	firstClient, firstLabel := u.httpClient, "primary"
	secondClient, secondLabel := u.fallbackHTTPClient, "backup"
	if firstIsBackup {
		firstClient, firstLabel = u.fallbackHTTPClient, "backup"
		secondClient, secondLabel = u.httpClient, "primary"
	}

	res, firstErr := attempt(firstClient)
	if firstErr == nil {
		return res, nil
	}
	if parentCtx.Err() != nil {
		return zero, wrapCancel(parentCtx.Err())
	}
	redactedFirst := config.RedactSecretsInText(firstErr.Error())
	if !isRetryableTransferError(firstErr) {
		return zero, errors.New(redactedFirst)
	}

	otherFailed := false
	if state != nil {
		if firstIsBackup {
			state.backupFailed = true
			otherFailed = state.primaryFailed
		} else {
			state.primaryFailed = true
			otherFailed = state.backupFailed
		}
	}
	if otherFailed {
		return zero, fmt.Errorf("%s: %s", firstLabel, redactedFirst)
	}

	if state != nil {
		state.preferBackup = !firstIsBackup
	}
	if firstIsBackup {
		u.logf("warning: backup SOCKS5 failed %s (%s); retrying via primary SOCKS5", opDesc, redactedFirst)
	} else {
		u.logf("warning: primary SOCKS5 failed %s (%s); retrying via SOCKS5_FALLBACK", opDesc, redactedFirst)
	}

	res, secondErr := attempt(secondClient)
	if secondErr == nil {
		return res, nil
	}
	if parentCtx.Err() != nil {
		return zero, wrapCancel(parentCtx.Err())
	}
	if state != nil && isRetryableTransferError(secondErr) {
		if firstIsBackup {
			state.primaryFailed = true
		} else {
			state.backupFailed = true
		}
	}
	return zero, fmt.Errorf("%s: %s; %s: %s", firstLabel, redactedFirst, secondLabel, config.RedactSecretsInText(secondErr.Error()))
}

func (u *ruleUpdater) downloadFileWithFallback(parentCtx context.Context, targetName, rawURL, dstPath string, maxBytes int64, proxyState *ruleProxyState) (string, error) {
	return doWithSOCKS5Fallback(u, parentCtx, "downloading "+targetName, "", proxyState, func(client *http.Client) (string, error) {
		attemptCtx, cancel := context.WithTimeout(parentCtx, u.effectiveDownloadTimeout())
		defer cancel()
		return u.downloadFileToPath(attemptCtx, client, rawURL, dstPath, maxBytes)
	})
}

type trackingWriter struct {
	w   io.Writer
	err error
}

func (tw *trackingWriter) Write(p []byte) (int, error) {
	n, err := tw.w.Write(p)
	if err != nil && tw.err == nil {
		tw.err = err
	}
	return n, err
}

func (u *ruleUpdater) downloadFileToPath(ctx context.Context, client *http.Client, rawURL, dstPath string, maxBytes int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", errors.New(config.RedactSecretsInText(err.Error()))
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errRedirectPolicy) {
			return "", errors.New(config.RedactSecretsInText(err.Error()))
		}
		return "", retryableTransferError{err: errors.New(config.RedactSecretsInText(err.Error()))}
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
	tw := &trackingWriter{w: out}
	n, copyErr := io.Copy(io.MultiWriter(tw, hasher), io.LimitReader(resp.Body, maxBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		if tw.err != nil {
			return "", fmt.Errorf("write staged file: %w", tw.err)
		}
		return "", retryableTransferError{err: fmt.Errorf("read response body: %w", copyErr)}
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

func (u *ruleUpdater) verifyOptionalChecksumWithFallback(parentCtx context.Context, target ruleDownloadTarget, actualHex string, proxyState *ruleProxyState) error {
	_, err := doWithSOCKS5Fallback(u, parentCtx, "fetching checksum for "+target.name, "fetch checksum", proxyState, func(client *http.Client) (struct{}, error) {
		attemptCtx, cancel := context.WithTimeout(parentCtx, u.effectiveChecksumTimeout())
		defer cancel()
		return struct{}{}, u.verifyOptionalChecksum(attemptCtx, client, target, actualHex)
	})
	return err
}

func (u *ruleUpdater) verifyOptionalChecksum(ctx context.Context, client *http.Client, target ruleDownloadTarget, actualHex string) error {
	checksumURL, err := deriveChecksumURL(target.url)
	if err != nil {
		return fmt.Errorf("derive checksum url: %s", config.RedactSecretsInText(err.Error()))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return fmt.Errorf("create checksum request: %s", config.RedactSecretsInText(err.Error()))
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errRedirectPolicy) {
			return fmt.Errorf("fetch checksum: %s", config.RedactSecretsInText(err.Error()))
		}
		return retryableTransferError{err: fmt.Errorf("fetch checksum: %s", config.RedactSecretsInText(err.Error()))}
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusGone:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if u.cfg.RulesRequireChecksum {
			return fmt.Errorf("checksum required but unavailable (HTTP %d)", resp.StatusCode)
		}
		u.logf("note: %s checksum unavailable (HTTP %d); proceeding with export-dat verification", target.name, resp.StatusCode)
		return nil
	case http.StatusOK:
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("checksum endpoint returned HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumBodyBytes+1))
	if err != nil {
		return retryableTransferError{err: fmt.Errorf("read checksum response: %w", err)}
	}
	if int64(len(raw)) > maxChecksumBodyBytes {
		return fmt.Errorf("checksum response exceeds %d byte limit", maxChecksumBodyBytes)
	}

	expectedHex, ok := parseSHA256Checksum(string(raw), target.name)
	if !ok {
		return errors.New("checksum response contained no valid sha256 entry")
	}
	if !strings.EqualFold(expectedHex, actualHex) {
		return fmt.Errorf("sha256 mismatch: got %s, want %s", actualHex, expectedHex)
	}
	return nil
}

func (u *ruleUpdater) markPendingReloadLocked(name string, tags []string) {
	if u.pendingReload == nil {
		u.pendingReload = make(map[string][]string)
	}
	u.pendingReload[name] = append([]string(nil), tags...)
}

func (u *ruleUpdater) promoteAndApplyLocked(ctx context.Context, stagedBatch []stagedRuleCandidate) []string {
	u.apiMu.Lock()
	defer u.apiMu.Unlock()

	if len(stagedBatch) == 0 && len(u.pendingReload) == 0 {
		return nil
	}

	promoted := make([]promotedRuleItem, 0, len(stagedBatch))
	for _, cand := range stagedBatch {
		backedUp, err := render.BackupAndPromoteDatRule(u.cfg, cand.target.name, cand.stagedPath)
		if err != nil {
			var rbErrs []string
			for i := len(promoted) - 1; i >= 0; i-- {
				if promoted[i].backedUp {
					if rbErr := render.RollbackDatRule(u.cfg, promoted[i].target.name); rbErr != nil {
						u.markPendingReloadLocked(promoted[i].target.name, promoted[i].target.providerTags)
						rbErrs = append(rbErrs, fmt.Sprintf("rollback %s: %s", promoted[i].target.name, config.RedactSecretsInText(rbErr.Error())))
					}
				} else {
					u.markPendingReloadLocked(promoted[i].target.name, promoted[i].target.providerTags)
				}
			}
			if len(promoted) > 0 {
				bumpRulesGen(u.rulesGen)
			}
			redacted := config.RedactSecretsInText(err.Error())
			if len(rbErrs) > 0 {
				u.logf("warning: promote %s failed (rollback errors: %s): %s", cand.target.name, strings.Join(rbErrs, "; "), redacted)
				return append([]string{fmt.Sprintf("%s: %s", cand.target.name, redacted)}, rbErrs...)
			}
			u.logf("warning: promote %s failed (rolled back batch): %s", cand.target.name, redacted)
			return []string{fmt.Sprintf("%s: %s", cand.target.name, redacted)}
		}
		promoted = append(promoted, promotedRuleItem{
			target:   cand.target,
			backedUp: backedUp,
		})
		u.logf("updated %s (sha256=%s)", cand.target.name, cand.actualHex)
	}
	if len(promoted) > 0 {
		bumpRulesGen(u.rulesGen)
	}

	return u.applyUpdatedRulesLocked(ctx, promoted)
}

func (u *ruleUpdater) applyUpdatedRulesLocked(ctx context.Context, promoted []promotedRuleItem) []string {
	items := make([]promotedRuleItem, 0, len(promoted)+len(u.pendingReload))
	seen := make(map[string]struct{}, len(promoted))
	for _, item := range promoted {
		items = append(items, item)
		seen[item.target.name] = struct{}{}
	}
	for _, target := range u.targets() {
		if _, ok := seen[target.name]; ok {
			continue
		}
		if tags, pending := u.pendingReload[target.name]; pending {
			items = append(items, promotedRuleItem{
				target: ruleDownloadTarget{
					name:         target.name,
					url:          target.url,
					providerTags: append([]string(nil), tags...),
				},
			})
		}
	}
	if len(items) == 0 {
		return nil
	}

	if !u.cfg.APIEnable {
		var tags []string
		for _, item := range items {
			tags = append(tags, item.target.providerTags...)
		}
		if u.restartOxiCh == nil {
			clear(u.pendingReload)
			return nil
		}

		hasBackup := false
		for _, item := range promoted {
			if item.backedUp {
				hasBackup = true
				break
			}
		}

		var (
			rollbackFn func() error
			rolledBack atomic.Bool
		)
		if hasBackup {
			rollbackFn = func() error {
				var rbErrs []string
				for i := len(promoted) - 1; i >= 0; i-- {
					if !promoted[i].backedUp {
						continue
					}
					if err := render.RollbackDatRule(u.cfg, promoted[i].target.name); err != nil {
						rbErrs = append(rbErrs, fmt.Sprintf("%s: %v", promoted[i].target.name, err))
					}
				}
				bumpRulesGen(u.rulesGen)
				if len(rbErrs) > 0 {
					return errors.New(strings.Join(rbErrs, "; "))
				}
				rolledBack.Store(true)
				return nil
			}
		}

		if err := sendControlReqWithRollback(ctx, u.restartOxiCh, rollbackFn); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			for _, item := range promoted {
				if rolledBack.Load() && item.backedUp {
					delete(u.pendingReload, item.target.name)
					continue
				}
				u.markPendingReloadLocked(item.target.name, item.target.providerTags)
			}
			redacted := config.RedactSecretsInText(err.Error())
			u.logf("warning: failed to restart oxidns after rule update: %s", redacted)
			return []string{fmt.Sprintf("restart oxidns: %s", redacted)}
		}
		clear(u.pendingReload)
		u.logf("updated rules and restarted oxidns (%s)", strings.Join(tags, ", "))
		return nil
	}

	reloadCtx, cancel := context.WithTimeout(ctx, u.reloadTimeout)
	defer cancel()

	baseURL, err := oxiDNSAPIBaseURL(u.cfg.APIListen)
	if err != nil {
		for i := len(promoted) - 1; i >= 0; i-- {
			if promoted[i].backedUp {
				if rbErr := render.RollbackDatRule(u.cfg, promoted[i].target.name); rbErr == nil {
					delete(u.pendingReload, promoted[i].target.name)
				} else {
					u.markPendingReloadLocked(promoted[i].target.name, promoted[i].target.providerTags)
				}
			} else {
				u.markPendingReloadLocked(promoted[i].target.name, promoted[i].target.providerTags)
			}
		}
		if len(promoted) > 0 {
			bumpRulesGen(u.rulesGen)
		}
		u.logf("warning: provider reload skipped (%v)", err)
		return []string{fmt.Sprintf("api url: %s", config.RedactSecretsInText(err.Error()))}
	}

	var (
		succeeded []string
		errs      []string
	)
	for _, item := range items {
		itemFailed := false
		for _, tag := range item.target.providerTags {
			if _, err := reloadOxiDNSProvider(reloadCtx, u.apiClient, u.cfg, baseURL, tag); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				itemFailed = true
				u.logf("warning: reload provider %s failed: %v", tag, err)
				errs = append(errs, fmt.Sprintf("reload provider %s: %s", tag, config.RedactSecretsInText(err.Error())))
				break
			}
		}
		if itemFailed {
			if item.backedUp {
				rbErr := render.RollbackDatRule(u.cfg, item.target.name)
				bumpRulesGen(u.rulesGen)
				if rbErr != nil {
					u.logf("warning: rollback %s after provider reload failure failed: %v", item.target.name, rbErr)
					errs = append(errs, fmt.Sprintf("rollback %s: %s", item.target.name, config.RedactSecretsInText(rbErr.Error())))
					u.markPendingReloadLocked(item.target.name, item.target.providerTags)
				} else {
					rbCtx, rbCancel := context.WithTimeout(ctx, u.reloadTimeout)
					rbReloadFailed := false
					for _, tag := range item.target.providerTags {
						if _, rbReloadErr := reloadOxiDNSProvider(rbCtx, u.apiClient, u.cfg, baseURL, tag); rbReloadErr != nil {
							if ctx.Err() != nil {
								rbCancel()
								return nil
							}
							rbReloadFailed = true
							u.logf("warning: rollback reload provider %s failed: %v", tag, rbReloadErr)
							errs = append(errs, fmt.Sprintf("rollback reload provider %s: %s", tag, config.RedactSecretsInText(rbReloadErr.Error())))
						}
					}
					rbCancel()
					if rbReloadFailed {
						u.markPendingReloadLocked(item.target.name, item.target.providerTags)
					} else {
						delete(u.pendingReload, item.target.name)
					}
				}
			} else {
				u.markPendingReloadLocked(item.target.name, item.target.providerTags)
			}
			continue
		}
		delete(u.pendingReload, item.target.name)
		succeeded = append(succeeded, item.target.providerTags...)
	}

	if len(succeeded) == 0 {
		return errs
	}

	flushCtx, flushCancel := context.WithTimeout(ctx, u.reloadTimeout)
	flushed, err := flushActiveOxiDNSCaches(flushCtx, u.apiClient, u.cfg, baseURL)
	flushCancel()
	if err != nil {
		if ctx.Err() == nil {
			redacted := config.RedactSecretsInText(err.Error())
			u.logf("reloaded providers (%s) (cache flush failed: %s)", strings.Join(succeeded, ", "), redacted)
			errs = append(errs, fmt.Sprintf("flush caches: %s", redacted))
		}
		return errs
	}
	u.logf("reloaded providers (%s) and flushed caches (%s)", strings.Join(succeeded, ", "), strings.Join(flushed, ", "))
	return errs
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
	return newRuleDownloadHTTPClientForProxy(cfg.SOCKS5, ruleDownloadTimeout, socks5DialTimeout)
}

func newRuleDownloadHTTPClientForProxy(proxyRaw string, timeout, dialTimeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = ruleDownloadTimeout
	}
	if dialTimeout <= 0 {
		dialTimeout = socks5DialTimeout
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if proxyRaw != "" {
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSOCKS5Context(ctx, proxyRaw, network, addr, dialTimeout)
		}
	} else {
		baseDialer := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !hasPublicRedirectGuard(ctx) {
				return baseDialer.DialContext(ctx, network, addr)
			}
			return dialPublicRedirectGuarded(ctx, baseDialer, network, addr)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRuleRedirects {
				return fmt.Errorf("%w: stopped after %d redirects", errRedirectPolicy, maxRuleRedirects)
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("%w: redirect to disallowed scheme %q", errRedirectPolicy, req.URL.Scheme)
			}
			for _, prev := range via {
				if strings.EqualFold(prev.URL.Scheme, "https") && scheme != "https" {
					return fmt.Errorf("%w: redirect downgraded from https to %q", errRedirectPolicy, req.URL.Scheme)
				}
			}
			originHost := normalizeHostForPolicy(via[0].URL.Hostname())
			targetHost := normalizeHostForPolicy(req.URL.Hostname())
			if ip, err := netip.ParseAddr(targetHost); err == nil && isLinkLocalOrUnspecifiedIP(ip) && targetHost != originHost {
				return fmt.Errorf("%w: redirect to link-local or unspecified address %q is not allowed", errRedirectPolicy, targetHost)
			}
			if !isNonPublicHost(originHost) {
				if isNonPublicHost(targetHost) {
					return fmt.Errorf("%w: redirect from public URL to non-public host %q is not allowed", errRedirectPolicy, targetHost)
				}
				proxied := proxyRaw != ""
				if !proxied && tr.Proxy != nil {
					if proxyURL, pErr := tr.Proxy(req); pErr == nil && proxyURL != nil {
						proxied = true
					}
				}
				*req = *req.WithContext(withPublicRedirectGuard(req.Context(), !proxied))
			}
			return nil
		},
	}
}

type publicRedirectGuardKey struct{}

var (
	thisNetworkPrefix    = netip.MustParsePrefix("0.0.0.0/8")
	cgnatRedirectPrefix  = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix      = netip.MustParsePrefix("198.18.0.0/15")
	reservedV4Prefix     = netip.MustParsePrefix("240.0.0.0/4")
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
)

func withPublicRedirectGuard(ctx context.Context, enabled bool) context.Context {
	return context.WithValue(ctx, publicRedirectGuardKey{}, enabled)
}

func hasPublicRedirectGuard(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(publicRedirectGuardKey{}).(bool)
	return v
}

func normalizeHostForPolicy(raw string) string {
	h := strings.TrimSpace(raw)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}
	return h
}

func nat64EmbeddedV4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() || !nat64WellKnownPrefix.Contains(ip) {
		return netip.Addr{}, false
	}
	b := ip.As16()
	return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
}

func isLinkLocalOrUnspecifiedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if v4, ok := nat64EmbeddedV4(ip); ok {
		return isLinkLocalOrUnspecifiedIP(v4)
	}
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

func isNonPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if v4, ok := nat64EmbeddedV4(ip); ok {
		return isNonPublicIP(v4)
	}
	return isLinkLocalOrUnspecifiedIP(ip) ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsMulticast() ||
		thisNetworkPrefix.Contains(ip) ||
		cgnatRedirectPrefix.Contains(ip) ||
		benchmarkPrefix.Contains(ip) ||
		reservedV4Prefix.Contains(ip)
}

func isNonPublicHost(host string) bool {
	h := normalizeHostForPolicy(host)
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return isNonPublicIP(ip)
	}
	for _, suffix := range []string{".local", ".lan", ".internal", ".home.arpa", ".invalid"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

func dialPublicRedirectGuarded(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	normalized := normalizeHostForPolicy(host)
	if ip, parseErr := netip.ParseAddr(normalized); parseErr == nil {
		if isNonPublicIP(ip) {
			return nil, fmt.Errorf("%w: redirect target %s is non-public", errRedirectPolicy, ip.Unmap())
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", normalized)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for redirect host %q", normalized)
	}
	for _, ip := range ips {
		if isNonPublicIP(ip) {
			return nil, fmt.Errorf("%w: redirect host %q resolved to non-public address %s", errRedirectPolicy, normalized, ip.Unmap())
		}
	}
	const maxPerIPDialTimeout = 10 * time.Second
	var lastErr error
	for _, ip := range ips {
		attemptCtx, cancel := context.WithTimeout(ctx, maxPerIPDialTimeout)
		conn, dialErr := dialer.DialContext(attemptCtx, network, net.JoinHostPort(ip.Unmap().String(), port))
		cancel()
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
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

var errSOCKS5AuthRejected = errors.New("socks5 authentication failed")

func socks5Handshake(conn net.Conn, user, pass string) error {
	var greeting []byte
	if user != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}

	methodReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodReply); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if methodReply[0] != 0x05 {
		return fmt.Errorf("socks5 unexpected version 0x%02x", methodReply[0])
	}

	switch methodReply[1] {
	case 0x00:
		return nil
	case 0x02:
		if user == "" {
			return errors.New("socks5 proxy requires authentication")
		}
		authReq := make([]byte, 0, 3+len(user)+len(pass))
		authReq = append(authReq, 0x01, byte(len(user)))
		authReq = append(authReq, user...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, pass...)
		if _, err := conn.Write(authReq); err != nil {
			return fmt.Errorf("socks5 auth write: %w", err)
		}
		authReply := make([]byte, 2)
		if _, err := io.ReadFull(conn, authReply); err != nil {
			return fmt.Errorf("socks5 auth read: %w", err)
		}
		if authReply[0] != 0x01 || authReply[1] != 0x00 {
			return errSOCKS5AuthRejected
		}
		return nil
	case 0xFF:
		return errors.New("socks5 proxy rejected all authentication methods")
	default:
		return fmt.Errorf("socks5 unsupported auth method 0x%02x", methodReply[1])
	}
}

func probeSOCKS5Handshake(ctx context.Context, rawProxy string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultSOCKS5ProbeTimeout
	}
	proxyAddr, user, pass, err := parseSOCKS5DialConfig(rawProxy)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, hasDeadline := ctx.Deadline(); hasDeadline && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	dialer := &net.Dialer{
		Deadline: deadline,
	}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("socks5 dial %s: %w", proxyAddr, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	if err := socks5Handshake(conn, user, pass); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}

func dialSOCKS5Context(ctx context.Context, rawProxy, network, addr string, dialTimeout time.Duration) (net.Conn, error) {
	if dialTimeout <= 0 {
		dialTimeout = socks5DialTimeout
	}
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

	deadline := time.Now().Add(dialTimeout)
	if ctxDeadline, hasDeadline := ctx.Deadline(); hasDeadline && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	dialer := &net.Dialer{
		Deadline:  deadline,
		KeepAlive: 30 * time.Second,
	}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", proxyAddr, err)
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

	if err := socks5Handshake(conn, user, pass); err != nil {
		return fail(err)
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
