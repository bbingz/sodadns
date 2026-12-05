package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/render"
)

const (
	defaultWatchInterval   = 2 * time.Second
	defaultWatchDebounce   = 250 * time.Millisecond
	defaultReloadTimeout   = 15 * time.Second
	providerBusyRetryDelay = 200 * time.Millisecond
	maxWatchRetryBackoff   = 16 * time.Second
	unboundReloadSettle    = 50 * time.Millisecond
	asyncReloadPollStep    = 50 * time.Millisecond
)

type controlReq struct {
	rollback bool
	reply    chan error
}

type reloadStatusResp struct {
	Status          string `json:"status"`
	Pending         bool   `json:"pending"`
	InProgress      bool   `json:"in_progress"`
	LastStartedMS   *int64 `json:"last_started_ms"`
	LastCompletedMS *int64 `json:"last_completed_ms"`
	LastError       string `json:"last_error"`
	RunningVersion  string `json:"running_version"`
}

type watchKind int

const (
	watchProvider watchKind = iota
	watchOxiDNSFull
	watchUnbound
)

type watchTarget struct {
	name        string
	path        string
	kind        watchKind
	providerTag string
}

type fileStat struct {
	exists  bool
	size    int64
	modNano int64
}

type contentSnap struct {
	exists bool
	sum    [sha256.Size]byte
}

type changedItem struct {
	target watchTarget
	snap   contentSnap
}

type customWatcher struct {
	cfg                   config.Config
	paths                 render.RenderedPaths
	logOut                io.Writer
	unboundAddr           string
	unboundReadyCheck     func(ctx context.Context, addr string) error
	interval              time.Duration
	debounce              time.Duration
	reloadTimeout         time.Duration
	reloadSettle          time.Duration
	targets               []watchTarget
	lastStat              map[string]fileStat
	lastSnap              map[string]contentSnap
	hasLastStat           map[string]bool
	applied               map[string]contentSnap
	appliedOK             map[string]bool
	failedValidation      map[string]contentSnap
	hasFailedVal          map[string]bool
	failedFullGroupHash   [sha256.Size]byte
	hasFailedFullGroup    bool
	oxiSyncPending        bool
	oxiSyncRetryAt        time.Time
	oxiSyncRetryBackoff   time.Duration
	oxiSyncRetryGroupHash [sha256.Size]byte
	retryAt               map[string]time.Time
	retryBackoff          map[string]time.Duration
	lastRetrySnap         map[string]contentSnap
	readErrs              map[string]string
	httpClient            *http.Client
	sighupUnboundCh       chan<- controlReq
	restartOxiCh          chan<- controlReq
	checkOxiAliveCh       chan<- controlReq
}

func newCustomWatcher(
	s *Supervisor,
	logOut io.Writer,
	unboundAddr string,
	sighupUnboundCh chan<- controlReq,
	restartOxiCh chan<- controlReq,
	checkOxiAliveCh chan<- controlReq,
) *customWatcher {
	targets := activeWatchTargets(s.cfg)
	w := &customWatcher{
		cfg:               s.cfg,
		paths:             s.paths,
		logOut:            logOut,
		unboundAddr:       unboundAddr,
		unboundReadyCheck: s.unboundReadyCheck(),
		interval:          s.watchInterval(),
		debounce:          s.watchDebounce(),
		reloadTimeout:     s.reloadTimeout(),
		reloadSettle:      s.reloadSettle(),
		targets:           targets,
		lastStat:          make(map[string]fileStat, len(targets)),
		lastSnap:          make(map[string]contentSnap, len(targets)),
		hasLastStat:       make(map[string]bool, len(targets)),
		applied:           make(map[string]contentSnap, len(targets)),
		appliedOK:         make(map[string]bool, len(targets)),
		failedValidation:  make(map[string]contentSnap, len(targets)),
		hasFailedVal:      make(map[string]bool, len(targets)),
		retryAt:           make(map[string]time.Time, len(targets)),
		retryBackoff:      make(map[string]time.Duration, len(targets)),
		lastRetrySnap:     make(map[string]contentSnap, len(targets)),
		readErrs:          make(map[string]string),
		httpClient:        newWatchHTTPClient(),
		sighupUnboundCh:   sighupUnboundCh,
		restartOxiCh:      restartOxiCh,
		checkOxiAliveCh:   checkOxiAliveCh,
	}
	for _, t := range w.targets {
		baselinePath := t.path
		if s.paths.StagedDir != "" {
			stagedCandidate := filepath.Join(s.paths.StagedDir, t.name)
			if _, err := os.Stat(stagedCandidate); err == nil {
				baselinePath = stagedCandidate
			}
		}
		if snap, err := readContentSnap(baselinePath); err == nil {
			w.applied[t.name] = snap
			w.appliedOK[t.name] = true
		}
		if st, snap, ok := w.inspectTarget(t); ok {
			w.lastStat[t.name] = st
			w.lastSnap[t.name] = snap
			w.hasLastStat[t.name] = true
			if !w.appliedOK[t.name] {
				w.applied[t.name] = snap
				w.appliedOK[t.name] = true
			}
		}
	}
	return w
}

func activeWatchTargets(cfg config.Config) []watchTarget {
	dir := cfg.Paths.CustomDir
	if dir == "" {
		return nil
	}
	var targets []watchTarget
	if cfg.CNAuto {
		targets = append(targets,
			watchTarget{
				name:        "force_cn.txt",
				path:        filepath.Join(dir, "force_cn.txt"),
				kind:        watchProvider,
				providerTag: "force_cn",
			},
			watchTarget{
				name:        "force_nocn.txt",
				path:        filepath.Join(dir, "force_nocn.txt"),
				kind:        watchProvider,
				providerTag: "force_nocn",
			},
		)
	}
	if len(cfg.CustomForwardUpstreams) > 0 {
		targets = append(targets, watchTarget{
			name:        "force_forward.txt",
			path:        filepath.Join(dir, "force_forward.txt"),
			kind:        watchProvider,
			providerTag: "force_forward",
		})
	}
	if cfg.UseHosts {
		targets = append(targets, watchTarget{
			name: "hosts.txt",
			path: filepath.Join(dir, "hosts.txt"),
			kind: watchOxiDNSFull,
		})
	}
	targets = append(targets,
		watchTarget{
			name: "force_ttl_rules.txt",
			path: filepath.Join(dir, "force_ttl_rules.txt"),
			kind: watchOxiDNSFull,
		},
		watchTarget{
			name: "unbound_custom.conf",
			path: filepath.Join(dir, "unbound_custom.conf"),
			kind: watchUnbound,
		},
	)
	return targets
}

func (w *customWatcher) run(ctx context.Context) {
	if tr, ok := w.httpClient.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	if len(w.targets) == 0 {
		<-ctx.Done()
		return
	}

	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		now := time.Now()
		if !w.hasPendingChanges(now) {
			continue
		}

		if !sleepContext(ctx, w.debounce) {
			return
		}

		changed, groupHash, oxiSyncDue := w.collectPendingChanges(time.Now())
		if len(changed) == 0 && !oxiSyncDue {
			continue
		}

		w.applyChanges(ctx, changed, groupHash, oxiSyncDue)
	}
}

func (w *customWatcher) inspectTarget(t watchTarget) (fileStat, contentSnap, bool) {
	st, err := statTarget(t.path)
	if err != nil {
		w.logReadErrorOnce(t.name, err)
		return fileStat{}, contentSnap{}, false
	}
	if w.hasLastStat[t.name] && st == w.lastStat[t.name] {
		delete(w.readErrs, t.name)
		return st, w.lastSnap[t.name], true
	}

	snap, err := readContentSnap(t.path)
	if err != nil {
		w.logReadErrorOnce(t.name, err)
		return fileStat{}, contentSnap{}, false
	}
	delete(w.readErrs, t.name)
	w.lastStat[t.name] = st
	w.lastSnap[t.name] = snap
	w.hasLastStat[t.name] = true
	return st, snap, true
}

func (w *customWatcher) logReadErrorOnce(name string, err error) {
	msg := err.Error()
	if w.readErrs[name] != msg {
		w.readErrs[name] = msg
		w.logf("failed to read %s (skipping): %v", name, err)
	}
}

func (w *customWatcher) isFullOxiTarget(t watchTarget) bool {
	return t.kind == watchOxiDNSFull || (t.kind == watchProvider && !w.cfg.APIEnable)
}

func (w *customWatcher) fullGroupFingerprint(snaps map[string]contentSnap) [sha256.Size]byte {
	h := sha256.New()
	for _, t := range w.targets {
		if !w.isFullOxiTarget(t) {
			continue
		}
		snap, ok := snaps[t.name]
		if !ok {
			if s, ok2 := w.lastSnap[t.name]; ok2 {
				snap = s
			}
		}
		h.Write([]byte(t.name))
		h.Write([]byte{0})
		if snap.exists {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
		h.Write(snap.sum[:])
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (w *customWatcher) needsOxiSync(now time.Time, fullGroupHash [sha256.Size]byte) bool {
	if !w.oxiSyncPending {
		return false
	}
	if !w.oxiSyncRetryAt.IsZero() {
		if now.Before(w.oxiSyncRetryAt) {
			return false
		}
	}
	return true
}

func (w *customWatcher) needsApply(t watchTarget, snap contentSnap, now time.Time, fullGroupHash [sha256.Size]byte) bool {
	if w.appliedOK[t.name] && snap == w.applied[t.name] {
		return false
	}
	if w.isFullOxiTarget(t) {
		if w.hasFailedFullGroup && fullGroupHash == w.failedFullGroupHash {
			return false
		}
	} else {
		if w.hasFailedVal[t.name] && snap == w.failedValidation[t.name] {
			return false
		}
	}
	if next, ok := w.retryAt[t.name]; ok {
		if prev, hasPrev := w.lastRetrySnap[t.name]; hasPrev && snap != prev {
			delete(w.retryAt, t.name)
			delete(w.retryBackoff, t.name)
			delete(w.lastRetrySnap, t.name)
			return true
		}
		if now.Before(next) {
			return false
		}
	}
	return true
}

func (w *customWatcher) inspectAllTargets() (map[string]contentSnap, [sha256.Size]byte) {
	snaps := make(map[string]contentSnap, len(w.targets))
	for _, t := range w.targets {
		_, snap, ok := w.inspectTarget(t)
		if ok {
			snaps[t.name] = snap
		}
	}
	return snaps, w.fullGroupFingerprint(snaps)
}

func (w *customWatcher) hasPendingChanges(now time.Time) bool {
	snaps, fullGroupHash := w.inspectAllTargets()
	if w.needsOxiSync(now, fullGroupHash) {
		return true
	}
	for _, t := range w.targets {
		snap, ok := snaps[t.name]
		if !ok {
			continue
		}
		if w.needsApply(t, snap, now, fullGroupHash) {
			return true
		}
	}
	return false
}

func (w *customWatcher) collectPendingChanges(now time.Time) ([]changedItem, [sha256.Size]byte, bool) {
	snaps, fullGroupHash := w.inspectAllTargets()
	var changed []changedItem
	for _, t := range w.targets {
		snap, ok := snaps[t.name]
		if !ok {
			continue
		}
		if w.needsApply(t, snap, now, fullGroupHash) {
			changed = append(changed, changedItem{target: t, snap: snap})
		}
	}
	return changed, fullGroupHash, w.needsOxiSync(now, fullGroupHash)
}

func (w *customWatcher) markApplied(item changedItem) {
	w.applied[item.target.name] = item.snap
	w.appliedOK[item.target.name] = true
	delete(w.failedValidation, item.target.name)
	delete(w.hasFailedVal, item.target.name)
	delete(w.retryAt, item.target.name)
	delete(w.retryBackoff, item.target.name)
	delete(w.lastRetrySnap, item.target.name)
}

func (w *customWatcher) markValidationFailed(item changedItem) {
	w.failedValidation[item.target.name] = item.snap
	w.hasFailedVal[item.target.name] = true
	delete(w.retryAt, item.target.name)
	delete(w.retryBackoff, item.target.name)
	delete(w.lastRetrySnap, item.target.name)
}

func (w *customWatcher) markFullGroupValidationFailed(items []changedItem, groupHash [sha256.Size]byte) {
	w.failedFullGroupHash = groupHash
	w.hasFailedFullGroup = true
	w.oxiSyncRetryAt = time.Time{}
	w.oxiSyncRetryBackoff = 0
	for _, item := range items {
		delete(w.retryAt, item.target.name)
		delete(w.retryBackoff, item.target.name)
		delete(w.lastRetrySnap, item.target.name)
	}
}

func (w *customWatcher) scheduleFullGroupRetry(items []changedItem, groupHash [sha256.Size]byte) {
	w.hasFailedFullGroup = false
	for _, item := range items {
		w.scheduleRetry(item)
	}
	if w.oxiSyncPending {
		w.scheduleOxiSyncRetry(groupHash)
	}
}

func (w *customWatcher) scheduleOxiSyncRetry(groupHash [sha256.Size]byte) {
	backoff := w.oxiSyncRetryBackoff
	if backoff <= 0 {
		backoff = w.interval
	} else {
		backoff *= 2
		if backoff > maxWatchRetryBackoff {
			backoff = maxWatchRetryBackoff
		}
	}
	w.oxiSyncRetryBackoff = backoff
	w.oxiSyncRetryAt = time.Now().Add(backoff)
	w.oxiSyncRetryGroupHash = groupHash
}

func (w *customWatcher) scheduleRetry(item changedItem) {
	delete(w.failedValidation, item.target.name)
	delete(w.hasFailedVal, item.target.name)
	if w.isFullOxiTarget(item.target) {
		w.hasFailedFullGroup = false
	}
	backoff := w.retryBackoff[item.target.name]
	if backoff <= 0 {
		backoff = w.interval
	} else {
		backoff *= 2
		if backoff > maxWatchRetryBackoff {
			backoff = maxWatchRetryBackoff
		}
	}
	w.retryBackoff[item.target.name] = backoff
	w.retryAt[item.target.name] = time.Now().Add(backoff)
	w.lastRetrySnap[item.target.name] = item.snap
}

func (w *customWatcher) applyChanges(ctx context.Context, changed []changedItem, groupHash [sha256.Size]byte, oxiSyncDue bool) {
	var (
		unboundItem   *changedItem
		oxiFullItems  []changedItem
		providerItems []changedItem
	)
	for i := range changed {
		item := changed[i]
		switch item.target.kind {
		case watchUnbound:
			unboundItem = &changed[i]
		case watchOxiDNSFull:
			oxiFullItems = append(oxiFullItems, item)
		case watchProvider:
			providerItems = append(providerItems, item)
		}
	}

	fullTargets := oxiFullItems
	if !w.cfg.APIEnable {
		fullTargets = append(fullTargets, providerItems...)
		providerItems = nil
	}
	needOxiFull := len(fullTargets) > 0 || oxiSyncDue
	unboundLocalChanged := false

	if unboundItem != nil {
		unboundLocalChanged = w.reloadUnbound(ctx, *unboundItem, !needOxiFull)
		if ctx.Err() != nil {
			return
		}
		if unboundLocalChanged {
			w.oxiSyncPending = true
			w.oxiSyncRetryAt = time.Time{}
			w.oxiSyncRetryBackoff = 0
			needOxiFull = true
		}
	}

	if len(fullTargets) > 0 {
		w.reloadOxiDNSFull(ctx, fullTargets, groupHash, false)
		if ctx.Err() != nil {
			return
		}
		if w.oxiSyncPending && w.hasFailedFullGroup {
			w.reloadOxiDNSFull(ctx, nil, groupHash, true)
			if ctx.Err() != nil {
				return
			}
		}
	} else if w.oxiSyncPending && (unboundLocalChanged || oxiSyncDue) {
		w.reloadOxiDNSFull(ctx, nil, groupHash, true)
		if ctx.Err() != nil {
			return
		}
	}
	if len(providerItems) > 0 {
		w.reloadOxiDNSProviders(ctx, providerItems)
	}
}

func (w *customWatcher) reloadUnbound(ctx context.Context, item changedItem, allowCacheClear bool) bool {
	reloadCtx, cancel := context.WithTimeout(ctx, w.reloadTimeout)
	defer cancel()

	localChanged, err := render.StageAndValidateUnbound(reloadCtx, w.cfg, w.paths.UnboundConf)
	if err != nil {
		if ctx.Err() != nil {
			return false
		}
		if render.IsValidationFailure(err) {
			w.markValidationFailed(item)
			w.logf("unbound_custom.conf validation failed (keeping active config): %v", err)
			return false
		}
		w.scheduleRetry(item)
		w.logf("unbound_custom.conf validation transient error (will retry): %v", err)
		return false
	}

	if err := w.sendControl(ctx, w.sighupUnboundCh); err != nil {
		if ctx.Err() != nil {
			return false
		}
		w.scheduleRetry(item)
		w.logf("unbound SIGHUP failed (will retry): %v", err)
		return false
	}

	unboundReady := true
	if w.unboundReadyCheck != nil && w.unboundAddr != "" {
		if !sleepContext(reloadCtx, unboundReloadSettle) {
			return false
		}
		if readyErr := w.unboundReadyCheck(reloadCtx, w.unboundAddr); readyErr != nil {
			unboundReady = false
			w.logf("warning: unbound readiness check failed after SIGHUP (skipping LKG save): %v", readyErr)
		}
	}
	if unboundReady {
		if err := render.SaveLastKnownGoodUnbound(w.cfg); err != nil {
			w.logf("warning: failed to persist last-known-good unbound_custom.conf: %v", err)
		}
	}

	if allowCacheClear && !localChanged {
		if w.cfg.APIEnable {
			if baseURL, err := apiBaseURL(w.cfg.APIListen); err == nil {
				if err := w.flushAllCaches(reloadCtx, baseURL); err != nil && ctx.Err() == nil {
					w.markApplied(item)
					w.logf("reloaded unbound_custom.conf via SIGHUP (cache flush failed: %v)", err)
					return false
				}
			}
		} else {
			if err := w.sendControlReq(ctx, w.restartOxiCh, false); err != nil {
				if ctx.Err() != nil {
					return false
				}
				w.markApplied(item)
				w.logf("reloaded unbound_custom.conf via SIGHUP (oxidns cache-clear restart failed: %v)", err)
				return false
			}
		}
	}

	w.markApplied(item)
	w.logf("reloaded unbound_custom.conf via SIGHUP")
	return localChanged
}

func (w *customWatcher) reloadOxiDNSProviders(ctx context.Context, items []changedItem) {
	reloadCtx, cancel := context.WithTimeout(ctx, w.reloadTimeout)
	defer cancel()

	baseURL, err := apiBaseURL(w.cfg.APIListen)
	if err != nil {
		for _, item := range items {
			w.scheduleRetry(item)
		}
		w.logf("provider reload failed (keeping active rules): %v", err)
		return
	}

	var succeededTags []string
	for _, item := range items {
		if err := render.StageAndValidateProviderFile(reloadCtx, w.cfg, item.target.name); err != nil {
			if ctx.Err() != nil {
				return
			}
			if render.IsValidationFailure(err) {
				w.markValidationFailed(item)
				w.logf("%s validation failed (keeping active rules): %v", item.target.name, err)
				continue
			}
			w.scheduleRetry(item)
			w.logf("%s validation transient error (will retry): %v", item.target.name, err)
			continue
		}

		status, reloadErr := w.reloadProvider(reloadCtx, baseURL, item.target.providerTag)
		if reloadErr != nil {
			_ = render.RollbackProviderFile(w.cfg, item.target.name)
			if ctx.Err() != nil {
				return
			}
			if status == http.StatusBadRequest {
				w.markValidationFailed(item)
				w.logf("provider reload rejected %s (keeping active rules): %v", item.target.name, reloadErr)
				continue
			}
			w.scheduleRetry(item)
			w.logf("provider reload failed for %s (will retry): %v", item.target.name, reloadErr)
			continue
		}

		w.markApplied(item)
		if err := render.SaveLastKnownGoodProvider(w.cfg, item.target.name); err != nil {
			w.logf("warning: failed to persist last-known-good %s: %v", item.target.name, err)
		}
		succeededTags = append(succeededTags, item.target.providerTag)
	}

	if len(succeededTags) == 0 {
		return
	}

	if err := w.flushAllCaches(reloadCtx, baseURL); err != nil {
		if ctx.Err() != nil {
			return
		}
		w.logf("hot-reloaded providers %v (cache flush failed: %v)", succeededTags, err)
		return
	}
	w.logf("hot-reloaded providers %v and flushed cache", succeededTags)
}

func (w *customWatcher) reloadOxiDNSFull(ctx context.Context, items []changedItem, groupHash [sha256.Size]byte, fromActive bool) {
	reloadCtx, cancel := context.WithTimeout(ctx, w.reloadTimeout)
	defer cancel()

	var stageErr error
	if fromActive {
		stageErr = render.StageAndValidateOxiDNSFromActive(reloadCtx, w.cfg, w.paths.OxiDNSYAML)
	} else {
		stageErr = render.StageAndValidateOxiDNS(reloadCtx, w.cfg, w.paths.OxiDNSYAML)
	}
	if stageErr != nil {
		if ctx.Err() != nil {
			return
		}
		if fromActive {
			w.scheduleOxiSyncRetry(groupHash)
			w.logf("oxidns local-domain sync validation failed (will retry with backoff): %v", stageErr)
			return
		}
		if render.IsValidationFailure(stageErr) {
			w.markFullGroupValidationFailed(items, groupHash)
			w.logf("oxidns config validation failed (keeping active config): %v", stageErr)
			return
		}
		w.scheduleFullGroupRetry(items, groupHash)
		w.logf("oxidns config validation transient error (will retry): %v", stageErr)
		return
	}

	retryFailure := func() {
		if fromActive {
			w.scheduleOxiSyncRetry(groupHash)
		} else {
			w.scheduleFullGroupRetry(items, groupHash)
		}
	}

	if w.cfg.APIEnable {
		baseURL, err := apiBaseURL(w.cfg.APIListen)
		if err != nil {
			_ = render.RollbackOxiDNS(w.cfg, w.paths.OxiDNSYAML)
			retryFailure()
			w.logf("oxidns reload via /api/reload failed (rolled back): %v", err)
			return
		}
		beforeStatus, hasBefore := w.fetchReloadStatus(reloadCtx, baseURL)
		status, body, err := w.doAPIRequest(reloadCtx, http.MethodPost, baseURL+"/api/reload")
		if err != nil {
			_ = render.RollbackOxiDNS(w.cfg, w.paths.OxiDNSYAML)
			if ctx.Err() != nil {
				return
			}
			retryFailure()
			w.logf("oxidns reload via /api/reload failed (rolled back, will retry): %v", err)
			return
		}
		if status < 200 || status >= 300 {
			_ = render.RollbackOxiDNS(w.cfg, w.paths.OxiDNSYAML)
			if status == http.StatusBadRequest && !fromActive {
				w.markFullGroupValidationFailed(items, groupHash)
			} else {
				retryFailure()
			}
			w.logf("oxidns reload via /api/reload failed (rolled back): HTTP %d: %s", status, body)
			return
		}
		if status == http.StatusAccepted {
			if err := w.confirmAsyncReload(reloadCtx, baseURL, beforeStatus, hasBefore); err != nil {
				_ = render.RollbackOxiDNS(w.cfg, w.paths.OxiDNSYAML)
				if ctx.Err() != nil {
					return
				}
				retryFailure()
				w.logf("oxidns async /api/reload did not stabilize (rolled back, will retry): %v", err)
				return
			}
		}
		w.oxiSyncPending = false
		w.oxiSyncRetryAt = time.Time{}
		w.oxiSyncRetryBackoff = 0
		if !fromActive {
			w.hasFailedFullGroup = false
			for _, item := range items {
				w.markApplied(item)
			}
			if err := render.SaveLastKnownGoodOxiDNS(w.cfg); err != nil {
				w.logf("warning: failed to persist last-known-good oxidns snapshot: %v", err)
			}
		}
		w.logf("hot-reloaded oxidns config via /api/reload")
		return
	}

	if err := w.sendControlReq(ctx, w.restartOxiCh, true); err != nil {
		if ctx.Err() != nil {
			return
		}
		if render.IsValidationFailure(err) {
			if fromActive {
				retryFailure()
				w.logf("oxidns restart rolled back while syncing local domains (will retry with backoff): %v", err)
				return
			}
			w.markFullGroupValidationFailed(items, groupHash)
			w.logf("oxidns restart rolled back to previous config (fix custom rules to retry): %v", err)
			return
		}
		retryFailure()
		w.logf("oxidns restart failed (keeping previous config, will retry): %v", err)
		return
	}
	w.oxiSyncPending = false
	w.oxiSyncRetryAt = time.Time{}
	w.oxiSyncRetryBackoff = 0
	if !fromActive {
		w.hasFailedFullGroup = false
		for _, item := range items {
			w.markApplied(item)
		}
		if err := render.SaveLastKnownGoodOxiDNS(w.cfg); err != nil {
			w.logf("warning: failed to persist last-known-good oxidns snapshot: %v", err)
		}
	}
	w.logf("restarted oxidns with updated config")
}

func (w *customWatcher) fetchReloadStatus(ctx context.Context, baseURL string) (reloadStatusResp, bool) {
	status, body, err := w.doAPIRequest(ctx, http.MethodGet, baseURL+"/api/reload/status")
	if err != nil || status != http.StatusOK {
		return reloadStatusResp{}, false
	}
	var resp reloadStatusResp
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		return reloadStatusResp{}, false
	}
	return resp, true
}

func reloadStatusChanged(before, after reloadStatusResp) bool {
	if after.RunningVersion != "" && after.RunningVersion != before.RunningVersion {
		return true
	}
	if after.LastStartedMS != nil {
		if before.LastStartedMS == nil || *after.LastStartedMS != *before.LastStartedMS {
			return true
		}
	}
	if after.LastCompletedMS != nil {
		if before.LastCompletedMS == nil || *after.LastCompletedMS != *before.LastCompletedMS {
			return true
		}
	}
	if after.LastError != "" && after.LastError != before.LastError {
		return true
	}
	return after.Status != "" && after.Status != before.Status
}

func (w *customWatcher) confirmAsyncReload(ctx context.Context, baseURL string, before reloadStatusResp, hasBefore bool) error {
	start := time.Now()
	pollStep := asyncReloadPollStep
	if w.reloadSettle > 0 && w.reloadSettle < pollStep {
		pollStep = w.reloadSettle
	}
	seenProgress := false

	for {
		if err := w.sendControl(ctx, w.checkOxiAliveCh); err != nil {
			return err
		}

		status, body, err := w.doAPIRequest(ctx, http.MethodGet, baseURL+"/api/reload/status")
		if err == nil && status == http.StatusNotFound {
			if rem := w.reloadSettle - time.Since(start); rem > 0 {
				if !sleepContext(ctx, rem) {
					return ctx.Err()
				}
			}
			break
		}
		if err == nil && status == http.StatusOK {
			var st reloadStatusResp
			if jerr := json.Unmarshal([]byte(body), &st); jerr == nil {
				if st.Pending || st.InProgress {
					seenProgress = true
					if !sleepContext(ctx, pollStep) {
						return ctx.Err()
					}
					continue
				}
				changed := !hasBefore || seenProgress || reloadStatusChanged(before, st)
				settleWait := w.reloadSettle
				if before.LastStartedMS != nil && settleWait < time.Second {
					settleWait = time.Second
				}
				if !changed && time.Since(start) < settleWait {
					if !sleepContext(ctx, pollStep) {
						return ctx.Err()
					}
					continue
				}
				if st.LastError != "" {
					return fmt.Errorf("reload status reported error: %s", st.LastError)
				}
				if strings.EqualFold(st.Status, "failed") || strings.EqualFold(st.Status, "error") {
					return fmt.Errorf("reload status=%s", st.Status)
				}
				break
			}
		}

		if !sleepContext(ctx, pollStep) {
			return ctx.Err()
		}
	}

	if err := w.sendControl(ctx, w.checkOxiAliveCh); err != nil {
		return err
	}
	status, body, err := w.doAPIRequest(ctx, http.MethodGet, baseURL+"/api/readyz")
	if err != nil {
		return fmt.Errorf("readyz after reload: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("readyz after reload: HTTP %d: %s", status, body)
	}
	return nil
}

func (w *customWatcher) reloadProvider(ctx context.Context, baseURL, tag string) (int, error) {
	endpoint := fmt.Sprintf("%s/api/plugins/%s/reload", baseURL, url.PathEscape(tag))
	status, body, err := w.doAPIRequest(ctx, http.MethodPost, endpoint)
	if err != nil {
		return 0, fmt.Errorf("reload %s: %w", tag, err)
	}
	if status == http.StatusConflict {
		if !sleepContext(ctx, providerBusyRetryDelay) {
			return status, fmt.Errorf("reload %s: %w", tag, ctx.Err())
		}
		status, body, err = w.doAPIRequest(ctx, http.MethodPost, endpoint)
		if err != nil {
			return 0, fmt.Errorf("reload %s (retry): %w", tag, err)
		}
	}
	if status < 200 || status >= 300 {
		return status, fmt.Errorf("reload %s: HTTP %d: %s", tag, status, body)
	}
	return status, nil
}

func (w *customWatcher) flushAllCaches(ctx context.Context, baseURL string) error {
	var firstErr error
	for _, tag := range render.ActiveCacheTags(w.cfg) {
		endpoint := fmt.Sprintf("%s/api/plugins/%s/flush", baseURL, url.PathEscape(tag))
		status, body, err := w.doAPIRequest(ctx, http.MethodGet, endpoint)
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
		}
	}
	return firstErr
}

func (w *customWatcher) doAPIRequest(ctx context.Context, method, endpoint string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return 0, "", err
	}
	if w.cfg.APIUser != "" {
		req.SetBasicAuth(w.cfg.APIUser, w.cfg.APIPass)
	}
	resp, err := w.httpClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, strings.TrimSpace(string(raw)), nil
}

func (w *customWatcher) sendControl(ctx context.Context, ch chan<- controlReq) error {
	return w.sendControlReq(ctx, ch, false)
}

func (w *customWatcher) sendControlReq(ctx context.Context, ch chan<- controlReq, rollback bool) error {
	req := controlReq{rollback: rollback, reply: make(chan error, 1)}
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

func (w *customWatcher) logf(format string, args ...any) {
	fmt.Fprintf(w.logOut, "[watch] "+format+"\n", args...)
}

func statTarget(path string) (fileStat, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileStat{exists: false}, nil
		}
		return fileStat{}, err
	}
	if info.IsDir() {
		return fileStat{}, fmt.Errorf("%s is a directory", path)
	}
	return fileStat{
		exists:  true,
		size:    info.Size(),
		modNano: info.ModTime().UnixNano(),
	}, nil
}

func readContentSnap(path string) (contentSnap, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return contentSnap{exists: false}, nil
		}
		return contentSnap{}, err
	}
	if info.IsDir() {
		return contentSnap{}, fmt.Errorf("%s is a directory", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return contentSnap{exists: false}, nil
		}
		return contentSnap{}, err
	}
	return contentSnap{
		exists: true,
		sum:    sha256.Sum256(data),
	}, nil
}

func apiBaseURL(listen string) (string, error) {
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

func newWatchHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{
		Transport: tr,
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
