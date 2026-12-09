package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	rollback   bool
	rollbackFn func() error
	reply      chan error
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
	readErrDirty          bool
	pollEnabled           bool
	sigReloadCh           <-chan os.Signal
	manualReloadCh        <-chan struct{}
	status                *statusStore
	fileState             map[string]string
	fileErrors            map[string]string
	fileUpdatedAt         map[string]string
	apiMu                 *sync.Mutex
	rulesGen              *atomic.Uint64
	httpClient            *http.Client
	sighupUnboundCh       chan<- controlReq
	restartOxiCh          chan<- controlReq
	checkOxiAliveCh       chan<- controlReq
	onOxiDNSReload        func()
}

func newCustomWatcher(
	s *Supervisor,
	logOut io.Writer,
	apiMu *sync.Mutex,
	unboundAddr string,
	sighupUnboundCh chan<- controlReq,
	restartOxiCh chan<- controlReq,
	checkOxiAliveCh chan<- controlReq,
	pollEnabled bool,
	sigReloadCh <-chan os.Signal,
	manualReloadCh <-chan struct{},
	status *statusStore,
) *customWatcher {
	if apiMu == nil {
		apiMu = &sync.Mutex{}
	}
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
		pollEnabled:       pollEnabled,
		sigReloadCh:       sigReloadCh,
		manualReloadCh:    manualReloadCh,
		status:            status,
		fileState:         make(map[string]string, len(targets)),
		fileErrors:        make(map[string]string, len(targets)),
		fileUpdatedAt:     make(map[string]string, len(targets)),
		apiMu:             apiMu,
		rulesGen:          new(atomic.Uint64),
		httpClient:        newOxiDNSAPIClient(),
		sighupUnboundCh:   sighupUnboundCh,
		restartOxiCh:      restartOxiCh,
		checkOxiAliveCh:   checkOxiAliveCh,
	}
	for _, t := range w.targets {
		w.fileState[t.name] = FileStateOK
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
			} else if s.paths.BootMode == BootModeLKGFallback && snap != w.applied[t.name] {
				w.fileState[t.name] = FileStateRejected
				w.fileErrors[t.name] = "boot validation failed; serving last-known-good"
			}
		}
	}
	return w
}

func (w *customWatcher) initialFileStates(now time.Time) map[string]FileReloadStatus {
	if w == nil || len(w.targets) == 0 {
		return nil
	}
	ts := formatStatusTime(now)
	for _, t := range w.targets {
		if w.fileUpdatedAt[t.name] == "" {
			w.fileUpdatedAt[t.name] = ts
		}
	}
	return w.snapshotFileStates()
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

	var (
		ticker   *time.Ticker
		tickerCh <-chan time.Time
	)
	if w.pollEnabled {
		ticker = time.NewTicker(w.interval)
		defer ticker.Stop()
		tickerCh = ticker.C
	}

	sigCh := w.sigReloadCh
	manualCh := w.manualReloadCh
	for {
		var (
			trigger   string
			immediate bool
		)
		select {
		case <-ctx.Done():
			return
		case <-tickerCh:
			trigger = "watch"
		case _, ok := <-sigCh:
			if !ok {
				sigCh = nil
				continue
			}
			trigger = "sighup"
			immediate = true
		case _, ok := <-manualCh:
			if !ok {
				manualCh = nil
				continue
			}
			trigger = "manual"
			immediate = true
		}

		w.runPass(ctx, trigger, immediate)
	}
}

func (w *customWatcher) runPass(ctx context.Context, trigger string, immediate bool) {
	if immediate {
		w.logf("received %s reload trigger; scanning custom files", trigger)
		w.resetBackoffForImmediateReload()
		now := time.Now()
		snaps, fullGroupHash := w.inspectAllTargets()
		w.takeReadErrDirty()
		w.reconcileRevertedTargets(snaps, fullGroupHash, now)
		changed, oxiSyncDue := w.collectPendingFromSnaps(snaps, fullGroupHash, now)
		reloaded := false
		if len(changed) > 0 || oxiSyncDue {
			reloaded = w.applyChanges(ctx, changed, snaps, fullGroupHash, oxiSyncDue)
			if ctx.Err() != nil {
				return
			}
		}
		w.flushStatus(time.Now().UTC(), trigger, reloaded, snaps)
		return
	}

	now := time.Now()
	snaps, fullGroupHash := w.inspectAllTargets()
	readErrChanged := w.takeReadErrDirty()
	reverted := w.reconcileRevertedTargets(snaps, fullGroupHash, now)
	if !w.hasPendingFromSnaps(snaps, fullGroupHash, now) {
		if reverted || readErrChanged || (w.status.IsLKGActive() && w.allAppliedMatchDisk(snaps)) {
			w.flushStatus(now.UTC(), trigger, false, snaps)
		}
		return
	}

	if !sleepContext(ctx, w.debounce) {
		return
	}

	now = time.Now()
	snaps, fullGroupHash = w.inspectAllTargets()
	readErrChangedAfter := w.takeReadErrDirty()
	revertedAfter := w.reconcileRevertedTargets(snaps, fullGroupHash, now)
	changed, oxiSyncDue := w.collectPendingFromSnaps(snaps, fullGroupHash, now)
	if len(changed) == 0 && !oxiSyncDue {
		if reverted || revertedAfter || readErrChanged || readErrChangedAfter || (w.status.IsLKGActive() && w.allAppliedMatchDisk(snaps)) {
			w.flushStatus(now.UTC(), trigger, false, snaps)
		}
		return
	}

	reloaded := w.applyChanges(ctx, changed, snaps, fullGroupHash, oxiSyncDue)
	if ctx.Err() != nil {
		return
	}
	w.flushStatus(time.Now().UTC(), trigger, reloaded, snaps)
}

func (w *customWatcher) resetBackoffForImmediateReload() {
	clear(w.hasLastStat)
	clear(w.retryAt)
	clear(w.retryBackoff)
	clear(w.lastRetrySnap)
	clear(w.failedValidation)
	clear(w.hasFailedVal)
	w.hasFailedFullGroup = false
	w.oxiSyncRetryAt = time.Time{}
	w.oxiSyncRetryBackoff = 0
}

func (w *customWatcher) inspectTarget(t watchTarget) (fileStat, contentSnap, bool) {
	st, err := statTarget(t.path)
	if err != nil {
		w.logReadErrorOnce(t.name, err)
		return fileStat{}, contentSnap{}, false
	}
	if w.hasLastStat[t.name] && st == w.lastStat[t.name] {
		w.clearReadError(t.name)
		return st, w.lastSnap[t.name], true
	}

	snap, err := readContentSnap(t.path)
	if err != nil {
		w.logReadErrorOnce(t.name, err)
		return fileStat{}, contentSnap{}, false
	}
	w.clearReadError(t.name)
	w.lastStat[t.name] = st
	w.lastSnap[t.name] = snap
	w.hasLastStat[t.name] = true
	return st, snap, true
}

func (w *customWatcher) takeReadErrDirty() bool {
	dirty := w.readErrDirty
	w.readErrDirty = false
	return dirty
}

func (w *customWatcher) clearReadError(name string) {
	if _, had := w.readErrs[name]; had {
		delete(w.readErrs, name)
		w.readErrDirty = true
	}
}

func (w *customWatcher) logReadErrorOnce(name string, err error) {
	msg := config.RedactSecretsInText(strings.TrimSpace(err.Error()))
	if w.readErrs[name] != msg {
		w.readErrs[name] = msg
		w.fileState[name] = FileStateRetryPending
		w.fileErrors[name] = msg
		w.fileUpdatedAt[name] = formatStatusTime(time.Now())
		w.readErrDirty = true
		w.logf("failed to read %s (skipping): %s", name, msg)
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

func (w *customWatcher) hasPendingFromSnaps(snaps map[string]contentSnap, fullGroupHash [sha256.Size]byte, now time.Time) bool {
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

func (w *customWatcher) collectPendingFromSnaps(snaps map[string]contentSnap, fullGroupHash [sha256.Size]byte, now time.Time) ([]changedItem, bool) {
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
	return changed, w.needsOxiSync(now, fullGroupHash)
}

func (w *customWatcher) reconcileRevertedTargets(snaps map[string]contentSnap, fullGroupHash [sha256.Size]byte, now time.Time) bool {
	changed := false
	anyFullDiff := false
	ts := formatStatusTime(now)
	for _, t := range w.targets {
		snap, ok := snaps[t.name]
		if !ok {
			if w.isFullOxiTarget(t) {
				anyFullDiff = true
			}
			continue
		}
		matchesApplied := w.appliedOK[t.name] && snap == w.applied[t.name]
		if w.isFullOxiTarget(t) && !matchesApplied {
			anyFullDiff = true
		}
		if matchesApplied {
			_, hasRetry := w.retryAt[t.name]
			wasDegraded := w.fileState[t.name] != "" && w.fileState[t.name] != FileStateOK
			if w.hasFailedVal[t.name] || hasRetry || wasDegraded || w.fileErrors[t.name] != "" {
				delete(w.failedValidation, t.name)
				delete(w.hasFailedVal, t.name)
				delete(w.retryAt, t.name)
				delete(w.retryBackoff, t.name)
				delete(w.lastRetrySnap, t.name)
				w.fileState[t.name] = FileStateOK
				delete(w.fileErrors, t.name)
				w.fileUpdatedAt[t.name] = ts
				changed = true
			}
		}
	}
	if w.hasFailedFullGroup && (!anyFullDiff || fullGroupHash != w.failedFullGroupHash) {
		w.hasFailedFullGroup = false
		if !anyFullDiff {
			changed = true
		}
	}
	return changed
}

func (w *customWatcher) allAppliedMatchDisk(snaps map[string]contentSnap) bool {
	if len(w.targets) == 0 {
		return false
	}
	for _, t := range w.targets {
		snap, ok := snaps[t.name]
		if !ok || !w.appliedOK[t.name] || snap != w.applied[t.name] {
			return false
		}
	}
	return true
}

func (w *customWatcher) snapshotFileStates() map[string]FileReloadStatus {
	if len(w.targets) == 0 {
		return nil
	}
	out := make(map[string]FileReloadStatus, len(w.targets))
	for _, t := range w.targets {
		state := w.fileState[t.name]
		if state == "" {
			state = FileStateOK
		}
		out[t.name] = FileReloadStatus{
			State:     state,
			Error:     w.fileErrors[t.name],
			UpdatedAt: w.fileUpdatedAt[t.name],
		}
	}
	return out
}

func (w *customWatcher) flushStatus(now time.Time, trigger string, reloaded bool, snaps map[string]contentSnap) {
	if w.status == nil {
		return
	}
	_ = w.status.UpdateCustomState(
		now,
		trigger,
		reloaded,
		w.oxiSyncPending,
		w.allAppliedMatchDisk(snaps),
		w.snapshotFileStates(),
	)
}

func (w *customWatcher) markApplied(item changedItem) {
	name := item.target.name
	w.applied[name] = item.snap
	w.appliedOK[name] = true
	delete(w.failedValidation, name)
	delete(w.hasFailedVal, name)
	delete(w.retryAt, name)
	delete(w.retryBackoff, name)
	delete(w.lastRetrySnap, name)
	w.fileState[name] = FileStateOK
	delete(w.fileErrors, name)
	w.fileUpdatedAt[name] = formatStatusTime(time.Now())
}

func (w *customWatcher) markValidationFailed(item changedItem, errMsg string) {
	name := item.target.name
	w.failedValidation[name] = item.snap
	w.hasFailedVal[name] = true
	delete(w.retryAt, name)
	delete(w.retryBackoff, name)
	delete(w.lastRetrySnap, name)
	w.fileState[name] = FileStateRejected
	w.fileErrors[name] = config.RedactSecretsInText(strings.TrimSpace(errMsg))
	w.fileUpdatedAt[name] = formatStatusTime(time.Now())
}

func (w *customWatcher) markFullGroupValidationFailed(items []changedItem, groupHash [sha256.Size]byte, errMsg string) {
	w.failedFullGroupHash = groupHash
	w.hasFailedFullGroup = true
	w.oxiSyncRetryAt = time.Time{}
	w.oxiSyncRetryBackoff = 0
	redacted := config.RedactSecretsInText(strings.TrimSpace(errMsg))
	ts := formatStatusTime(time.Now())
	for _, item := range items {
		name := item.target.name
		delete(w.retryAt, name)
		delete(w.retryBackoff, name)
		delete(w.lastRetrySnap, name)
		w.fileState[name] = FileStateRejected
		w.fileErrors[name] = redacted
		w.fileUpdatedAt[name] = ts
	}
}

func (w *customWatcher) scheduleFullGroupRetry(items []changedItem, groupHash [sha256.Size]byte, errMsg string) {
	w.hasFailedFullGroup = false
	for _, item := range items {
		w.scheduleRetry(item, errMsg)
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

func (w *customWatcher) scheduleRetry(item changedItem, errMsg string) {
	name := item.target.name
	delete(w.failedValidation, name)
	delete(w.hasFailedVal, name)
	if w.isFullOxiTarget(item.target) {
		w.hasFailedFullGroup = false
	}
	backoff := w.retryBackoff[name]
	if backoff <= 0 {
		backoff = w.interval
	} else {
		backoff *= 2
		if backoff > maxWatchRetryBackoff {
			backoff = maxWatchRetryBackoff
		}
	}
	w.retryBackoff[name] = backoff
	w.retryAt[name] = time.Now().Add(backoff)
	w.lastRetrySnap[name] = item.snap
	w.fileState[name] = FileStateRetryPending
	w.fileErrors[name] = config.RedactSecretsInText(strings.TrimSpace(errMsg))
	w.fileUpdatedAt[name] = formatStatusTime(time.Now())
}

func (w *customWatcher) markFullGroupApplied(items []changedItem, snaps map[string]contentSnap) {
	seen := make(map[string]struct{}, len(items)+len(w.targets))
	for _, item := range items {
		seen[item.target.name] = struct{}{}
		w.markApplied(item)
	}
	for _, t := range w.targets {
		if !w.isFullOxiTarget(t) {
			continue
		}
		if _, already := seen[t.name]; already {
			continue
		}
		if snap, ok := snaps[t.name]; ok {
			w.markApplied(changedItem{target: t, snap: snap})
		}
	}
}

func (w *customWatcher) applyChanges(ctx context.Context, changed []changedItem, snaps map[string]contentSnap, groupHash [sha256.Size]byte, oxiSyncDue bool) bool {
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
	reloaded := false

	if unboundItem != nil {
		var ubReloaded bool
		unboundLocalChanged, ubReloaded = w.reloadUnbound(ctx, *unboundItem, !needOxiFull)
		if ubReloaded {
			reloaded = true
		}
		if ctx.Err() != nil {
			return reloaded
		}
		if unboundLocalChanged {
			w.oxiSyncPending = true
			w.oxiSyncRetryAt = time.Time{}
			w.oxiSyncRetryBackoff = 0
			needOxiFull = true
		}
	}

	if len(fullTargets) > 0 {
		if w.reloadOxiDNSFull(ctx, fullTargets, snaps, groupHash, false) {
			reloaded = true
		}
		if ctx.Err() != nil {
			return reloaded
		}
		if w.oxiSyncPending && w.hasFailedFullGroup {
			if w.reloadOxiDNSFull(ctx, nil, snaps, groupHash, true) {
				reloaded = true
			}
			if ctx.Err() != nil {
				return reloaded
			}
		}
	} else if w.oxiSyncPending && (unboundLocalChanged || oxiSyncDue) {
		if w.reloadOxiDNSFull(ctx, nil, snaps, groupHash, true) {
			reloaded = true
		}
		if ctx.Err() != nil {
			return reloaded
		}
	}
	if len(providerItems) > 0 {
		if w.reloadOxiDNSProviders(ctx, providerItems) {
			reloaded = true
		}
	}
	return reloaded
}

func (w *customWatcher) reloadUnbound(ctx context.Context, item changedItem, allowCacheClear bool) (bool, bool) {
	reloadCtx, cancel := context.WithTimeout(ctx, w.reloadTimeout)
	defer cancel()

	localChanged, err := render.StageAndValidateUnbound(reloadCtx, w.cfg, w.paths.UnboundConf)
	if err != nil {
		if ctx.Err() != nil {
			return false, false
		}
		if render.IsValidationFailure(err) {
			w.markValidationFailed(item, err.Error())
			w.logf("unbound_custom.conf validation failed (keeping active config): %v", err)
			return false, false
		}
		w.scheduleRetry(item, err.Error())
		w.logf("unbound_custom.conf validation transient error (will retry): %v", err)
		return false, false
	}

	if err := sendControlReq(ctx, w.sighupUnboundCh, false); err != nil {
		if ctx.Err() != nil {
			return false, false
		}
		w.scheduleRetry(item, err.Error())
		w.logf("unbound SIGHUP failed (will retry): %v", err)
		return false, false
	}

	unboundReady := true
	if w.unboundReadyCheck != nil && w.unboundAddr != "" {
		if !sleepContext(reloadCtx, unboundReloadSettle) {
			return false, false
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
		w.apiMu.Lock()
		var cacheErr error
		if w.cfg.APIEnable {
			if baseURL, err := oxiDNSAPIBaseURL(w.cfg.APIListen); err == nil {
				_, cacheErr = flushActiveOxiDNSCaches(reloadCtx, w.httpClient, w.cfg, baseURL)
			}
		} else {
			cacheErr = sendControlReq(ctx, w.restartOxiCh, false)
		}
		w.apiMu.Unlock()
		if cacheErr != nil {
			if ctx.Err() != nil {
				return false, false
			}
			w.markApplied(item)
			if w.cfg.APIEnable {
				w.logf("reloaded unbound_custom.conf via SIGHUP (cache flush failed: %v)", cacheErr)
			} else {
				w.logf("reloaded unbound_custom.conf via SIGHUP (oxidns cache-clear restart failed: %v)", cacheErr)
			}
			return false, true
		}
	}

	w.markApplied(item)
	w.logf("reloaded unbound_custom.conf via SIGHUP")
	return localChanged, true
}

func (w *customWatcher) reloadOxiDNSProviders(ctx context.Context, items []changedItem) bool {
	reloadCtx, cancel := context.WithTimeout(ctx, w.reloadTimeout)
	defer cancel()

	baseURL, err := oxiDNSAPIBaseURL(w.cfg.APIListen)
	if err != nil {
		for _, item := range items {
			w.scheduleRetry(item, err.Error())
		}
		w.logf("provider reload failed (keeping active rules): %v", err)
		return false
	}

	var succeededTags []string
	for _, item := range items {
		if err := render.StageAndValidateProviderFile(reloadCtx, w.cfg, item.target.name); err != nil {
			if ctx.Err() != nil {
				return len(succeededTags) > 0
			}
			if render.IsValidationFailure(err) {
				w.markValidationFailed(item, err.Error())
				w.logf("%s validation failed (keeping active rules): %v", item.target.name, err)
				continue
			}
			w.scheduleRetry(item, err.Error())
			w.logf("%s validation transient error (will retry): %v", item.target.name, err)
			continue
		}

		w.apiMu.Lock()
		status, reloadErr := reloadOxiDNSProvider(reloadCtx, w.httpClient, w.cfg, baseURL, item.target.providerTag)
		if reloadErr != nil {
			if rbErr := render.RollbackProviderFile(w.cfg, item.target.name); rbErr == nil && status == 0 && ctx.Err() == nil {
				rbCtx, rbCancel := context.WithTimeout(ctx, w.reloadTimeout)
				_, _ = reloadOxiDNSProvider(rbCtx, w.httpClient, w.cfg, baseURL, item.target.providerTag)
				rbCancel()
			}
		}
		w.apiMu.Unlock()

		if reloadErr != nil {
			if ctx.Err() != nil {
				return len(succeededTags) > 0
			}
			if status == http.StatusBadRequest {
				w.markValidationFailed(item, reloadErr.Error())
				w.logf("provider reload rejected %s (keeping active rules): %v", item.target.name, reloadErr)
				continue
			}
			w.scheduleRetry(item, reloadErr.Error())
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
		return false
	}

	w.apiMu.Lock()
	_, flushErr := flushActiveOxiDNSCaches(reloadCtx, w.httpClient, w.cfg, baseURL)
	w.apiMu.Unlock()
	if flushErr != nil {
		if ctx.Err() != nil {
			return true
		}
		w.logf("hot-reloaded providers %v (cache flush failed: %v)", succeededTags, flushErr)
		return true
	}
	w.logf("hot-reloaded providers %v and flushed cache", succeededTags)
	return true
}

func (w *customWatcher) reloadOxiDNSFull(ctx context.Context, items []changedItem, snaps map[string]contentSnap, groupHash [sha256.Size]byte, fromActive bool) bool {
	reloadCtx, cancel := context.WithTimeout(ctx, w.reloadTimeout)
	defer cancel()

	retryFailure := func(errMsg string) {
		if fromActive {
			w.scheduleOxiSyncRetry(groupHash)
		} else {
			w.scheduleFullGroupRetry(items, groupHash, errMsg)
		}
	}

	for attempt := range 2 {
		startGen := loadRulesGen(w.rulesGen)

		var (
			staged   *render.StagedOxiDNS
			stageErr error
		)
		if fromActive {
			staged, stageErr = render.PrepareStagedOxiDNSFromActive(reloadCtx, w.cfg, w.paths.OxiDNSYAML)
		} else {
			staged, stageErr = render.PrepareStagedOxiDNS(reloadCtx, w.cfg, w.paths.OxiDNSYAML)
		}
		if stageErr != nil {
			if ctx.Err() != nil {
				return false
			}
			if loadRulesGen(w.rulesGen) != startGen {
				w.apiMu.Lock()
				w.apiMu.Unlock()
				if attempt == 0 {
					w.logf("rules updated during oxidns config staging failure; re-staging against current rules")
					continue
				}
				retryFailure("rules updated during config staging")
				w.logf("oxidns config staging preempted by concurrent rule updates (will retry)")
				return false
			}
			if fromActive {
				w.scheduleOxiSyncRetry(groupHash)
				w.logf("oxidns local-domain sync validation failed (will retry with backoff): %v", stageErr)
				return false
			}
			if render.IsValidationFailure(stageErr) {
				w.markFullGroupValidationFailed(items, groupHash, stageErr.Error())
				w.logf("oxidns config validation failed (keeping active config): %v", stageErr)
				return false
			}
			w.scheduleFullGroupRetry(items, groupHash, stageErr.Error())
			w.logf("oxidns config validation transient error (will retry): %v", stageErr)
			return false
		}

		w.apiMu.Lock()
		if loadRulesGen(w.rulesGen) == startGen {
			return w.applyStagedOxiDNSLocked(ctx, reloadCtx, staged, items, snaps, groupHash, fromActive, retryFailure)
		}
		w.apiMu.Unlock()
		_ = staged.Close()
		if attempt == 0 {
			w.logf("rules updated during oxidns config staging; re-staging against updated rules")
		}
	}

	retryFailure("rules updated during config staging")
	w.logf("oxidns config staging preempted by concurrent rule updates (will retry)")
	return false
}

func (w *customWatcher) applyStagedOxiDNSLocked(
	ctx context.Context,
	reloadCtx context.Context,
	staged *render.StagedOxiDNS,
	items []changedItem,
	snaps map[string]contentSnap,
	groupHash [sha256.Size]byte,
	fromActive bool,
	retryFailure func(string),
) bool {
	reloadAttempted := false
	defer func() {
		if reloadAttempted && w.onOxiDNSReload != nil {
			w.onOxiDNSReload()
		}
	}()
	defer w.apiMu.Unlock()
	defer staged.Close()

	if err := staged.Promote(w.cfg); err != nil {
		if ctx.Err() != nil {
			return false
		}
		retryFailure(err.Error())
		w.logf("oxidns config promotion failed (will retry): %v", err)
		return false
	}
	_ = staged.Close()

	if w.cfg.APIEnable {
		baseURL, err := oxiDNSAPIBaseURL(w.cfg.APIListen)
		if err != nil {
			_ = render.RollbackOxiDNS(w.cfg, w.paths.OxiDNSYAML)
			retryFailure(err.Error())
			w.logf("oxidns reload via /api/reload failed (rolled back): %v", err)
			return false
		}
		beforeStatus, hasBefore := w.fetchReloadStatus(reloadCtx, baseURL)
		reloadAttempted = true
		status, body, err := doOxiDNSAPIRequest(reloadCtx, w.httpClient, w.cfg, http.MethodPost, baseURL+"/api/reload")
		if err != nil {
			w.rollbackAndResyncOxiDNSLocked(ctx, baseURL, err)
			if ctx.Err() != nil {
				return false
			}
			retryFailure(err.Error())
			w.logf("oxidns reload via /api/reload failed (rolled back, will retry): %v", err)
			return false
		}
		if status < 200 || status >= 300 {
			_ = render.RollbackOxiDNS(w.cfg, w.paths.OxiDNSYAML)
			errMsg := fmt.Sprintf("HTTP %d: %s", status, body)
			if status == http.StatusBadRequest && !fromActive {
				w.markFullGroupValidationFailed(items, groupHash, errMsg)
			} else {
				retryFailure(errMsg)
			}
			w.logf("oxidns reload via /api/reload failed (rolled back): HTTP %d: %s", status, body)
			return false
		}
		if status == http.StatusAccepted {
			if err := w.confirmAsyncReload(reloadCtx, baseURL, beforeStatus, hasBefore); err != nil {
				w.rollbackAndResyncOxiDNSLocked(ctx, baseURL, err)
				if ctx.Err() != nil {
					return false
				}
				retryFailure(err.Error())
				w.logf("oxidns async /api/reload did not stabilize (rolled back, will retry): %v", err)
				return false
			}
		}
		w.oxiSyncPending = false
		w.oxiSyncRetryAt = time.Time{}
		w.oxiSyncRetryBackoff = 0
		if !fromActive {
			w.hasFailedFullGroup = false
			w.markFullGroupApplied(items, snaps)
			if err := render.SaveLastKnownGoodOxiDNS(w.cfg); err != nil {
				w.logf("warning: failed to persist last-known-good oxidns snapshot: %v", err)
			}
		}
		w.logf("hot-reloaded oxidns config via /api/reload")
		return true
	}

	rollbackOxi := func() error {
		return render.RollbackOxiDNS(w.cfg, w.paths.OxiDNSYAML)
	}
	restartErr := sendControlReqWithRollback(ctx, w.restartOxiCh, rollbackOxi)
	if restartErr != nil {
		if ctx.Err() != nil {
			return false
		}
		if render.IsValidationFailure(restartErr) {
			if fromActive {
				retryFailure(restartErr.Error())
				w.logf("oxidns restart rolled back while syncing local domains (will retry with backoff): %v", restartErr)
				return false
			}
			w.markFullGroupValidationFailed(items, groupHash, restartErr.Error())
			w.logf("oxidns restart rolled back to previous config (fix custom rules to retry): %v", restartErr)
			return false
		}
		retryFailure(restartErr.Error())
		w.logf("oxidns restart failed (keeping previous config, will retry): %v", restartErr)
		return false
	}
	w.oxiSyncPending = false
	w.oxiSyncRetryAt = time.Time{}
	w.oxiSyncRetryBackoff = 0
	if !fromActive {
		w.hasFailedFullGroup = false
		w.markFullGroupApplied(items, snaps)
		if err := render.SaveLastKnownGoodOxiDNS(w.cfg); err != nil {
			w.logf("warning: failed to persist last-known-good oxidns snapshot: %v", err)
		}
	}
	w.logf("restarted oxidns with updated config")
	return true
}

func (w *customWatcher) rollbackAndResyncOxiDNSLocked(ctx context.Context, baseURL string, cause error) {
	if rbErr := render.RollbackOxiDNS(w.cfg, w.paths.OxiDNSYAML); rbErr != nil {
		if ctx.Err() == nil {
			w.logf("warning: failed to roll back oxidns files after %v: %v", cause, rbErr)
		}
		return
	}
	if ctx.Err() != nil {
		return
	}
	resyncErr := w.reapplyRolledBackOxiDNSLocked(ctx, baseURL)
	if resyncErr == nil {
		w.logf("reloaded previous oxidns config via /api/reload after rollback")
		return
	}
	if ctx.Err() != nil {
		return
	}
	if w.restartOxiCh != nil {
		w.logf("rollback /api/reload failed (%v); restarting oxidns with previous config", resyncErr)
		if rstErr := sendControlReq(ctx, w.restartOxiCh, false); rstErr != nil && ctx.Err() == nil {
			w.logf("warning: oxidns restart after rollback reload failure failed: %v", rstErr)
		}
		return
	}
	w.logf("warning: rollback /api/reload failed: %v", resyncErr)
}

func (w *customWatcher) reapplyRolledBackOxiDNSLocked(ctx context.Context, baseURL string) error {
	rbCtx, rbCancel := context.WithTimeout(ctx, w.reloadTimeout)
	defer rbCancel()

	pollStep := asyncReloadPollStep
	if w.reloadSettle > 0 && w.reloadSettle < pollStep {
		pollStep = w.reloadSettle
	}

	for {
		if err := rbCtx.Err(); err != nil {
			return err
		}
		beforeStatus, hasBefore := w.fetchReloadStatus(rbCtx, baseURL)
		if hasBefore && (beforeStatus.Pending || beforeStatus.InProgress) {
			if !sleepContext(rbCtx, pollStep) {
				return rbCtx.Err()
			}
			continue
		}

		status, body, err := doOxiDNSAPIRequest(rbCtx, w.httpClient, w.cfg, http.MethodPost, baseURL+"/api/reload")
		if err != nil {
			return err
		}
		if status == http.StatusConflict {
			if !sleepContext(rbCtx, pollStep) {
				return rbCtx.Err()
			}
			continue
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("HTTP %d: %s", status, body)
		}
		if status == http.StatusAccepted {
			return w.confirmAsyncReload(rbCtx, baseURL, beforeStatus, hasBefore)
		}
		return nil
	}
}

func loadRulesGen(g *atomic.Uint64) uint64 {
	if g == nil {
		return 0
	}
	return g.Load()
}

func bumpRulesGen(g *atomic.Uint64) {
	if g != nil {
		g.Add(1)
	}
}

func (w *customWatcher) fetchReloadStatus(ctx context.Context, baseURL string) (reloadStatusResp, bool) {
	status, body, err := doOxiDNSAPIRequest(ctx, w.httpClient, w.cfg, http.MethodGet, baseURL+"/api/reload/status")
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
		if err := sendControlReq(ctx, w.checkOxiAliveCh, false); err != nil {
			return err
		}

		status, body, err := doOxiDNSAPIRequest(ctx, w.httpClient, w.cfg, http.MethodGet, baseURL+"/api/reload/status")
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

	if err := sendControlReq(ctx, w.checkOxiAliveCh, false); err != nil {
		return err
	}
	status, body, err := doOxiDNSAPIRequest(ctx, w.httpClient, w.cfg, http.MethodGet, baseURL+"/api/readyz")
	if err != nil {
		return fmt.Errorf("readyz after reload: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("readyz after reload: HTTP %d: %s", status, body)
	}
	return nil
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
