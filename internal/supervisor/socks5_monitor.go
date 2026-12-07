package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/render"
)

const (
	defaultSOCKS5ProbeInterval    = 5 * time.Second
	defaultSOCKS5ProbeTimeout     = 2 * time.Second
	defaultSOCKS5ConfirmDelay     = 1 * time.Second
	defaultSOCKS5APITimeout       = 2 * time.Second
	defaultSOCKS5FailThreshold    = 2
	defaultSOCKS5RecoverThreshold = 3

	matcherModeNormal     = "normal"
	matcherModeAlwaysTrue = "always_true"
)

type socks5Monitor struct {
	cfg              config.Config
	logOut           io.Writer
	apiMu            *sync.Mutex
	apiClient        *http.Client
	status           *statusStore
	probeFn          func(ctx context.Context, rawProxy string, timeout time.Duration) error
	now              func() time.Time
	probeInterval    time.Duration
	probeTimeout     time.Duration
	confirmDelay     time.Duration
	apiTimeout       time.Duration
	failThreshold    int
	recoverThreshold int
	kickCh           chan struct{}

	desiredBackup     atomic.Bool
	appliedBackup     bool
	failStreak        int
	recoverStreak     int
	loggedPrimaryDown bool
	loggedBothDown    bool
	loggedSyncErr     bool
}

func newSOCKS5Monitor(
	cfg config.Config,
	logOut io.Writer,
	apiMu *sync.Mutex,
	status *statusStore,
) *socks5Monitor {
	if apiMu == nil {
		apiMu = &sync.Mutex{}
	}
	return &socks5Monitor{
		cfg:              cfg,
		logOut:           logOut,
		apiMu:            apiMu,
		apiClient:        newOxiDNSAPIClient(),
		status:           status,
		probeFn:          probeSOCKS5Handshake,
		now:              time.Now,
		probeInterval:    defaultSOCKS5ProbeInterval,
		probeTimeout:     defaultSOCKS5ProbeTimeout,
		confirmDelay:     defaultSOCKS5ConfirmDelay,
		apiTimeout:       defaultSOCKS5APITimeout,
		failThreshold:    defaultSOCKS5FailThreshold,
		recoverThreshold: defaultSOCKS5RecoverThreshold,
		kickCh:           make(chan struct{}, 1),
	}
}

func (m *socks5Monitor) PreferBackup() bool {
	if m == nil {
		return false
	}
	return m.desiredBackup.Load()
}

func (m *socks5Monitor) Kick() {
	if m == nil {
		return
	}
	select {
	case m.kickCh <- struct{}{}:
	default:
	}
}

func (m *socks5Monitor) run(ctx context.Context) {
	if tr, ok := m.apiClient.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}

	m.step(ctx)
	if ctx.Err() != nil {
		return
	}

	interval := m.effectiveProbeInterval()
	timer := time.NewTimer(interval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.kickCh:
			m.reconcileMode(ctx)
		case <-timer.C:
			m.step(ctx)
			if ctx.Err() != nil {
				return
			}
			timer.Reset(interval)
		}
	}
}

func (m *socks5Monitor) step(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	primaryErr := m.probe(ctx, m.cfg.SOCKS5)
	if ctx.Err() != nil {
		return
	}

	if !m.desiredBackup.Load() {
		if primaryErr == nil {
			m.failStreak = 0
			m.loggedPrimaryDown = false
			m.loggedBothDown = false
			m.reconcileMode(ctx)
			return
		}

		m.failStreak++
		if !m.loggedPrimaryDown {
			m.loggedPrimaryDown = true
			m.logf("warning: primary SOCKS5 %s probe failed (%s)", socks5DisplayAddr(m.cfg.SOCKS5), formatSOCKS5ProbeError(primaryErr))
		}

		if m.failStreak < m.effectiveFailThreshold() {
			if !m.sleepOrKick(ctx, m.effectiveConfirmDelay()) {
				return
			}
			confirmErr := m.probe(ctx, m.cfg.SOCKS5)
			if ctx.Err() != nil {
				return
			}
			if confirmErr == nil {
				m.failStreak = 0
				m.loggedPrimaryDown = false
				m.loggedBothDown = false
				m.reconcileMode(ctx)
				return
			}
			m.failStreak++
		}

		if m.failStreak < m.effectiveFailThreshold() {
			m.reconcileMode(ctx)
			return
		}

		backup := m.cfg.EffectiveSOCKS5Fallback()
		if backup == "" {
			return
		}
		backupErr := m.probe(ctx, backup)
		if ctx.Err() != nil {
			return
		}
		if backupErr != nil {
			if !m.loggedBothDown {
				m.loggedBothDown = true
				m.logf("warning: backup SOCKS5 %s is also unreachable (%s); keeping primary route", socks5DisplayAddr(backup), formatSOCKS5ProbeError(backupErr))
			}
			m.reconcileMode(ctx)
			return
		}

		m.desiredBackup.Store(true)
		m.recoverStreak = 0
		m.loggedBothDown = false
		m.applyDesiredMode(ctx)
		return
	}

	if primaryErr == nil {
		m.recoverStreak++
		if m.recoverStreak >= m.effectiveRecoverThreshold() {
			m.desiredBackup.Store(false)
			m.failStreak = 0
			m.recoverStreak = 0
			m.loggedPrimaryDown = false
			m.loggedBothDown = false
			m.applyDesiredMode(ctx)
			return
		}
	} else {
		m.recoverStreak = 0
	}

	m.reconcileMode(ctx)
}

func (m *socks5Monitor) sleepOrKick(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-m.kickCh:
			m.reconcileMode(ctx)
		case <-timer.C:
			return ctx.Err() == nil
		}
	}
}

func (m *socks5Monitor) reconcileMode(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	baseURL, err := oxiDNSAPIBaseURL(m.cfg.APIListen)
	if err != nil {
		m.logSyncErrorOnce(err)
		return
	}

	desired := m.desiredBackup.Load()
	wantMode := desiredMatcherMode(desired)

	getCtx, cancel := context.WithTimeout(ctx, m.effectiveAPITimeout())
	gotMode, _, err := getOxiDNSMatcherMode(getCtx, m.apiClient, m.cfg, baseURL, render.SOCKS5UseBackupMatcherTag)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			m.logSyncErrorOnce(err)
		}
		return
	}

	if gotMode == wantMode {
		m.loggedSyncErr = false
		if m.appliedBackup != desired {
			m.recordAppliedTransition(desired, false)
		}
		return
	}

	m.syncModeLocked(ctx, baseURL)
}

func (m *socks5Monitor) applyDesiredMode(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	baseURL, err := oxiDNSAPIBaseURL(m.cfg.APIListen)
	if err != nil {
		m.logSyncErrorOnce(err)
		return
	}
	m.syncModeLocked(ctx, baseURL)
}

func (m *socks5Monitor) syncModeLocked(ctx context.Context, baseURL string) {
	m.apiMu.Lock()
	defer m.apiMu.Unlock()

	if ctx.Err() != nil {
		return
	}
	desired := m.desiredBackup.Load()
	wantMode := desiredMatcherMode(desired)

	getCtx, cancel := context.WithTimeout(ctx, m.effectiveAPITimeout())
	gotMode, _, err := getOxiDNSMatcherMode(getCtx, m.apiClient, m.cfg, baseURL, render.SOCKS5UseBackupMatcherTag)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			m.logSyncErrorOnce(err)
		}
		return
	}
	if gotMode == wantMode {
		m.loggedSyncErr = false
		if m.appliedBackup != desired {
			m.recordAppliedTransition(desired, false)
		}
		return
	}

	postCtx, cancel := context.WithTimeout(ctx, m.effectiveAPITimeout())
	_, err = setOxiDNSMatcherMode(postCtx, m.apiClient, m.cfg, baseURL, render.SOCKS5UseBackupMatcherTag, wantMode)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			m.logSyncErrorOnce(err)
		}
		return
	}

	m.loggedSyncErr = false
	wasApplied := m.appliedBackup
	if wasApplied != desired {
		m.recordAppliedTransition(desired, false)
	} else {
		m.recordAppliedTransition(desired, true)
	}
}

func (m *socks5Monitor) recordAppliedTransition(useBackup bool, reapplied bool) {
	m.appliedBackup = useBackup
	primaryAddr := socks5DisplayAddr(m.cfg.SOCKS5)
	backupAddr := socks5DisplayAddr(m.cfg.EffectiveSOCKS5Fallback())
	if reapplied {
		m.logf("re-applied %s mode=%s after oxidns runtime reset (primary=%s, backup=%s)",
			render.SOCKS5UseBackupMatcherTag, desiredMatcherMode(useBackup), primaryAddr, backupAddr)
		return
	}
	if useBackup {
		m.logf("switched active overseas SOCKS5 route to backup (primary=%s, backup=%s)", primaryAddr, backupAddr)
		_ = m.status.SetSOCKS5Active(m.now().UTC(), SOCKS5ActiveBackup)
	} else {
		m.logf("restored active overseas SOCKS5 route to primary (primary=%s, backup=%s)", primaryAddr, backupAddr)
		_ = m.status.SetSOCKS5Active(m.now().UTC(), SOCKS5ActivePrimary)
	}
}

func (m *socks5Monitor) probe(ctx context.Context, rawProxy string) error {
	probeFn := m.probeFn
	if probeFn == nil {
		probeFn = probeSOCKS5Handshake
	}
	return probeFn(ctx, rawProxy, m.effectiveProbeTimeout())
}

func (m *socks5Monitor) logSyncErrorOnce(err error) {
	if m.loggedSyncErr {
		return
	}
	m.loggedSyncErr = true
	m.logf("warning: failed to sync %s runtime mode with oxidns API (will retry): %s",
		render.SOCKS5UseBackupMatcherTag, config.RedactSecretsInText(err.Error()))
}

func (m *socks5Monitor) logf(format string, args ...any) {
	if m.logOut == nil {
		return
	}
	fmt.Fprintf(m.logOut, "[socks5] "+format+"\n", args...)
}

func (m *socks5Monitor) effectiveProbeInterval() time.Duration {
	if m.probeInterval > 0 {
		return m.probeInterval
	}
	return defaultSOCKS5ProbeInterval
}

func (m *socks5Monitor) effectiveProbeTimeout() time.Duration {
	if m.probeTimeout > 0 {
		return m.probeTimeout
	}
	return defaultSOCKS5ProbeTimeout
}

func (m *socks5Monitor) effectiveConfirmDelay() time.Duration {
	if m.confirmDelay > 0 {
		return m.confirmDelay
	}
	return defaultSOCKS5ConfirmDelay
}

func (m *socks5Monitor) effectiveAPITimeout() time.Duration {
	if m.apiTimeout > 0 {
		return m.apiTimeout
	}
	return defaultSOCKS5APITimeout
}

func (m *socks5Monitor) effectiveFailThreshold() int {
	if m.failThreshold > 0 {
		return m.failThreshold
	}
	return defaultSOCKS5FailThreshold
}

func (m *socks5Monitor) effectiveRecoverThreshold() int {
	if m.recoverThreshold > 0 {
		return m.recoverThreshold
	}
	return defaultSOCKS5RecoverThreshold
}

func desiredMatcherMode(useBackup bool) string {
	if useBackup {
		return matcherModeAlwaysTrue
	}
	return matcherModeNormal
}

func socks5DisplayAddr(raw string) string {
	proxyAddr, _, _, err := parseSOCKS5DialConfig(raw)
	if err != nil {
		return "<redacted>"
	}
	return proxyAddr
}

func formatSOCKS5ProbeError(err error) string {
	if errors.Is(err, errSOCKS5AuthRejected) {
		return "auth rejected"
	}
	return config.RedactSecretsInText(err.Error())
}
