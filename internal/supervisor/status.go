package supervisor

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/render"
)

const (
	StatusFileName        = "status.json"
	BootModeNormal        = "normal"
	BootModeLKGFallback   = "lkg_fallback"
	StateHealthy          = "healthy"
	StateDegraded         = "degraded"
	FileStateOK           = "ok"
	FileStateRejected     = "rejected"
	FileStateRetryPending = "retry_pending"
	SOCKS5ActivePrimary   = "primary"
	SOCKS5ActiveBackup    = "backup"
)

type FileReloadStatus struct {
	State     string `json:"state"`
	Error     string `json:"error,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type RuntimeStatus struct {
	Healthy                 bool                        `json:"healthy"`
	State                   string                      `json:"state"`
	DegradedReasons         []string                    `json:"degraded_reasons,omitempty"`
	BootMode                string                      `json:"boot_mode"`
	LKGActive               bool                        `json:"lkg_active"`
	LKGReason               string                      `json:"lkg_reason,omitempty"`
	LKGFiles                []string                    `json:"lkg_files,omitempty"`
	StartedAt               string                      `json:"started_at"`
	UpdatedAt               string                      `json:"updated_at"`
	ControllerPID           int                         `json:"controller_pid"`
	UnboundPID              int                         `json:"unbound_pid,omitempty"`
	OxiDNSPID               int                         `json:"oxidns_pid,omitempty"`
	SwapCurrentBytes        *int64                      `json:"swap_current_bytes,omitempty"`
	WatchCustom             bool                        `json:"watch_custom"`
	LastScanAt              string                      `json:"last_scan_at,omitempty"`
	LastReloadAt            string                      `json:"last_reload_at,omitempty"`
	LastReloadTrigger       string                      `json:"last_reload_trigger,omitempty"`
	CustomFiles             map[string]FileReloadStatus `json:"custom_files,omitempty"`
	LastRuleUpdateAt        string                      `json:"last_rule_update_at,omitempty"`
	LastRuleSuccessAt       string                      `json:"last_rule_success_at,omitempty"`
	ConsecutiveRuleFailures int                         `json:"consecutive_rule_failures,omitempty"`
	LastRuleError           string                      `json:"last_rule_error,omitempty"`
	SOCKS5Active            string                      `json:"socks5_active,omitempty"`
	SOCKS5LastChangeAt      string                      `json:"socks5_last_change_at,omitempty"`
}

func StatusFilePath(runDir string) string {
	return filepath.Join(runDir, StatusFileName)
}

func ReadRuntimeStatus(runDir string) (RuntimeStatus, error) {
	path := StatusFilePath(runDir)
	raw, err := os.ReadFile(path)
	if err != nil {
		return RuntimeStatus{}, fmt.Errorf("read %s: %w", path, err)
	}
	var st RuntimeStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return RuntimeStatus{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if strings.TrimSpace(st.State) == "" {
		return RuntimeStatus{}, fmt.Errorf("parse %s: missing required state field", path)
	}
	return st, nil
}

func (st RuntimeStatus) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(st, "", "  ")
}

func (st RuntimeStatus) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "state: %s (healthy=%t)\n", st.State, st.Healthy)
	if len(st.DegradedReasons) > 0 {
		fmt.Fprintf(&b, "degraded_reasons: %s\n", strings.Join(st.DegradedReasons, ", "))
	}
	bootMode := st.BootMode
	if bootMode == "" {
		bootMode = BootModeNormal
	}
	fmt.Fprintf(&b, "boot_mode: %s (lkg_active=%t)\n", bootMode, st.LKGActive)
	if st.LKGReason != "" {
		fmt.Fprintf(&b, "lkg_reason: %s\n", st.LKGReason)
	}
	if len(st.LKGFiles) > 0 {
		fmt.Fprintf(&b, "lkg_files: %s\n", strings.Join(st.LKGFiles, ", "))
	}
	fmt.Fprintf(&b, "pids: controller=%d unbound=%d oxidns=%d\n", st.ControllerPID, st.UnboundPID, st.OxiDNSPID)
	if st.SwapCurrentBytes != nil {
		fmt.Fprintf(&b, "swap_current_bytes: %d\n", *st.SwapCurrentBytes)
	}
	fmt.Fprintf(&b, "watch_custom: %t\n", st.WatchCustom)
	if st.StartedAt != "" {
		fmt.Fprintf(&b, "started_at: %s\n", st.StartedAt)
	}
	if st.UpdatedAt != "" {
		fmt.Fprintf(&b, "updated_at: %s\n", st.UpdatedAt)
	}
	if st.LastScanAt != "" {
		fmt.Fprintf(&b, "last_scan_at: %s\n", st.LastScanAt)
	}
	if st.LastReloadAt != "" {
		if st.LastReloadTrigger != "" {
			fmt.Fprintf(&b, "last_reload_at: %s (trigger=%s)\n", st.LastReloadAt, st.LastReloadTrigger)
		} else {
			fmt.Fprintf(&b, "last_reload_at: %s\n", st.LastReloadAt)
		}
	}
	if st.LastRuleUpdateAt != "" {
		fmt.Fprintf(&b, "last_rule_update_at: %s\n", st.LastRuleUpdateAt)
	}
	if st.LastRuleSuccessAt != "" {
		fmt.Fprintf(&b, "last_rule_success_at: %s\n", st.LastRuleSuccessAt)
	}
	if st.ConsecutiveRuleFailures > 0 {
		fmt.Fprintf(&b, "consecutive_rule_failures: %d\n", st.ConsecutiveRuleFailures)
	}
	if st.LastRuleError != "" {
		fmt.Fprintf(&b, "last_rule_error: %s\n", st.LastRuleError)
	}
	if st.SOCKS5Active != "" {
		if st.SOCKS5LastChangeAt != "" {
			fmt.Fprintf(&b, "socks5_active: %s (last_change_at=%s)\n", st.SOCKS5Active, st.SOCKS5LastChangeAt)
		} else {
			fmt.Fprintf(&b, "socks5_active: %s\n", st.SOCKS5Active)
		}
	}
	if len(st.CustomFiles) > 0 {
		fmt.Fprintln(&b, "custom_files:")
		names := make([]string, 0, len(st.CustomFiles))
		for name := range st.CustomFiles {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			fs := st.CustomFiles[name]
			if fs.Error != "" {
				fmt.Fprintf(&b, "  %s: %s (%s)\n", name, fs.State, fs.Error)
			} else {
				fmt.Fprintf(&b, "  %s: %s\n", name, fs.State)
			}
		}
	}
	return b.String()
}

type statusStore struct {
	mu             sync.Mutex
	path           string
	state          RuntimeStatus
	oxiSyncPending bool
	logOut         io.Writer
}

func newStatusStore(runDir string, paths render.RenderedPaths, controllerPID int, watchCustom bool, logOut io.Writer) *statusStore {
	if runDir == "" {
		return nil
	}
	bootMode := paths.BootMode
	if bootMode == "" {
		bootMode = BootModeNormal
	}
	lkgActive := bootMode == BootModeLKGFallback
	var (
		lkgReason string
		lkgFiles  []string
	)
	if lkgActive {
		lkgReason = config.RedactSecretsInText(strings.TrimSpace(paths.LKGReason))
		if len(paths.LKGFiles) > 0 {
			lkgFiles = append([]string(nil), paths.LKGFiles...)
			slices.Sort(lkgFiles)
		}
	}
	return &statusStore{
		path:   StatusFilePath(runDir),
		logOut: logOut,
		state: RuntimeStatus{
			BootMode:      bootMode,
			LKGActive:     lkgActive,
			LKGReason:     lkgReason,
			LKGFiles:      lkgFiles,
			ControllerPID: controllerPID,
			WatchCustom:   watchCustom,
		},
	}
}

func (s *statusStore) InitAndWrite(now time.Time, unboundPID, oxidnsPID int) error {
	return s.InitAndWriteWithFiles(now, unboundPID, oxidnsPID, nil)
}

func (s *statusStore) InitAndWriteWithFiles(
	now time.Time,
	unboundPID, oxidnsPID int,
	fileStates map[string]FileReloadStatus,
) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := formatStatusTime(now)
	s.state.StartedAt = ts
	s.state.UpdatedAt = ts
	s.state.UnboundPID = unboundPID
	s.state.OxiDNSPID = oxidnsPID
	if len(fileStates) > 0 {
		s.state.CustomFiles = cloneAndRedactFileStates(fileStates)
	}
	s.recomputeDerivedLocked()
	return s.writeLocked()
}

func (s *statusStore) SetInitialSOCKS5Active(active string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.SOCKS5Active = strings.TrimSpace(active)
}

func (s *statusStore) SetSOCKS5Active(now time.Time, active string) error {
	if s == nil {
		return nil
	}
	active = strings.TrimSpace(active)
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state.SOCKS5Active == active {
		return nil
	}
	ts := formatStatusTime(now)
	s.state.SOCKS5Active = active
	s.state.SOCKS5LastChangeAt = ts
	s.state.UpdatedAt = ts
	return s.writeLocked()
}

func (s *statusStore) SetOxiDNSPID(now time.Time, pid int) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.state.OxiDNSPID = pid
	s.state.UpdatedAt = formatStatusTime(now)
	return s.writeLocked()
}

func (s *statusStore) UpdateCustomState(
	now time.Time,
	trigger string,
	reloaded bool,
	oxiSyncPending bool,
	allAppliedMatchDisk bool,
	fileStates map[string]FileReloadStatus,
) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := formatStatusTime(now)
	s.state.UpdatedAt = ts
	s.state.LastScanAt = ts
	if reloaded {
		s.state.LastReloadAt = ts
		s.state.LastReloadTrigger = trigger
	}
	s.oxiSyncPending = oxiSyncPending
	if len(fileStates) > 0 {
		s.state.CustomFiles = cloneAndRedactFileStates(fileStates)
	}
	if s.state.LKGActive && allAppliedMatchDisk && !s.oxiSyncPending && !hasDegradedCustomFiles(s.state.CustomFiles) {
		s.state.LKGActive = false
	}
	s.recomputeDerivedLocked()
	return s.writeLocked()
}

func (s *statusStore) RecordRuleUpdate(now time.Time, errText string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := formatStatusTime(now)
	s.state.UpdatedAt = ts
	s.state.LastRuleUpdateAt = ts
	redacted := config.RedactSecretsInText(strings.TrimSpace(errText))
	if redacted == "" {
		s.state.LastRuleSuccessAt = ts
		s.state.ConsecutiveRuleFailures = 0
		s.state.LastRuleError = ""
	} else {
		s.state.ConsecutiveRuleFailures++
		s.state.LastRuleError = redacted
	}
	return s.writeLocked()
}

func (s *statusStore) IsLKGActive() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.LKGActive
}

func (s *statusStore) recomputeDerivedLocked() {
	var reasons []string
	if s.state.LKGActive {
		reasons = append(reasons, "lkg_fallback")
	}
	if s.oxiSyncPending {
		reasons = append(reasons, "oxidns_local_sync_pending")
	}
	for name, fs := range s.state.CustomFiles {
		switch fs.State {
		case FileStateRejected:
			reasons = append(reasons, "custom_file_rejected:"+name)
		case FileStateRetryPending:
			reasons = append(reasons, "custom_file_retry:"+name)
		}
	}
	slices.Sort(reasons)
	s.state.DegradedReasons = reasons
	if len(reasons) == 0 {
		s.state.Healthy = true
		s.state.State = StateHealthy
	} else {
		s.state.Healthy = false
		s.state.State = StateDegraded
	}
}

func (s *statusStore) writeLocked() error {
	encoded, err := s.state.FormatJSON()
	if err != nil {
		if s.logOut != nil {
			fmt.Fprintf(s.logOut, "[supervisor] warning: failed to marshal status.json: %v\n", err)
		}
		return err
	}
	encoded = append(encoded, '\n')
	if err := writeStatusAtomic(s.path, encoded); err != nil {
		if s.logOut != nil {
			fmt.Fprintf(s.logOut, "[supervisor] warning: failed to write %s: %v\n", s.path, err)
		}
		return err
	}
	return nil
}

func cloneAndRedactFileStates(fileStates map[string]FileReloadStatus) map[string]FileReloadStatus {
	copied := make(map[string]FileReloadStatus, len(fileStates))
	for name, fs := range fileStates {
		st := fs.State
		if st == "" {
			st = FileStateOK
		}
		copied[name] = FileReloadStatus{
			State:     st,
			Error:     config.RedactSecretsInText(strings.TrimSpace(fs.Error)),
			UpdatedAt: fs.UpdatedAt,
		}
	}
	return copied
}

func hasDegradedCustomFiles(files map[string]FileReloadStatus) bool {
	for _, fs := range files {
		if fs.State != "" && fs.State != FileStateOK {
			return true
		}
	}
	return false
}

func formatStatusTime(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func writeStatusAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-status-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ReadCgroupV2SwapCurrentBytes(pid int) (int64, bool) {
	if runtime.GOOS != "linux" {
		return 0, false
	}
	return readCgroupV2SwapCurrentBytesFrom("/proc", "/sys/fs/cgroup", pid)
}

func readCgroupV2SwapCurrentBytesFrom(procRoot, cgroupRoot string, pid int) (int64, bool) {
	if pid <= 0 {
		return 0, false
	}
	cgRaw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return 0, false
	}
	relPath, ok := parseCgroupV2RelPath(string(cgRaw))
	if !ok {
		return 0, false
	}
	swapPath := filepath.Join(cgroupRoot, "memory.swap.current")
	if relPath != "" {
		swapPath = filepath.Join(cgroupRoot, relPath, "memory.swap.current")
	}
	raw, err := os.ReadFile(swapPath)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func parseCgroupV2RelPath(raw string) (string, bool) {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		rel := strings.TrimSpace(strings.TrimPrefix(line, "0::"))
		if rel == "" || strings.ContainsRune(rel, '\x00') {
			return "", false
		}
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" {
			return "", true
		}
		for _, seg := range strings.Split(rel, "/") {
			if seg == ".." {
				return "", false
			}
		}
		cleanRel := filepath.Clean(rel)
		if cleanRel == "." {
			return "", true
		}
		if cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || filepath.IsAbs(cleanRel) {
			return "", false
		}
		return cleanRel, true
	}
	return "", false
}
