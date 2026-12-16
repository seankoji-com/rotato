package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type Manifest struct {
	TotalLoginsScanned     int             `json:"total_logins_scanned"`
	ReusedAcrossHostsCount int             `json:"reused_across_hosts_count"`
	SkippedOutOfScope      int             `json:"skipped_out_of_scope"`
	SkippedHasMFA          int             `json:"skipped_has_mfa"`
	EligibleTargetCount    int             `json:"eligible_target_count"`
	Targets                []AccountTarget `json:"targets"`
}

type AccountTarget struct {
	ReviewProtection  bool     `json:"review_protection"`
	ItemID            string   `json:"item_id"`
	VaultID           string   `json:"vault_id"`
	VaultName         string   `json:"vault_name"`
	Title             string   `json:"title"`
	PrimaryURL        string   `json:"primary_url"`
	PrimaryHost       string   `json:"primary_host"`
	RegistrableDomain string   `json:"registrable_domain"`
	ReuseHostCount    int      `json:"reuse_host_count"`
	URLs              []string `json:"urls"`
}

type StatusSummary struct {
	Counts            map[string]int        `json:"counts"`
	Total             int                   `json:"total"`
	NeedsAttention    []AttentionItem       `json:"needs_attention"`
	PasskeyCandidates []PasskeyCandidate    `json:"passkey_candidates"`
	LastRun           *RunRecord            `json:"last_run"`
	Accounts          map[string]AccountRow `json:"-"`
}

type AttentionItem struct {
	ItemID            string `json:"item_id"`
	Title             string `json:"title"`
	RegistrableDomain string `json:"registrable_domain"`
	State             string `json:"state"`
	StagedInVault     int    `json:"staged_in_vault"`
	LastReason        string `json:"last_reason"`
	UpdatedAt         string `json:"updated_at"`
}

type PasskeyCandidate struct {
	ItemID            string `json:"item_id"`
	Title             string `json:"title"`
	RegistrableDomain string `json:"registrable_domain"`
	State             string `json:"state"`
}

type RunRecord struct {
	RunID      string `json:"run_id"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
	DryRun     int    `json:"dry_run"`
	HaltReason string `json:"halt_reason"`
}

type AccountRow struct {
	ItemID           string `json:"item_id"`
	State            string `json:"state"`
	Phase            string `json:"phase"`
	StagedInVault    int    `json:"staged_in_vault"`
	TOTPEnrolled     int    `json:"totp_enrolled"`
	TOTPPending      int    `json:"totp_pending"`
	ArchivedInVault  int    `json:"archived_in_vault"`
	PasskeyAvailable int    `json:"passkey_available"`
	AttemptCount     int    `json:"attempt_count"`
	LastReason       string `json:"last_reason"`
	UpdatedAt        string `json:"updated_at"`
}

type CLIResult struct {
	Command         string `json:"command"`
	OK              bool   `json:"ok"`
	Halted          bool   `json:"halted"`
	HaltReason      string `json:"halt_reason"`
	HaltExplanation string `json:"halt_explanation"`
	Processed       int    `json:"processed"`
	Summary         string `json:"summary"`
}

func parseCLIResult(output string) (CLIResult, bool) {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "RESULT ") {
			var res CLIResult
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "RESULT ")), &res) == nil {
				return res, true
			}
		}
	}
	return CLIResult{}, false
}

type AuditEvent struct {
	TS        string `json:"ts"`
	RunID     string `json:"run_id"`
	ItemID    string `json:"item_id"`
	Phase     string `json:"phase"`
	Action    string `json:"action"`
	TargetRef string `json:"target_ref"`
	Outcome   string `json:"outcome"`
	Detail    string `json:"detail"`
}

type LiveProgress struct {
	Active bool   `json:"active"`
	Phase  string `json:"phase"`
	Done   int    `json:"done"`
	Total  int    `json:"total"`
	Label  string `json:"label"`
}

type VaultInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Backend struct {
	RepoDir  string
	StateDir string
	Manifest string
	AuditLog string
	Model    string
	Bin      string
}

func newBackend() Backend {
	home, _ := os.UserHomeDir()
	stateDir := os.Getenv("ROTATO_STATE_DIR")
	if stateDir == "" {
		stateDir = filepath.Join(home, ".local", "state", "rotato")
	}
	return Backend{
		RepoDir:  resolveRepoDir(),
		StateDir: stateDir,
		Manifest: filepath.Join(stateDir, "manifest.json"),
		AuditLog: filepath.Join(stateDir, "audit.jsonl"),
		Model:    strings.TrimSpace(os.Getenv("ROTATO_LLM_MODEL")),
		Bin:      strings.TrimSpace(os.Getenv("ROTATO_BIN")),
	}
}

func resolveRepoDir() string {
	if env := strings.TrimSpace(os.Getenv("ROTATO_REPO")); env != "" {
		return env
	}
	if exe, err := os.Executable(); err == nil {
		if realExe, err := filepath.EvalSymlinks(exe); err == nil {
			exe = realExe
		}
		// Binary may live in <repo>/tui/rotato-tui or <repo>/bin/rotato-tui
		for _, cand := range []string{
			filepath.Clean(filepath.Join(filepath.Dir(exe), "..")),
			filepath.Clean(filepath.Join(filepath.Dir(exe), "..", "..")),
		} {
			if _, err := os.Stat(filepath.Join(cand, "pyproject.toml")); err == nil {
				return cand
			}
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		for _, cand := range []string{cwd, filepath.Clean(filepath.Join(cwd, ".."))} {
			if _, err := os.Stat(filepath.Join(cand, "pyproject.toml")); err == nil {
				return cand
			}
		}
	}
	return "."
}

func (b Backend) buildCommand(cliArgs ...string) *exec.Cmd {
	fullArgs := append([]string{"--state-dir", b.StateDir}, cliArgs...)
	if b.Bin != "" {
		cmd := exec.Command(b.Bin, fullArgs...)
		cmd.Dir = b.RepoDir
		return cmd
	}
	if path, err := exec.LookPath("rotato"); err == nil {
		cmd := exec.Command(path, fullArgs...)
		cmd.Dir = b.RepoDir
		return cmd
	}
	if _, err := os.Stat(filepath.Join(b.RepoDir, "pyproject.toml")); err == nil {
		uvArgs := []string{"run", "--project", b.RepoDir, "--extra", "onepassword", "rotato"}
		uvArgs = append(uvArgs, fullArgs...)
		cmd := exec.Command("uv", uvArgs...)
		cmd.Dir = b.RepoDir
		return cmd
	}
	cmd := exec.Command("python3", append([]string{"-m", "rotato"}, fullArgs...)...)
	cmd.Dir = b.RepoDir
	return cmd
}

func (b Backend) CheckAuth() (bool, string) {
	cmd := b.buildCommand("auth-check")
	out, err := cmd.Output()
	var info struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	if json.Unmarshal(bytes.TrimSpace(out), &info) == nil {
		if info.OK {
			return true, "Connected"
		}
		if info.Message != "" {
			return false, info.Message
		}
	}
	if err != nil {
		return false, "Vault locked"
	}
	return true, "Connected"
}

func (b Backend) ListVaults() ([]VaultInfo, error) {
	cmd := b.buildCommand("vaults")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var vaults []VaultInfo
	if err := json.Unmarshal(bytes.TrimSpace(out), &vaults); err != nil {
		return nil, err
	}
	sort.Slice(vaults, func(i, j int) bool {
		return strings.ToLower(vaults[i].Name) < strings.ToLower(vaults[j].Name)
	})
	return vaults, nil
}

func (b Backend) LoadManifest() (Manifest, error) {
	raw, err := os.ReadFile(b.Manifest)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func (b Backend) LoadStatus() (StatusSummary, error) {
	dbPath := filepath.Join(b.StateDir, "state.sqlite3")
	if _, err := os.Stat(dbPath); err != nil {
		return StatusSummary{Counts: map[string]int{}, Accounts: map[string]AccountRow{}}, nil
	}
	cmd := b.buildCommand("status", "--with-accounts")
	out, err := cmd.Output()
	if err != nil {
		return StatusSummary{Counts: map[string]int{}, Accounts: map[string]AccountRow{}}, err
	}
	var payload struct {
		Summary  StatusSummary         `json:"summary"`
		Accounts map[string]AccountRow `json:"accounts"`
	}
	if err := json.Unmarshal(out, &payload); err != nil {
		return StatusSummary{Counts: map[string]int{}, Accounts: map[string]AccountRow{}}, err
	}
	if payload.Summary.Counts == nil {
		payload.Summary.Counts = map[string]int{}
	}
	if payload.Accounts == nil {
		payload.Accounts = map[string]AccountRow{}
	}
	payload.Summary.Accounts = payload.Accounts
	return payload.Summary, nil
}

func (b Backend) LoadLiveProgress() LiveProgress {
	raw, err := os.ReadFile(filepath.Join(b.StateDir, "progress.json"))
	if err != nil {
		return LiveProgress{}
	}
	var lp LiveProgress
	if json.Unmarshal(raw, &lp) != nil {
		return LiveProgress{}
	}
	return lp
}

func (b Backend) LoadRecentAudit(limit int) []AuditEvent {
	f, err := os.Open(b.AuditLog)
	if err != nil {
		return nil
	}
	defer f.Close()

	var events []AuditEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev AuditEvent
		if json.Unmarshal([]byte(line), &ev) == nil {
			events = append(events, ev)
		}
	}
	if len(events) > limit {
		events = events[len(events)-limit:]
	}
	return events
}

func (b Backend) RunHarnessCommand(cliArgs ...string) (string, error) {
	cmd := b.buildCommand(cliArgs...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}
