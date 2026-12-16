package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"charm.land/bubbles/v2/progress"
	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/table"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// version is stamped at build time via -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

type paneFocus int

const (
	focusTable paneFocus = iota
	focusAudit
)

type screenMode int

const (
	modeVaultPicker screenMode = iota
	modeDashboard
)

// Async messages
type authCheckedMsg struct {
	signedIn bool
	identity string
}

type vaultsLoadedMsg struct {
	vaults []VaultInfo
	err    error
}

type dataLoadedMsg struct {
	scanVersion uint64
	manifest    Manifest
	hasMan      bool
	status      StatusSummary
	audit       []AuditEvent
	liveProg    LiveProgress
	err         error
}

type jobFinishedMsg struct {
	name   string
	output string
	err    error
}

type pollTickMsg time.Time

type appModel struct {
	backend Backend
	theme   theme

	width  int
	height int
	ready  bool

	mode  screenMode
	focus paneFocus

	// Vault picker state
	vaults         []VaultInfo
	vaultsLoading  bool
	vaultCursor    int
	vaultSelected  map[string]bool
	targetVaults   []VaultInfo
	vaultLoadError string

	// Auth & toggles
	opSignedIn bool
	opIdentity string
	headed     bool
	enableTOTP bool
	noLLM      bool
	showHelp   bool

	// Data
	manifest     Manifest
	hasManifest  bool
	scanVersion  uint64
	scanFailed   bool
	pendingPilot string
	status       StatusSummary
	auditEvents  []AuditEvent
	filteredIdx  []int
	lastOutput   string
	bannerText   string
	bannerIsErr  bool
	busy         bool
	busyLabel    string
	liveProg     LiveProgress

	// Filter
	filtering   bool
	filterInput textinput.Model

	// Charm components
	tbl  table.Model
	vp   viewport.Model
	spin spinner.Model
	prog progress.Model
}

func initialModel() appModel {
	th := newTheme()
	b := newBackend()

	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = lipgloss.NewStyle().Foreground(cPink)

	pr := progress.New(
		progress.WithDefaultBlend(),
		progress.WithoutPercentage(),
	)

	fi := textinput.New()
	fi.Placeholder = "Filter by domain, title, or vault..."
	fi.CharLimit = 64

	cols := []table.Column{
		{Title: "STATUS", Width: 11},
		{Title: "REUSE", Width: 6},
		{Title: "DOMAIN", Width: 24},
		{Title: "TITLE", Width: 20},
		{Title: "VAULT", Width: 12},
	}

	t := table.New(
		table.WithColumns(cols),
		table.WithFocused(true),
		table.WithHeight(14),
	)
	ts := table.DefaultStyles()
	ts.Header = ts.Header.
		BorderStyle(lipgloss.NormalBorder()).
		BorderForeground(cBorder).
		BorderBottom(true).
		Foreground(cMuted).
		Bold(true)
	ts.Selected = ts.Selected.
		Foreground(cText).
		Background(cSelectedBg).
		Bold(true)
	t.SetStyles(ts)

	vp := viewport.New(viewport.WithWidth(48), viewport.WithHeight(10))

	return appModel{
		backend:       b,
		theme:         th,
		mode:          modeVaultPicker,
		vaultsLoading: true,
		vaultSelected: map[string]bool{},
		headed:        true,
		enableTOTP:    true,
		status:        StatusSummary{Counts: map[string]int{}, Accounts: map[string]AccountRow{}},
		tbl:           t,
		vp:            vp,
		spin:          sp,
		prog:          pr,
		filterInput:   fi,
		bannerText:    "Select a vault to scan and rotate.",
	}
}

func (m appModel) Init() tea.Cmd {
	return tea.Batch(
		m.spin.Tick,
		m.loadVaultsCmd(),
		m.loadDataCmd(),
	)
}

func (m appModel) checkAuthCmd() tea.Cmd {
	return func() tea.Msg {
		ok, id := m.backend.CheckAuth()
		return authCheckedMsg{signedIn: ok, identity: id}
	}
}

func (m appModel) loadVaultsCmd() tea.Cmd {
	return func() tea.Msg {
		vaults, err := m.backend.ListVaults()
		return vaultsLoadedMsg{vaults: vaults, err: err}
	}
}

func (m appModel) loadDataCmd() tea.Cmd {
	return func() tea.Msg {
		man, err := m.backend.LoadManifest()
		hasMan := err == nil
		st, _ := m.backend.LoadStatus()
		aud := m.backend.LoadRecentAudit(80)
		lp := m.backend.LoadLiveProgress()
		return dataLoadedMsg{
			scanVersion: m.scanVersion,
			manifest:    man,
			hasMan:      hasMan,
			status:      st,
			audit:       aud,
			liveProg:    lp,
		}
	}
}

func (m appModel) runJobCmd(name string, args ...string) tea.Cmd {
	return func() tea.Msg {
		out, err := m.backend.RunHarnessCommand(args...)
		return jobFinishedMsg{name: name, output: out, err: err}
	}
}

func pollTickCmd() tea.Cmd {
	return tea.Tick(1*time.Second, func(t time.Time) tea.Msg {
		return pollTickMsg(t)
	})
}

func (m appModel) execOpSigninCmd() tea.Cmd {
	return m.loadVaultsCmd()
}

func (m appModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.ready = true
		m.relayout()
		return m, nil

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd

	case pollTickMsg:
		if m.busy {
			return m, tea.Batch(m.loadDataCmd(), pollTickCmd())
		}
		return m, nil

	case authCheckedMsg:
		m.opSignedIn = msg.signedIn
		m.opIdentity = msg.identity
		if !msg.signedIn {
			m.vaultsLoading = false
			m.bannerText = "Vault is locked — press a to reconnect."
			m.bannerIsErr = true
			return m, nil
		}
		if m.bannerIsErr && strings.Contains(m.bannerText, "Vault") {
			m.bannerText = "Vault connected: " + msg.identity
			m.bannerIsErr = false
		}
		if len(m.vaults) == 0 {
			m.vaultsLoading = true
			return m, m.loadVaultsCmd()
		}
		return m, nil

	case vaultsLoadedMsg:
		m.vaultsLoading = false
		if msg.err != nil {
			m.opSignedIn = false
			m.opIdentity = "Locked"
			m.vaultLoadError = msg.err.Error()
			m.bannerText = "Vault connection failed — unlock your password manager and press a to retry."
			m.bannerIsErr = true
			return m, nil
		}
		m.opSignedIn = true
		m.opIdentity = "Connected"
		m.vaultLoadError = ""
		m.vaults = msg.vaults
		if m.bannerIsErr && strings.Contains(m.bannerText, "Vault") {
			m.bannerText = "Connected to vault."
			m.bannerIsErr = false
		}
		if m.vaultCursor >= len(m.vaults)+1 {
			m.vaultCursor = 0
		}
		return m, nil

	case dataLoadedMsg:
		if !m.busy && !m.scanFailed && msg.scanVersion == m.scanVersion {
			m.hasManifest = msg.hasMan
			m.manifest = msg.manifest
		}
		m.status = msg.status
		m.auditEvents = msg.audit
		m.liveProg = msg.liveProg
		if m.busy && m.liveProg.Active && m.liveProg.Label != "" {
			m.busyLabel = m.liveProg.Label
		}
		m.rebuildTableRows()
		m.refreshAuditViewport()
		return m, nil

	case jobFinishedMsg:
		m.busy = false
		m.busyLabel = ""
		m.lastOutput = strings.TrimSpace(msg.output)
		if strings.HasPrefix(msg.name, "Watchtower (") || strings.HasPrefix(msg.name, "Discover (") {
			res, ok := parseCLIResult(m.lastOutput)
			m.scanFailed = msg.err != nil || !ok || !res.OK
			m.scanVersion++
		}
		if res, ok := parseCLIResult(m.lastOutput); ok && res.Summary != "" {
			m.bannerIsErr = !res.OK
			m.bannerText = res.Summary
		} else if msg.err != nil {
			m.bannerIsErr = true
			m.bannerText = fmt.Sprintf("%s finished with error: %v", msg.name, msg.err)
		} else {
			m.bannerIsErr = false
			m.bannerText = fmt.Sprintf("%s completed cleanly.", msg.name)
		}
		return m, m.loadDataCmd()

	case tea.KeyPressMsg:
		confirmed := ""
		if m.pendingPilot != "" {
			if msg.String() == "y" {
				confirmed = m.pendingPilot
			}
			m.pendingPilot = ""
			m.bannerText = "Pilot cancelled."
		}
		if m.showHelp {
			switch msg.String() {
			case "?", "esc", "enter", "q":
				m.showHelp = false
			case "ctrl+c":
				return m, tea.Quit
			}
			return m, nil
		}

		if m.mode == modeVaultPicker {
			return m.updateVaultPicker(msg)
		}

		if m.filtering {
			switch msg.String() {
			case "enter", "esc":
				m.filtering = false
				m.filterInput.Blur()
				if msg.String() == "esc" {
					m.filterInput.SetValue("")
				}
				m.rebuildTableRows()
				return m, nil
			default:
				var cmd tea.Cmd
				m.filterInput, cmd = m.filterInput.Update(msg)
				m.rebuildTableRows()
				return m, cmd
			}
		}

		switch msg.String() {
		case "ctrl+c", "q":
			return m, tea.Quit

		case "?":
			m.showHelp = !m.showHelp
			return m, nil

		case "tab":
			if m.focus == focusTable {
				m.focus = focusAudit
				m.tbl.Blur()
			} else {
				m.focus = focusTable
				m.tbl.Focus()
			}
			return m, nil

		case "/":
			m.filtering = true
			m.filterInput.Focus()
			return m, nil

		case "a":
			if m.busy {
				return m, nil
			}
			return m, m.execOpSigninCmd()

		case "m":
			m.headed = !m.headed
			return m, nil

		case "o":
			m.enableTOTP = !m.enableTOTP
			return m, nil

		case "l":
			m.noLLM = !m.noLLM
			if m.noLLM {
				m.bannerText = "Deterministic-only mode enabled (--no-llm)."
			} else {
				m.bannerText = "LLM planner fallback enabled."
			}
			m.bannerIsErr = false
			return m, nil

		case "s":
			return m, tea.Batch(m.checkAuthCmd(), m.loadDataCmd())

		case "v":
			if m.busy {
				return m, nil
			}
			m.mode = modeVaultPicker
			if len(m.vaults) == 0 && m.opSignedIn {
				m.vaultsLoading = true
				return m, m.loadVaultsCmd()
			}
			return m, nil

		case "d", "w":
			if m.busy {
				return m, nil
			}
			if !m.opSignedIn {
				return m, m.execOpSigninCmd()
			}
			cmd := m.startScanCmd(msg.String() == "w")
			return m, cmd

		case "t":
			if m.busy || !m.hasManifest {
				if !m.hasManifest {
					m.bannerText = "No manifest yet — press d to run vault discovery first."
					m.bannerIsErr = true
				}
				return m, nil
			}
			if !m.opSignedIn {
				return m, m.execOpSigninCmd()
			}
			m.busy = true
			m.busyLabel = "Running dry-run preflight..."
			m.bannerText = m.busyLabel
			m.bannerIsErr = false
			return m, tea.Batch(
				m.runJobCmd("Dry-Run", "run", "--manifest", m.backend.Manifest, "--dry-run"),
				pollTickCmd(),
			)

		case "p":
			if m.busy {
				return m, nil
			}
			sel, ok := m.selectedTarget()
			if !ok {
				m.bannerText = "Select an account in the table first (press d to discover)."
				m.bannerIsErr = true
				return m, nil
			}
			args := []string{
				"probe",
				"--manifest", m.backend.Manifest,
				"--item-id", sel.ItemID,
			}
			if m.noLLM {
				args = append(args, "--no-llm")
			} else if m.backend.Model != "" {
				args = append(args, "--model", m.backend.Model)
			}
			if m.headed {
				args = append(args, "--headed")
			}
			m.busy = true
			m.busyLabel = fmt.Sprintf("Probing %s (no credentials)...", sel.RegistrableDomain)
			m.bannerText = m.busyLabel
			m.bannerIsErr = false
			return m, tea.Batch(
				m.runJobCmd("Probe "+sel.RegistrableDomain, args...),
				pollTickCmd(),
			)

		case "x":
			if m.busy {
				return m, nil
			}
			m.busy = true
			m.busyLabel = "Running 18-scenario offline Chromium selftest..."
			m.bannerText = m.busyLabel
			m.bannerIsErr = false
			return m, tea.Batch(
				m.runJobCmd("Offline Selftest", "selftest", "--scripted"),
				pollTickCmd(),
			)

		case "g":
			if m.busy {
				return m, nil
			}
			m.busy = true
			m.busyLabel = "Generating follow-up report..."
			m.bannerText = m.busyLabel
			m.bannerIsErr = false
			return m, tea.Batch(
				m.runJobCmd("Follow-up Report", "report", "--reasons"),
				pollTickCmd(),
			)

		case "r", "y":
			if msg.String() == "y" && confirmed == "" {
				return m, nil
			}
			if m.busy {
				return m, nil
			}
			if !m.opSignedIn {
				return m, m.execOpSigninCmd()
			}
			sel, ok := m.selectedTarget()
			if !ok {
				m.bannerText = "Select an account in the table first (press d to discover)."
				m.bannerIsErr = true
				return m, nil
			}
			if confirmed != "" && confirmed != sel.ItemID {
				return m, nil
			}
			if sel.ReviewProtection && confirmed == "" {
				m.pendingPilot = sel.ItemID
				m.bannerText = fmt.Sprintf("%s · No MFA or passkey? y to confirm and start pilot, Esc to cancel.", sel.RegistrableDomain)
				m.bannerIsErr = false
				return m, nil
			}
			args := []string{"run", "--manifest", m.backend.Manifest, "--item-id", sel.ItemID}
			if sel.ReviewProtection {
				args = append(args, "--confirm-password-only")
			}
			if m.noLLM {
				args = append(args, "--no-llm")
			} else if m.backend.Model != "" {
				args = append(args, "--model", m.backend.Model)
			}
			if m.headed {
				args = append(args, "--headed")
			}
			if !m.enableTOTP {
				args = append(args, "--no-totp")
			}
			m.busy = true
			m.busyLabel = fmt.Sprintf("Piloting %s (%s)...", sel.RegistrableDomain, sel.Title)
			m.bannerText = m.busyLabel
			m.bannerIsErr = false
			return m, tea.Batch(
				m.runJobCmd("Pilot "+sel.RegistrableDomain, args...),
				pollTickCmd(),
			)

		case "b":
			if m.busy || !m.hasManifest {
				return m, nil
			}
			if !m.opSignedIn {
				return m, m.execOpSigninCmd()
			}
			args := []string{
				"run",
				"--manifest", m.backend.Manifest,
			}
			if m.noLLM {
				args = append(args, "--no-llm")
			} else if m.backend.Model != "" {
				args = append(args, "--model", m.backend.Model)
			}
			if m.headed {
				args = append(args, "--headed")
			}
			if !m.enableTOTP {
				args = append(args, "--no-totp")
			}
			m.busy = true
			m.busyLabel = fmt.Sprintf("Batch rotating all pending accounts (%d targets, reused first)...", len(m.manifest.Targets))
			m.bannerText = m.busyLabel
			m.bannerIsErr = false
			return m, tea.Batch(
				m.runJobCmd("Batch All", args...),
				pollTickCmd(),
			)
		}
	}

	if m.focus == focusTable {
		var cmd tea.Cmd
		m.tbl, cmd = m.tbl.Update(msg)
		cmds = append(cmds, cmd)
	} else {
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		cmds = append(cmds, cmd)
	}
	return m, tea.Batch(cmds...)
}

func (m *appModel) startScanCmd(watchtower bool) tea.Cmd {
	// Discard late poll results and keep the old manifest disabled if a scan fails.
	m.scanVersion++
	m.manifest, m.hasManifest = Manifest{}, false
	m.rebuildTableRows()
	command, label := "discover", "Discover"
	if watchtower {
		command, label = "watchtower", "Watchtower"
	}
	args := []string{command, "--manifest", m.backend.Manifest}
	names := make([]string, 0, len(m.targetVaults))
	for _, v := range m.targetVaults {
		args = append(args, "--vault", v.ID)
		names = append(names, v.Name)
	}
	scopeLabel := "all vaults"
	if len(names) > 0 {
		scopeLabel = strings.Join(names, ", ")
	}
	m.busy = true
	m.busyLabel = fmt.Sprintf("%s · scanning %s...", label, scopeLabel)
	m.bannerText = m.busyLabel
	m.bannerIsErr = false
	return tea.Batch(
		m.runJobCmd(label+" ("+scopeLabel+")", args...),
		pollTickCmd(),
	)
}

func (m appModel) updateVaultPicker(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	totalItems := len(m.vaults) + 1 // +1 for "All vaults"
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "a":
		return m, m.execOpSigninCmd()
	case "up", "k":
		if m.vaultCursor > 0 {
			m.vaultCursor--
		}
		return m, nil
	case "down", "j":
		if m.vaultCursor < totalItems-1 {
			m.vaultCursor++
		}
		return m, nil
	case " ", "space", "x":
		if m.vaultCursor < len(m.vaults) {
			id := m.vaults[m.vaultCursor].ID
			m.vaultSelected[id] = !m.vaultSelected[id]
		} else {
			// Toggling "All vaults" clears individual selections.
			m.vaultSelected = map[string]bool{}
		}
		return m, nil
	case "enter":
		if !m.opSignedIn {
			return m, m.execOpSigninCmd()
		}
		if len(m.vaults) == 0 {
			return m, nil
		}
		var chosen []VaultInfo
		for _, v := range m.vaults {
			if m.vaultSelected[v.ID] {
				chosen = append(chosen, v)
			}
		}
		if len(chosen) == 0 && m.vaultCursor < len(m.vaults) {
			chosen = []VaultInfo{m.vaults[m.vaultCursor]}
		}
		// If cursor is on "All vaults" (last item) and nothing checked, chosen stays empty (= all vaults).
		m.targetVaults = chosen
		m.mode = modeDashboard
		cmd := m.startScanCmd(true)
		return m, cmd
	}
	return m, nil
}

func (m appModel) activeVaultLabel() string {
	if len(m.targetVaults) == 0 {
		return "All vaults"
	}
	names := make([]string, 0, len(m.targetVaults))
	for _, v := range m.targetVaults {
		names = append(names, v.Name)
	}
	return strings.Join(names, ", ")
}

func (m *appModel) relayout() {
	if m.width < 40 || m.height < 16 {
		return
	}
	leftW := int(float64(m.width) * 0.56)
	if leftW < 46 {
		leftW = 46
	}
	rightW := m.width - leftW - 2
	if rightW < 34 {
		rightW = 34
	}
	bodyH := m.height - 13
	if bodyH < 10 {
		bodyH = 10
	}

	// Table columns fit inside leftW - 6 (border + padding).
	innerTableW := leftW - 6
	statusW := 11
	reuseW := 6
	vaultW := 12
	rem := innerTableW - statusW - reuseW - vaultW - 6
	if rem < 18 {
		rem = 18
	}
	domW := rem * 55 / 100
	titleW := rem - domW
	m.tbl.SetColumns([]table.Column{
		{Title: "STATUS", Width: statusW},
		{Title: "REUSE", Width: reuseW},
		{Title: "DOMAIN", Width: domW},
		{Title: "TITLE", Width: titleW},
		{Title: "VAULT", Width: vaultW},
	})
	m.tbl.SetWidth(innerTableW)
	m.tbl.SetHeight(bodyH - 4)

	vpH := bodyH - 12
	if vpH < 5 {
		vpH = 5
	}
	m.vp.SetWidth(rightW - 4)
	m.vp.SetHeight(vpH)
	m.prog.SetWidth(m.width - 6)
	m.refreshAuditViewport()
}

func (m *appModel) rebuildTableRows() {
	q := strings.ToLower(strings.TrimSpace(m.filterInput.Value()))
	var rows []table.Row
	var indices []int
	for i, t := range m.manifest.Targets {
		if q != "" {
			hay := strings.ToLower(t.RegistrableDomain + " " + t.Title + " " + t.VaultName + " " + t.ItemID)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		state := "PENDING"
		if row, ok := m.status.Accounts[t.ItemID]; ok && row.State != "" {
			state = row.State
		}
		badge, _ := stateBadge(state)
		reuseLabel := "—"
		if t.ReuseHostCount >= 2 {
			reuseLabel = fmt.Sprintf("%dx", t.ReuseHostCount)
		}
		rows = append(rows, table.Row{
			badge,
			reuseLabel,
			t.RegistrableDomain,
			t.Title,
			t.VaultName,
		})
		indices = append(indices, i)
	}
	m.filteredIdx = indices
	m.tbl.SetRows(rows)
}

func (m appModel) selectedTarget() (AccountTarget, bool) {
	cur := m.tbl.Cursor()
	if cur < 0 || cur >= len(m.filteredIdx) {
		return AccountTarget{}, false
	}
	idx := m.filteredIdx[cur]
	if idx < 0 || idx >= len(m.manifest.Targets) {
		return AccountTarget{}, false
	}
	return m.manifest.Targets[idx], true
}

func (m *appModel) refreshAuditViewport() {
	var lines []string
	if len(m.auditEvents) == 0 && m.lastOutput == "" {
		lines = append(lines, m.theme.auditTS.Render("No audit events yet. Press d to discover targets or r to pilot."))
	} else {
		for _, ev := range m.auditEvents {
			ts := ev.TS
			if len(ts) >= 19 {
				ts = ts[11:19]
			}
			outcomeStyle := m.theme.auditOK
			if strings.Contains(strings.ToLower(ev.Outcome), "skip") {
				outcomeStyle = m.theme.auditWarn
			} else if strings.Contains(strings.ToLower(ev.Outcome), "fail") ||
				strings.Contains(strings.ToLower(ev.Outcome), "recover") {
				outcomeStyle = m.theme.auditErr
			}
			line := fmt.Sprintf(
				"%s %s %s %s",
				m.theme.auditTS.Render(ts),
				m.theme.auditPhase.Render(ev.Phase),
				outcomeStyle.Render(ev.Action+":"+ev.Outcome),
				m.theme.detailVal.Render(ev.Detail),
			)
			lines = append(lines, line)
		}
		if m.lastOutput != "" {
			lines = append(lines, "")
			lines = append(lines, m.theme.panelTitle.Render("── Last Command Output ──"))
			for _, l := range strings.Split(m.lastOutput, "\n") {
				lines = append(lines, m.theme.auditTS.Render(l))
			}
		}
	}
	m.vp.SetContent(strings.Join(lines, "\n"))
	m.vp.GotoBottom()
}

func (m appModel) kpiCounts() (total, completed, skipped, attention int) {
	total = len(m.manifest.Targets)
	if m.status.Total > total {
		total = m.status.Total
	}
	for st, n := range m.status.Counts {
		switch {
		case strings.HasPrefix(st, "COMPLETED_"):
			completed += n
		case strings.HasPrefix(st, "SKIPPED_"):
			skipped += n
		case st == "NEEDS_HUMAN_RECOVERY" || st == "STAGED_UNVERIFIED" || st == "STAGED" || st == "VERIFYING" || strings.HasPrefix(st, "FAILED_"):
			attention += n
		}
	}
	return total, completed, skipped, attention
}

func (m appModel) renderHeader() string {
	brandText := "◆ ROTATO"
	if version != "" && version != "dev" {
		brandText += " " + version
	}
	brand := m.theme.brand.Render(brandText)

	var opPill string
	if m.opSignedIn {
		opPill = m.theme.pillOK.Render("● 1Password: " + m.opIdentity)
	} else {
		opPill = m.theme.pillErr.Render("● 1Password: LOCKED (press a)")
	}

	var llmPill string
	if m.noLLM {
		llmPill = m.theme.pillOK.Render("◆ Deterministic (--no-llm)")
	} else {
		llmModel := m.backend.Model
		if llmModel == "" {
			llmModel = "config default"
		}
		llmPill = m.theme.pillInfo.Render("◆ LLM: " + llmModel)
	}
	vaultPill := m.theme.pillInfo.Render("Vault: " + m.activeVaultLabel())

	modeStr := "Headed"
	if !m.headed {
		modeStr = "Headless"
	}
	totpStr := "TOTP: On"
	if !m.enableTOTP {
		totpStr = "TOTP: Off"
	}
	cfgPill := m.theme.pillWarn.Render(modeStr + " · " + totpStr)

	row := lipgloss.JoinHorizontal(lipgloss.Center, brand, " ", opPill, " ", vaultPill, " ", llmPill, " ", cfgPill)
	return m.theme.headerBar.Width(m.width).Render(row)
}

func (m appModel) renderKPIStrip() string {
	total, completed, skipped, attention := m.kpiCounts()
	cardW := (m.width - 8) / 4
	if cardW < 14 {
		cardW = 14
	}

	makeCard := func(label string, val int, accent lipgloss.Style) string {
		content := lipgloss.JoinVertical(
			lipgloss.Left,
			m.theme.kpiLabel.Render(label),
			accent.Bold(true).Render(fmt.Sprintf("%d", val)),
		)
		return m.theme.kpiCard.Width(cardW).Render(content)
	}

	c1 := makeCard("ELIGIBLE TARGETS", total, lipgloss.NewStyle().Foreground(cText))
	c2 := makeCard("COMPLETED", completed, lipgloss.NewStyle().Foreground(cEmerald))
	c3 := makeCard("SKIPPED", skipped, lipgloss.NewStyle().Foreground(cMuted))
	attColor := cAmber
	if attention > 0 {
		attColor = cCoral
	}
	c4 := makeCard("NEEDS ATTENTION", attention, lipgloss.NewStyle().Foreground(attColor))

	cards := lipgloss.JoinHorizontal(lipgloss.Top, c1, " ", c2, " ", c3, " ", c4)

	ratio := 0.0
	if m.busy && m.liveProg.Active && m.liveProg.Total > 0 {
		ratio = float64(m.liveProg.Done) / float64(m.liveProg.Total)
	} else if total > 0 {
		ratio = float64(completed+skipped) / float64(total)
	}
	if ratio > 1 {
		ratio = 1
	}
	progLine := lipgloss.NewStyle().Padding(0, 1).Render(m.prog.ViewAs(ratio))
	return lipgloss.JoinVertical(lipgloss.Left, cards, progLine)
}

func (m appModel) renderInspector(rightW int) string {
	sel, ok := m.selectedTarget()
	if !ok {
		return m.theme.auditTS.Render("No account selected.\nPress d to scan vaults for rotation candidates.")
	}
	row := m.status.Accounts[sel.ItemID]
	state := row.State
	if state == "" {
		state = "PENDING"
	}
	badgeText, badgeColor := stateBadge(state)
	badge := lipgloss.NewStyle().Foreground(badgeColor).Bold(true).Render(badgeText)

	flags := []string{}
	if sel.ReuseHostCount >= 2 {
		flags = append(flags, m.theme.auditErr.Render(fmt.Sprintf("REUSED(%dx)", sel.ReuseHostCount)))
	}
	if row.StagedInVault != 0 {
		flags = append(flags, m.theme.auditWarn.Render("STAGED_IN_VAULT"))
	}
	if row.ArchivedInVault != 0 {
		flags = append(flags, m.theme.auditTS.Render("ARCHIVED"))
	}
	if row.TOTPEnrolled != 0 {
		flags = append(flags, m.theme.auditOK.Render("TOTP_ENROLLED"))
	}
	if row.TOTPPending != 0 {
		flags = append(flags, m.theme.auditWarn.Render("TOTP_STAGED"))
	}
	if row.PasskeyAvailable != 0 {
		flags = append(flags, m.theme.auditWarn.Render("PASSKEY_MANUAL"))
	}
	flagLine := "none"
	if len(flags) > 0 {
		flagLine = strings.Join(flags, " · ")
	}

	kv := func(k, v string) string {
		return lipgloss.JoinHorizontal(lipgloss.Top, m.theme.detailKey.Render(k), m.theme.detailVal.Render(v))
	}

	reason := row.LastReason
	if reason == "" {
		reason = "—"
	}
	maxValW := rightW - 18
	if maxValW > 10 && len(reason) > maxValW {
		reason = reason[:maxValW-1] + "…"
	}

	return lipgloss.JoinVertical(
		lipgloss.Left,
		kv("Domain", sel.RegistrableDomain),
		kv("Title", sel.Title),
		kv("Vault", sel.VaultName),
		kv("Status", badge),
		kv("Flags", flagLine),
		kv("Reason", reason),
	)
}

func (m appModel) renderFooter() string {
	hk := func(k, d string) string {
		return m.theme.keyHint.Render(k) + " " + m.theme.keyDesc.Render(d)
	}
	keys := strings.Join([]string{
		hk("v", "vaults"),
		hk("d", "discover"),
		hk("w", "Watchtower"),
		hk("p", "probe"),
		hk("t", "dry-run"),
		hk("r", "pilot 1"),
		hk("b", "batch"),
		hk("x", "selftest"),
		hk("g", "report"),
		hk("l", "no-llm"),
		hk("m", "headed"),
		hk("o", "totp"),
		hk("/", "filter"),
		hk("?", "help"),
		hk("q", "quit"),
	}, "  ")

	var banner string
	if m.busy {
		banner = m.theme.bannerInfo.Width(m.width - 2).Render(m.spin.View() + " " + m.busyLabel)
	} else if m.bannerIsErr {
		banner = m.theme.bannerErr.Width(m.width - 2).Render("⚠ " + m.bannerText)
	} else {
		banner = m.theme.bannerInfo.Width(m.width - 2).Render("✦ " + m.bannerText)
	}

	return lipgloss.JoinVertical(
		lipgloss.Left,
		banner,
		m.theme.footerBar.Width(m.width).Render(keys),
	)
}

func (m appModel) renderVaultPicker() tea.View {
	cardW := 66
	if m.width > 0 && m.width-8 < cardW {
		cardW = m.width - 8
	}

	var bodyLines []string
	bodyLines = append(bodyLines, m.theme.panelTitle.Render("SELECT TARGET VAULT"))
	bodyLines = append(bodyLines, m.theme.auditTS.Render("Pick one vault (Enter), multi-select (Space), or choose All vaults."))
	bodyLines = append(bodyLines, "")

	if !m.opSignedIn {
		bodyLines = append(bodyLines, m.theme.auditErr.Render("● Vault adapter is not connected."))
		bodyLines = append(bodyLines, m.theme.detailVal.Render("Unlock your password manager (e.g. 1Password Desktop → Developer → Integrate with other apps), then press a to retry."))
	} else if m.vaultsLoading {
		bodyLines = append(bodyLines, m.theme.auditPhase.Render(m.spin.View()+" Loading vaults..."))
	} else if m.vaultLoadError != "" {
		bodyLines = append(bodyLines, m.theme.auditErr.Render("Error: "+m.vaultLoadError))
	} else {
		for i, v := range m.vaults {
			cursor := "  "
			if m.vaultCursor == i {
				cursor = lipgloss.NewStyle().Foreground(cPink).Bold(true).Render("▸ ")
			}
			check := "[ ]"
			if m.vaultSelected[v.ID] {
				check = lipgloss.NewStyle().Foreground(cEmerald).Bold(true).Render("[✓]")
			}
			nameStyle := m.theme.detailVal
			if m.vaultCursor == i {
				nameStyle = lipgloss.NewStyle().Foreground(cText).Bold(true)
			}
			bodyLines = append(bodyLines, fmt.Sprintf("%s%s %s", cursor, check, nameStyle.Render(v.Name)))
		}
		// Final option: All vaults
		allIdx := len(m.vaults)
		cursor := "  "
		if m.vaultCursor == allIdx {
			cursor = lipgloss.NewStyle().Foreground(cPink).Bold(true).Render("▸ ")
		}
		allLabel := lipgloss.NewStyle().Foreground(cCyan).Bold(m.vaultCursor == allIdx).Render("All vaults")
		bodyLines = append(bodyLines, "")
		bodyLines = append(bodyLines, fmt.Sprintf("%s[*] %s", cursor, allLabel))
	}

	bodyLines = append(bodyLines, "")
	hints := strings.Join([]string{
		m.theme.keyHint.Render("↑/↓") + " " + m.theme.keyDesc.Render("move"),
		m.theme.keyHint.Render("space") + " " + m.theme.keyDesc.Render("multi-select"),
		m.theme.keyHint.Render("enter") + " " + m.theme.keyDesc.Render("scan Watchtower"),
		m.theme.keyHint.Render("a") + " " + m.theme.keyDesc.Render("reconnect"),
		m.theme.keyHint.Render("q") + " " + m.theme.keyDesc.Render("quit"),
	}, "  ")
	bodyLines = append(bodyLines, hints)

	card := m.theme.panelActive.Width(cardW).Padding(1, 2).Render(strings.Join(bodyLines, "\n"))
	centered := lipgloss.Place(m.width, m.height-2, lipgloss.Center, lipgloss.Center, card)
	screen := lipgloss.JoinVertical(lipgloss.Left, m.renderHeader(), centered)

	v := tea.NewView(screen)
	v.AltScreen = true
	v.WindowTitle = "Rotato — Select Vault"
	return v
}

func (m appModel) renderHelpModal() tea.View {
	cardW := 74
	if m.width > 0 && m.width-6 < cardW {
		cardW = m.width - 6
	}
	row := func(k, desc string) string {
		return fmt.Sprintf("  %s  %s", m.theme.keyHint.Width(8).Render(k), m.theme.detailVal.Render(desc))
	}
	lines := []string{
		m.theme.panelTitle.Render("ROTATO OPERATOR CONTROLS"),
		"",
		row("v", "Open 1Password vault picker"),
		row("d", "Broader discovery without Watchtower confirmation tags"),
		row("w", "Scan Watchtower and review candidate logins"),
		row("p", "Probe selected site for sign-in form (no credentials)"),
		row("t", "Dry-run scope & MFA preflight across manifest"),
		row("r", "Pilot rotation on the selected account"),
		row("b", "Batch rotate all pending targets (reused passwords first)"),
		row("x", "Run 18-scenario offline Chromium selftest"),
		row("g", "Generate human-readable follow-up report"),
		row("l", "Toggle deterministic-only mode (--no-llm) vs LLM fallback"),
		row("m / o", "Toggle headed/headless browser and TOTP enrollment"),
		row("/ / tab", "Filter table rows / switch focus to audit viewport"),
		row("a / s", "Reconnect 1Password DesktopAuth / refresh state"),
		"",
		m.theme.panelTitle.Render("WRITE-AHEAD SAFETY INVARIANTS"),
		m.theme.auditTS.Render("  1. Stage new password/TOTP in 1Password via IPC before typing a keystroke."),
		m.theme.auditTS.Render("  2. Verify new password in a clean, cookie-free Chromium context first."),
		m.theme.auditTS.Render("  3. Never delete a typed password — archive unused candidates instead."),
		m.theme.auditTS.Render("  4. Planners see only redacted DOM snapshots + opaque secret handles."),
		m.theme.auditTS.Render("  5. Exclusive .run.lock, CAS checks, max-3 submit budget, lockout circuit breaker."),
		"",
		m.theme.keyDesc.Render("Press ? or Esc to return to the dashboard."),
	}
	card := m.theme.panelActive.Width(cardW).Padding(1, 2).Render(strings.Join(lines, "\n"))
	centered := lipgloss.Place(m.width, m.height-2, lipgloss.Center, lipgloss.Center, card)
	screen := lipgloss.JoinVertical(lipgloss.Left, m.renderHeader(), centered)
	v := tea.NewView(screen)
	v.AltScreen = true
	v.WindowTitle = "Rotato — Help"
	return v
}

func (m appModel) View() tea.View {
	if !m.ready {
		v := tea.NewView("Initializing Rotato...")
		v.AltScreen = true
		return v
	}
	if m.showHelp {
		return m.renderHelpModal()
	}
	if m.mode == modeVaultPicker {
		return m.renderVaultPicker()
	}

	leftW := int(float64(m.width) * 0.56)
	if leftW < 46 {
		leftW = 46
	}
	rightW := m.width - leftW - 2
	if rightW < 34 {
		rightW = 34
	}
	bodyH := m.height - 13
	if bodyH < 10 {
		bodyH = 10
	}

	leftStyle := m.theme.panel
	rightStyle := m.theme.panel
	if m.focus == focusTable {
		leftStyle = m.theme.panelActive
	} else {
		rightStyle = m.theme.panelActive
	}

	tableHeader := m.theme.panelTitle.Render("ACCOUNTS")
	if m.filtering {
		tableHeader = lipgloss.JoinHorizontal(lipgloss.Center, tableHeader, "  ", m.filterInput.View())
	} else if m.filterInput.Value() != "" {
		tableHeader = lipgloss.JoinHorizontal(
			lipgloss.Center,
			tableHeader,
			"  ",
			m.theme.auditWarn.Render("filter: "+m.filterInput.Value()),
		)
	}
	leftPanel := leftStyle.Width(leftW).Height(bodyH).Render(
		lipgloss.JoinVertical(lipgloss.Left, tableHeader, "", m.tbl.View()),
	)

	rightContent := lipgloss.JoinVertical(
		lipgloss.Left,
		m.theme.panelTitle.Render("INSPECTOR"),
		m.renderInspector(rightW),
		"",
		m.theme.panelTitle.Render("REDACTED AUDIT FEED"),
		m.vp.View(),
	)
	rightPanel := rightStyle.Width(rightW).Height(bodyH).Render(rightContent)

	body := lipgloss.JoinHorizontal(lipgloss.Top, leftPanel, " ", rightPanel)

	screen := lipgloss.JoinVertical(
		lipgloss.Left,
		m.renderHeader(),
		m.renderKPIStrip(),
		body,
		m.renderFooter(),
	)

	v := tea.NewView(screen)
	v.AltScreen = true
	v.WindowTitle = "Rotato — Deterministic Credential Rotation"
	return v
}

func main() {
	showVersion := flag.Bool("version", false, "Print version and exit")
	showVersionShort := flag.Bool("v", false, "Print version and exit")
	stateDir := flag.String("state-dir", "", "Override ROTATO_STATE_DIR")
	model := flag.String("model", "", "Override ROTATO_LLM_MODEL")
	flag.Parse()

	if *showVersion || *showVersionShort {
		fmt.Printf("rotato-tui %s\n", version)
		return
	}

	m := initialModel()
	if strings.TrimSpace(*stateDir) != "" {
		m.backend.StateDir = strings.TrimSpace(*stateDir)
		m.backend.Manifest = filepath.Join(m.backend.StateDir, "manifest.json")
		m.backend.AuditLog = filepath.Join(m.backend.StateDir, "audit.jsonl")
	}
	if strings.TrimSpace(*model) != "" {
		m.backend.Model = strings.TrimSpace(*model)
	}

	p := tea.NewProgram(m)
	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "rotato-tui error: %v\n", err)
		os.Exit(1)
	}
}
