package main

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestWatchtowerStartsScopedScan(t *testing.T) {
	m := initialModel()
	m.mode, m.opSignedIn = modeDashboard, true
	m.targetVaults = []VaultInfo{{ID: "v-test", Name: "Demo"}}
	updated, cmd := m.Update(tea.KeyPressMsg{Code: 'w', Text: "w"})
	scan := updated.(appModel)
	if cmd == nil || !scan.busy || !strings.Contains(scan.busyLabel, "Watchtower · scanning Demo") {
		t.Fatalf("expected Watchtower scan of selected vault, got %q", scan.busyLabel)
	}
	failed, _ := scan.Update(jobFinishedMsg{name: "Watchtower (Demo)", output: `RESULT {"ok":false}`})
	after := failed.(appModel)
	loaded, _ := after.Update(dataLoadedMsg{scanVersion: after.scanVersion, hasMan: true})
	if loaded.(appModel).hasManifest {
		t.Fatal("failed audit re-enabled the previous manifest")
	}
}

func TestUntaggedPilotRequiresConfirmation(t *testing.T) {
	m := initialModel()
	m.mode, m.opSignedIn = modeDashboard, true
	m.manifest.Targets = []AccountTarget{{ItemID: "demo", ReviewProtection: true, RegistrableDomain: "shop.example"}}
	m.rebuildTableRows()
	updated, cmd := m.Update(tea.KeyPressMsg{Code: 'r', Text: "r"})
	waiting := updated.(appModel)
	if cmd != nil || waiting.busy || waiting.pendingPilot != "demo" {
		t.Fatal("pilot must wait for protection confirmation")
	}
	cancelled, _ := waiting.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if cancelled.(appModel).busy || cancelled.(appModel).pendingPilot != "" {
		t.Fatal("cancel did not clear the pilot")
	}
	started, cmd := waiting.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	if cmd == nil || !started.(appModel).busy {
		t.Fatal("confirmed pilot did not start")
	}
}

func TestPickerDefaultsToWatchtower(t *testing.T) {
	m := initialModel()
	m.opSignedIn = true
	m.vaults = []VaultInfo{{ID: "v-test", Name: "Demo"}}
	updated, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil || !strings.Contains(updated.(appModel).busyLabel, "Watchtower") {
		t.Fatal("vault selection should start a Watchtower scan")
	}
}

func TestModelRendersWithSampleData(t *testing.T) {
	m := initialModel()
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = updated.(appModel)

	updated, _ = m.Update(authCheckedMsg{signedIn: true, identity: "Connected"})
	m = updated.(appModel)

	updated, _ = m.Update(vaultsLoadedMsg{
		vaults: []VaultInfo{
			{ID: "v-personal", Name: "Personal"},
			{ID: "v-shared", Name: "Shared"},
		},
	})
	m = updated.(appModel)

	pickerView := m.View()
	if !strings.Contains(pickerView.Content, "SELECT TARGET VAULT") || !strings.Contains(pickerView.Content, "Personal") {
		t.Fatalf("expected vault picker on boot")
	}

	// Spacebar toggles selection in Bubble Tea v2 (key code tea.KeySpace -> "space").
	updated, _ = m.Update(tea.KeyPressMsg{Code: tea.KeySpace})
	m = updated.(appModel)
	if !m.vaultSelected["v-personal"] {
		t.Fatalf("expected spacebar to select highlighted vault")
	}

	// Switch to dashboard as if user picked Personal.
	m.targetVaults = []VaultInfo{{ID: "v-personal", Name: "Personal"}}
	m.mode = modeDashboard

	updated, _ = m.Update(dataLoadedMsg{
		hasMan: true,
		manifest: Manifest{
			TotalLoginsScanned:     240,
			ReusedAcrossHostsCount: 18,
			EligibleTargetCount:    2,
			Targets: []AccountTarget{
				{
					ItemID:            "item-1",
					VaultName:         "Personal",
					Title:             "Example Shop",
					RegistrableDomain: "example.com",
				},
				{
					ItemID:            "item-2",
					VaultName:         "Personal",
					Title:             "Forum Account",
					RegistrableDomain: "forum.example.org",
				},
			},
		},
		status: StatusSummary{
			Counts: map[string]int{
				"COMPLETED_TOTP_AND_PASSWORD": 1,
				"PENDING":                     1,
			},
			Total: 2,
			Accounts: map[string]AccountRow{
				"item-1": {
					ItemID:       "item-1",
					State:        "COMPLETED_TOTP_AND_PASSWORD",
					TOTPEnrolled: 1,
					LastReason:   "new_password_proven_and_promoted",
				},
			},
		},
		audit: []AuditEvent{
			{
				TS:      "2026-01-15T12:00:00Z",
				Phase:   "VERIFY_LOGIN",
				Action:  "phase_done",
				Outcome: "ok",
				Detail:  "verified_login",
			},
		},
	})
	m = updated.(appModel)

	view := m.View()
	if !view.AltScreen {
		t.Fatalf("expected AltScreen=true")
	}
	content := view.Content
	for _, want := range []string{"ROTATO", "example.com", "INSPECTOR", "REDACTED AUDIT FEED", "TOTP+PW"} {
		if !strings.Contains(content, want) {
			t.Errorf("expected rendered view to contain %q", want)
		}
	}
}

func TestDashboardTogglesAndHelpOverlay(t *testing.T) {
	m := initialModel()
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = updated.(appModel)
	m.mode = modeDashboard
	m.opSignedIn = true
	m.opIdentity = "Connected"

	// Toggle deterministic-only mode with 'l'
	updated, _ = m.Update(tea.KeyPressMsg{Code: 'l', Text: "l"})
	m = updated.(appModel)
	if !m.noLLM {
		t.Fatalf("expected 'l' to enable deterministic-only mode")
	}
	if !strings.Contains(m.View().Content, "Deterministic (--no-llm)") {
		t.Fatalf("expected header pill to show Deterministic (--no-llm)")
	}

	// Open help overlay with '?'
	updated, _ = m.Update(tea.KeyPressMsg{Code: '?', Text: "?"})
	m = updated.(appModel)
	if !m.showHelp {
		t.Fatalf("expected '?' to open help overlay")
	}
	helpContent := m.View().Content
	for _, want := range []string{"ROTATO OPERATOR CONTROLS", "WRITE-AHEAD SAFETY INVARIANTS"} {
		if !strings.Contains(helpContent, want) {
			t.Errorf("expected help overlay to contain %q", want)
		}
	}

	// Close help overlay with Esc
	updated, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	m = updated.(appModel)
	if m.showHelp {
		t.Fatalf("expected Esc to close help overlay")
	}

	// Trigger offline selftest with 'x'
	updated, cmd := m.Update(tea.KeyPressMsg{Code: 'x', Text: "x"})
	m = updated.(appModel)
	if !m.busy || cmd == nil {
		t.Fatalf("expected 'x' to start offline selftest job")
	}
}
