package main

import (
	"image/color"

	"charm.land/lipgloss/v2"
)

// Palette inspired by Charm's modern dark aesthetic.
var (
	cBgCard     = lipgloss.Color("#161925")
	cBorder     = lipgloss.Color("#2D334D")
	cBorderHot  = lipgloss.Color("#B388FF")
	cViolet     = lipgloss.Color("#B388FF")
	cPink       = lipgloss.Color("#FF79C6")
	cCyan       = lipgloss.Color("#67E8F9")
	cEmerald    = lipgloss.Color("#34D399")
	cAmber      = lipgloss.Color("#FBBF24")
	cCoral      = lipgloss.Color("#F87171")
	cText       = lipgloss.Color("#E2E8F0")
	cMuted      = lipgloss.Color("#94A3B8")
	cDim        = lipgloss.Color("#64748B")
	cBadgeBg    = lipgloss.Color("#1E2235")
	cSelectedBg = lipgloss.Color("#2A2148")
)

type theme struct {
	brand       lipgloss.Style
	headerBar   lipgloss.Style
	pillOK      lipgloss.Style
	pillWarn    lipgloss.Style
	pillErr     lipgloss.Style
	pillInfo    lipgloss.Style
	kpiCard     lipgloss.Style
	kpiLabel    lipgloss.Style
	kpiValue    lipgloss.Style
	panel       lipgloss.Style
	panelActive lipgloss.Style
	panelTitle  lipgloss.Style
	detailKey   lipgloss.Style
	detailVal   lipgloss.Style
	auditTS     lipgloss.Style
	auditPhase  lipgloss.Style
	auditOK     lipgloss.Style
	auditWarn   lipgloss.Style
	auditErr    lipgloss.Style
	footerBar   lipgloss.Style
	keyHint     lipgloss.Style
	keyDesc     lipgloss.Style
	bannerInfo  lipgloss.Style
	bannerErr   lipgloss.Style
}

func newTheme() theme {
	pillBase := lipgloss.NewStyle().
		Padding(0, 1).
		Bold(true).
		Background(cBadgeBg)

	return theme{
		brand: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#0F172A")).
			Background(cViolet).
			Padding(0, 1),
		headerBar: lipgloss.NewStyle().
			Padding(0, 1),
		pillOK:   pillBase.Foreground(cEmerald),
		pillWarn: pillBase.Foreground(cAmber),
		pillErr:  pillBase.Foreground(cCoral),
		pillInfo: pillBase.Foreground(cCyan),
		kpiCard: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(cBorder).
			Background(cBgCard).
			Padding(0, 1),
		kpiLabel: lipgloss.NewStyle().
			Foreground(cMuted).
			Bold(false),
		kpiValue: lipgloss.NewStyle().
			Foreground(cText).
			Bold(true),
		panel: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(cBorder).
			Padding(0, 1),
		panelActive: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(cBorderHot).
			Padding(0, 1),
		panelTitle: lipgloss.NewStyle().
			Bold(true).
			Foreground(cPink),
		detailKey: lipgloss.NewStyle().
			Foreground(cMuted).
			Width(12),
		detailVal: lipgloss.NewStyle().
			Foreground(cText),
		auditTS: lipgloss.NewStyle().
			Foreground(cDim),
		auditPhase: lipgloss.NewStyle().
			Foreground(cCyan).
			Bold(true),
		auditOK: lipgloss.NewStyle().
			Foreground(cEmerald),
		auditWarn: lipgloss.NewStyle().
			Foreground(cAmber),
		auditErr: lipgloss.NewStyle().
			Foreground(cCoral),
		footerBar: lipgloss.NewStyle().
			Foreground(cMuted).
			Padding(0, 1),
		keyHint: lipgloss.NewStyle().
			Foreground(cViolet).
			Bold(true),
		keyDesc: lipgloss.NewStyle().
			Foreground(cMuted),
		bannerInfo: lipgloss.NewStyle().
			Foreground(cCyan).
			Background(cBadgeBg).
			Padding(0, 1).
			Bold(true),
		bannerErr: lipgloss.NewStyle().
			Foreground(cCoral).
			Background(cBadgeBg).
			Padding(0, 1).
			Bold(true),
	}
}

func stateBadge(state string) (string, color.Color) {
	switch state {
	case "COMPLETED_TOTP_AND_PASSWORD":
		return "✓ TOTP+PW", cEmerald
	case "COMPLETED_PASSWORD_ROTATED":
		return "✓ ROTATED", cEmerald
	case "COMPLETED_TOTP_ONLY":
		return "✓ TOTP", cEmerald
	case "IN_PROGRESS":
		return "◉ ACTIVE", cCyan
	case "STAGED":
		return "◈ STAGED", cAmber
	case "STAGED_UNVERIFIED":
		return "⚠ UNVERIF", cAmber
	case "VERIFYING":
		return "◎ VERIFY", cAmber
	case "NEEDS_HUMAN_RECOVERY":
		return "⚠ RECOVER", cCoral
	case "FAILED_NO_CHANGE":
		return "✕ NO CHG", cCoral
	case "FAILED_TRANSIENT":
		return "✕ RETRY", cCoral
	case "SKIPPED_HAS_MFA":
		return "↷ HAS MFA", cMuted
	case "SKIPPED_MFA_CHALLENGE":
		return "↷ MFA ASK", cMuted
	case "SKIPPED_CAPTCHA":
		return "↷ CAPTCHA", cMuted
	case "SKIPPED_OUT_OF_SCOPE":
		return "⊘ SCOPE", cDim
	case "SKIPPED_OFF_DOMAIN":
		return "⊘ DOMAIN", cDim
	case "SKIPPED_UNREACHABLE":
		return "⊘ DEAD", cDim
	case "SKIPPED_LOGIN_NOT_FOUND":
		return "↷ NO FORM", cMuted
	case "SKIPPED_LOGIN_REJECTED":
		return "✕ BAD PW", cAmber
	case "SKIPPED_LOCKED_OUT":
		return "⚠ LOCKED", cCoral
	case "SKIPPED_UNSUPPORTED_AUTH":
		return "↷ SSO/OTH", cMuted
	default:
		return "○ PENDING", cText
	}
}
