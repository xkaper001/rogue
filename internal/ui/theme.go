// Package ui draws the screens. It talks only to package app.
package ui

import (
	"image/color"

	"charm.land/lipgloss/v2"
)

// Theme holds the colours that change with the chosen theme.
type Theme struct {
	Name                               string
	Primary, Bright, Soft, Deep, OnTop string
}

// Themes lists every theme. The first is the default.
var Themes = []Theme{
	{"Rose", "#e11d48", "#fb7185", "#fda4af", "#9f1239", "#fff1f2"},
	{"Zinc", "#d4d4d8", "#fafafa", "#a1a1aa", "#3f3f46", "#18181b"},
	{"Blue", "#3b82f6", "#60a5fa", "#93c5fd", "#1e40af", "#eff6ff"},
	{"Green", "#22c55e", "#4ade80", "#86efac", "#166534", "#052e16"},
	{"Orange", "#f97316", "#fb923c", "#fdba74", "#9a3412", "#fff7ed"},
	{"Violet", "#8b5cf6", "#a78bfa", "#c4b5fd", "#5b21b6", "#f5f3ff"},
	{"Yellow", "#facc15", "#fde047", "#fef08a", "#a16207", "#422006"},
	{"Red", "#ef4444", "#f87171", "#fca5a5", "#991b1b", "#fef2f2"},
}

// The colours every theme shares.
const (
	background = "#0b0b0e"
	raised     = "#131318" // behind a popup
	text       = "#f4f4f5"
	secondary  = "#a1a1aa"
	lines      = "#2e2e35"
	good       = "#4ade80"
	attention  = "#fbbf24"
	danger     = "#f87171"
	info       = "#38bdf8"
	bone       = "#ece6da"
)

// look holds the ready-made styles of a theme.
type look struct {
	Theme
	plain, dim, bold, line                 lipgloss.Style
	good, attention, danger, info          lipgloss.Style
	mark, key, skull, ring, button, active lipgloss.Style
	selected                               color.Color
	selectedText                           string
}

func newLook(t Theme) look {
	fg := func(c string) lipgloss.Style { return lipgloss.NewStyle().Foreground(lipgloss.Color(c)) }
	l := look{
		Theme: t, plain: fg(text), dim: fg(secondary), bold: fg(text).Bold(true), line: fg(lines),
		good: fg(good), attention: fg(attention), danger: fg(danger), info: fg(info),
		mark: fg(t.Bright).Bold(true), key: fg(t.Soft).Bold(true), skull: fg(bone), ring: fg(t.Primary),
		button:       fg(t.OnTop).Background(lipgloss.Color(t.Primary)).Bold(true),
		selectedText: "#ffe4e6",
	}
	if t.Name == "Rose" {
		l.selected = lipgloss.Color("#3a1320")
	} else {
		l.selected = lipgloss.Darken(lipgloss.Color(t.Deep), 0.5)
		l.selectedText = text
	}
	l.active = fg(l.selectedText).Background(l.selected).Bold(true)
	return l
}
