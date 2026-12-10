package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/systemdunit"
)

// Human-only terminal rendering. Machine CLI/JSON and redirected output never
// contain ANSI escapes, and color is never the sole indicator of a result.
const (
	menuCyan   = "36"
	menuBlue   = "1;34"
	menuGreen  = "1;32"
	menuYellow = "1;33"
	menuRed    = "1;31"
	menuDim    = "2"
)

func menuTerminal(out io.Writer) (*os.File, bool) {
	file, ok := out.(*os.File)
	if !ok || !terminalIsInteractive(file) {
		return nil, false
	}
	return file, true
}

func menuEscapeCapable(out io.Writer) bool {
	_, tty := menuTerminal(out)
	term := strings.ToLower(strings.TrimSpace(os.Getenv("TERM")))
	// Color preferences are not terminal capabilities: even in monochrome
	// mode an interactive terminal should replace the previous menu frame.
	// Missing TERM is common after sudo/sanitized launchers. A verified TTY
	// may use basic ANSI screen controls; explicit TERM=dumb opts out.
	return tty && term != "dumb"
}

func menuColorEnabled(out io.Writer) bool {
	_, disabled := os.LookupEnv("NO_COLOR")
	// An attached TTY can safely redraw when TERM is unspecified, but that
	// does not establish support for colored SGR styling. Keep plaintext
	// prompts stable until the terminal type is explicitly known.
	return menuEscapeCapable(out) && strings.TrimSpace(os.Getenv("TERM")) != "" &&
		!disabled && os.Getenv("CLICOLOR") != "0"
}

func menuPaint(out io.Writer, role, value string) string {
	if !menuColorEnabled(out) || value == "" || role == "" {
		return value
	}
	return "\x1b[" + role + "m" + value + "\x1b[0m"
}

// Keep a compact title/version line when it fits the actual terminal.
// Otherwise reflow the human title and give the exact build identifier its
// own line. A token wider than the terminal remains intact and copyable.
func menuProgramIdentity(out io.Writer, title, build string) {
	if cols := menuColumns(out); cols > 0 && len(title)+2+len(build) > cols {
		menuNarrowProse(out, "", title, menuBlue)
		fmt.Fprintln(out, menuPaint(out, menuCyan, build))
		return
	}
	fmt.Fprintf(out, "%s  %s\n", menuPaint(out, menuBlue, title), menuPaint(out, menuCyan, build))
}

// Action colors are a single menu-wide vocabulary. They never change
// machine output or the meaning of a confirmation.
func menuActionRole(action string) string {
	switch action {
	case "REMOVE", "DELETE", "UNINSTALL":
		return menuRed
	case "PREPARE", "INSTALL", "UPDATE", "REPAIR", "APPLY":
		return menuYellow
	case "YES":
		return menuGreen
	case "SHOW":
		return menuBlue
	default:
		return menuCyan
	}
}

func menuActionToken(out io.Writer, action string) string {
	return menuPaint(out, menuActionRole(action), action)
}

// A caller declares the action intent. We do NOT infer privilege or scope
// from arbitrary menu wording, which might also contain informational uses
// of words like "remove" or "update".
func menuActionPrompt(out io.Writer, action, prompt string) string {
	if !menuColorEnabled(out) || menuCopyable(prompt) {
		return prompt
	}
	position := strings.Index(prompt, action)
	if position < 0 {
		return menuPaint(out, menuCyan, prompt)
	}
	return menuPaint(out, menuCyan, prompt[:position]) +
		menuActionToken(out, action) +
		menuPaint(out, menuCyan, prompt[position+len(action):])
}

func menuScreen(out io.Writer, title string) {
	if menuEscapeCapable(out) && os.Getenv("STL_NO_CLEAR") != "1" {
		// 2J clears only the visible screen, leaving terminal scrollback intact.
		// Never erase scrollback: it can contain useful diagnostic evidence.
		fmt.Fprint(out, "\x1b[2J\x1b[H")
	}
	if title != "" {
		menuSection(out, title)
	}
}

func menuSection(out io.Writer, title string) {
	menuSectionStyled(out, title, menuBlue)
}

// For action-specific headings use the explicitly selected action, rather
// than guessing semantics from the heading's natural-language words.
func menuActionSection(out io.Writer, title, action string) {
	menuSectionStyled(out, title, menuActionRole(action))
}

func menuRuleWidth(out io.Writer) int {
	cols := menuColumns(out)
	if cols <= 0 {
		return 55
	}
	return max(8, min(55, cols-4))
}

func menuSectionStyled(out io.Writer, title, role string) {
	heading := strings.ToUpper(title)
	if cols := menuColumns(out); cols > 0 && len(heading) > cols {
		// Headings are human prose, unlike copyable tokens. Wrap at word
		// boundaries *before* ANSI painting so escape bytes do not count as
		// visible columns or split across terminal lines.
		heading = wrapTerminalGuidance(heading, max(8, cols-2))
	}
	fmt.Fprintln(out, "\n"+menuPaint(out, role, heading))
	fmt.Fprintln(out, menuPaint(out, menuDim, strings.Repeat("-", menuRuleWidth(out))))
}

// Preserve semantic colors only after short-terminal word wrapping. Never
// insert line breaks into exact URL, Link ID, command or private Setup Link.
func menuNarrowProse(out io.Writer, indent, value, role string) {
	lines := []string{value}
	if !menuCopyable(value) {
		if cols := menuColumns(out); cols > len(indent)+8 {
			lines = strings.Split(wrapTerminalGuidance(value, cols-len(indent)), "\n")
		}
	}
	for _, line := range lines {
		fmt.Fprintln(out, indent+menuPaint(out, role, line))
	}
}

// Numbered choices are the ordered, visible choices for one rendered frame.
// The same slice resolves human input to semantic actions; indices are not
// command identifiers or a stable automation API.
type numberedMenuChoice struct {
	action, title, description, confirmation, shortcut string
}

type numberedMenuChoices []numberedMenuChoice

func (choices numberedMenuChoices) render(out io.Writer, backDescription string) {
	for i, choice := range choices {
		number := strconv.Itoa(i + 1)
		if choice.confirmation == "" {
			menuOption(out, number, choice.title, choice.description)
		} else {
			menuActionOption(out, number, choice.title, choice.description, choice.confirmation)
		}
	}
	menuOption(out, "0", "Back", backDescription)
}

func (choices numberedMenuChoices) resolve(answer string) (numberedMenuChoice, bool) {
	for i, choice := range choices {
		if answer == strconv.Itoa(i+1) || (choice.shortcut != "" && strings.EqualFold(answer, choice.shortcut)) {
			return choice, true
		}
	}
	return numberedMenuChoice{}, false
}

func menuOption(out io.Writer, number, title, description string) {
	menuOptionStyled(out, number, title, description, "")
}

func menuActionOption(out io.Writer, number, title, description, action string) {
	menuOptionStyled(out, number, title, description, menuActionRole(action))
}

func menuOptionStyled(out io.Writer, number, title, description, role string) {
	// Measure before styling: ANSI bytes would otherwise corrupt the
	// length calculation. Exact links/commands stay unbroken.
	cols := menuColumns(out)
	rawDescription := description
	copyable := menuCopyable(description)
	stack := cols > 0 && (cols < 64 || 6+max(22, len(title))+1+len(description) > cols)
	if stack && !copyable && cols > 24 {
		description = strings.ReplaceAll(wrapTerminalGuidance(description, cols-6), "\n", "\n      ")
	}
	if !copyable {
		description = menuPaint(out, menuDim, description)
	}
	entry := menuPaint(out, menuCyan, fmt.Sprintf("%2s", number))
	if stack {
		if cols > 0 && cols <= 28 {
			fmt.Fprintf(out, "  %s\n", entry)
			menuNarrowProse(out, "    ", title, role)
			// Wrap source prose before applying SGR; copyable tokens are
			// preserved exactly without inserted line breaks.
			if copyable {
				menuNarrowProse(out, "    ", rawDescription, "")
			} else {
				menuNarrowProse(out, "    ", rawDescription, menuDim)
			}
			return
		}
		fmt.Fprintf(out, "  %s  %s\n      %s\n", entry, menuPaint(out, role, title), description)
		return
	}
	// Pad the raw title before decoration. Color changes no visible columns.
	fmt.Fprintf(out, "  %s  %s %s\n", entry, menuPaint(out, role, fmt.Sprintf("%-22s", title)), description)
}

// Human-only width; redirected/automation output is never reformatted.
func menuColumns(out io.Writer) int {
	if file, ok := menuTerminal(out); ok {
		if ws, err := unix.IoctlGetWinsize(int(file.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	return 0
}

// URLs, opaque IDs and shell commands must remain exact copyable tokens.
func menuCopyable(value string) bool {
	return strings.Contains(value, "://") || strings.Contains(value, "stl://") ||
		strings.HasPrefix(value, "sudo ") || strings.HasPrefix(value, "bash ") ||
		strings.HasPrefix(value, "stl ") || strings.HasPrefix(value, "curl ")
}

// Group long *prose* on narrow real terminals, but never alter machine,
// redirected, credential or copyable command values.
func menuField(out io.Writer, label, value string) {
	cols := menuColumns(out)
	if cols >= 24 && 2+max(17, len(label))+1+len(value) > cols {
		if menuCopyable(value) {
			menuCopyLine(out, label, value)
			return
		}
		if len(label)+2 > cols {
			menuNarrowProse(out, "  ", label, "")
		} else {
			fmt.Fprintf(out, "  %s\n", label)
		}
		for _, line := range strings.Split(wrapTerminalGuidance(value, max(16, cols-6)), "\n") {
			indent := "      "
			if len(indent)+len(line) > cols {
				// Keep the exact opaque word (for example a reason code)
				// unsplit rather than allowing unnecessary indentation
				// to force a line of human output over the terminal width.
				indent = ""
			}
			fmt.Fprintln(out, indent+menuFieldValue(out, label, line))
		}
		return
	}
	fmt.Fprintf(out, "  %-17s %s\n", label, menuFieldValue(out, label, value))
}

// Keep the entire original token on a dedicated, undecorated line, so
// labels cannot force a command, public key or Link ID to wrap at 60 columns.
// The terminal may soft-wrap tokens wider than itself; we insert no breaks.
func menuCopyLine(out io.Writer, label, exact string) {
	if cols := menuColumns(out); cols >= 24 && len(label)+2 > cols {
		menuNarrowProse(out, "  ", label, menuBlue)
	} else {
		fmt.Fprintf(out, "  %s\n", menuPaint(out, menuBlue, label))
	}
	fmt.Fprintln(out, exact)
}

// Exact copyable commands, private setup links and URLs are never decorated.
func menuFieldValue(out io.Writer, label, value string) string {
	if menuCopyable(value) {
		return value
	}
	if strings.EqualFold(strings.TrimSpace(label), "Status") || strings.EqualFold(strings.TrimSpace(label), "State") {
		v := strings.ToUpper(strings.TrimSpace(value))
		switch {
		case strings.HasPrefix(v, "OK"), strings.HasPrefix(v, "READY"),
			strings.HasPrefix(v, "VERIFIED"), strings.HasPrefix(v, "CONNECTED"):
			return menuPaint(out, menuGreen, value)
		case strings.HasPrefix(v, "FAILED"), strings.HasPrefix(v, "ERROR"),
			strings.HasPrefix(v, "BLOCKED"), strings.HasPrefix(v, "CONFLICT"):
			return menuPaint(out, menuRed, value)
		case strings.HasPrefix(v, "UNKNOWN"):
			return menuPaint(out, menuDim, value)
		case strings.HasPrefix(v, "UNAVAILABLE"):
			return menuPaint(out, menuCyan, value)
		case strings.HasPrefix(v, "WARNING"), strings.HasPrefix(v, "NEEDS"),
			strings.HasPrefix(v, "UNVERIFIED"):
			return menuPaint(out, menuYellow, value)
		}
	}
	return menuPaint(out, menuCyan, value)
}

// Human explanations are paragraphs, never machine output. Indent and
// wrap long prose only in a real terminal; never split opaque Setup Links,
// exact shell commands or remote URLs that operators must copy byte-for-byte.
func menuProse(out io.Writer, message string) {
	// Keep the explicitly authored administrator command on its own line.
	// Surrounding guidance may wrap, but the command remains copyable.
	for _, command := range []string{systemdunit.DefinitionReloadCommand, diagnostics.IPsecStaleExecutableRestart} {
		if before, after, ok := strings.Cut(message, "\n"+command+"\n"); ok {
			menuProse(out, before)
			fmt.Fprintln(out, command)
			menuProse(out, after)
			return
		}
	}
	cols := menuColumns(out)
	if cols == 0 {
		// A real PTY can report a zero-sized window before the terminal
		// sends a resize. Still render bounded readable paragraphs.
		if _, ok := menuTerminal(out); ok {
			cols = 72
		}
	}
	if cols >= 24 && len(message) > cols-4 && !menuCopyable(message) {
		fmt.Fprintln(out, "  "+strings.ReplaceAll(wrapTerminalGuidance(message, max(16, cols-4)), "\n", "\n  "))
		return
	}
	fmt.Fprintln(out, message)
}

// The controlling stdout session AND the destination stderr must both
// support terminal control before rendering a human failure page. A TTY
// stderr alone never makes a redirected/automation stdout interactive.
func menuSessionErrorTTY(stdout, stderr io.Writer) bool {
	return menuEscapeCapable(stdout) && menuEscapeCapable(stderr)
}

// Preserve the stderr channel for failures, while never emitting ANSI
// from an independently interactive stderr when stdout is redirected.
func menuSessionErrorNotice(stdout, stderr io.Writer, message string) {
	if !menuSessionErrorTTY(stdout, stderr) {
		fmt.Fprintf(stderr, "\n[FAILED] %s\n", message)
		return
	}
	menuNotice(stderr, "FAILED", message)
}

// One semantic status vocabulary is shared by notices and health rows.
// The text labels remain present even when color is disabled.
func menuStatusRole(kind string) string {
	switch kind {
	case "OK":
		return menuGreen
	case "WARNING":
		return menuYellow
	case "FAILED", "ERROR", "CONFLICT":
		return menuRed
	case "UNKNOWN":
		return menuDim
	case "UNAVAILABLE":
		return menuCyan
	default:
		return menuBlue
	}
}

func menuNotice(out io.Writer, kind, message string) {
	role := menuStatusRole(kind)
	cols := menuColumns(out)
	if cols >= 24 && len(kind)+len(message)+5 > cols && !menuCopyable(message) {
		fmt.Fprintf(out, "\n%s\n", menuPaint(out, role, "["+kind+"]"))
		fmt.Fprintln(out, "  "+strings.ReplaceAll(wrapTerminalGuidance(message, max(16, cols-4)), "\n", "\n  "))
		return
	}
	fmt.Fprintf(out, "\n%s %s\n", menuPaint(out, role, "["+kind+"]"), message)
}

// A result stays visible until explicitly acknowledged in a real terminal.
// Do not consume an extra line in redirected/automation tests and scripts.
func menuAcknowledge(input io.Reader, reader *bufio.Reader, out io.Writer) {
	in, inOK := input.(*os.File)
	if _, outOK := menuTerminal(out); !inOK || !outOK || !terminalIsInteractive(in) {
		return
	}
	prompt := "Press Enter to continue..."
	if cols := menuColumns(out); cols >= 24 && len(prompt)+1 > cols {
		prompt = "Enter to continue..."
	}
	fmt.Fprint(out, "\n"+menuPaint(out, menuDim, prompt)+" ")
	_, _ = readMenuAnswer(reader)
}
