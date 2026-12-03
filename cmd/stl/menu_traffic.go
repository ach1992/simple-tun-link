package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// Extend Local status in place, preserving its immediate read-only default.
// Redirected menu scripts keep their existing input contract; automation
// uses the versioned sample command, never parses interactive text.
func menuTrafficInteractive(input io.Reader, out io.Writer) bool {
	in, ok := input.(*os.File)
	_, interactive := menuTerminal(out)
	return ok && interactive && terminalIsInteractive(in)
}

func menuTrafficAfterStatus(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, options *runtimeOptions, selected domain.Link) {
	if menuTrafficInteractive(input, out) {
		menuTrafficFlow(reader, out, errOut, options, selected, false)
	}
}

// Both entry points use the same passive observation and result/repeat flow.
func menuTrafficFlow(reader *bufio.Reader, out, errOut io.Writer, options *runtimeOptions, selected domain.Link, direct bool) {
	first := direct
	if direct {
		menuSection(out, "Live traffic")
		menuProse(out, "Measure average local RX/TX over the selected duration. No test traffic is generated.")
	}
	for {
		if !first {
			menuOption(out, "S", "Sample traffic", "Measure current local RX/TX; no test traffic")
			prompt := "S = sample, Enter = back: "
			if cols := menuColumns(out); cols >= 24 && len(prompt) > cols {
				prompt = "S: sample, Enter: back: "
			}
			fmt.Fprint(out, menuPaint(out, menuDim, prompt))
			answer, err := readMenuAnswer(reader)
			if errors.Is(err, errMenuInputTooLong) {
				menuNotice(out, "WARNING", "Choose S to sample traffic, or Enter to return.")
				continue
			}
			if err != nil || answer == "" || answer == "0" || strings.EqualFold(answer, "b") || strings.EqualFold(answer, "q") {
				return
			}
			if !strings.EqualFold(answer, "s") {
				menuNotice(out, "WARNING", "Choose S to sample traffic, or Enter to return.")
				continue
			}
		}
		for {
			fmt.Fprint(out, "Sample duration [3s] (0 = back): ")
			raw, err := readMenuAnswer(reader)
			if errors.Is(err, errMenuInputTooLong) {
				menuNotice(out, "WARNING", "Enter a positive duration, for example 3s or 1m.")
				continue
			}
			if err != nil {
				return
			}
			if raw == "0" || strings.EqualFold(raw, "b") || strings.EqualFold(raw, "q") {
				if first {
					return
				}
				break
			}
			if raw == "" {
				raw = defaultTrafficSample.String()
			}
			duration, err := parseTrafficDuration(raw)
			if err != nil {
				menuNotice(out, "WARNING", err.Error()+".")
				continue
			}
			menuNotice(out, "INFO", "Sampling local traffic for "+duration.String()+". No probe packets are generated; Ctrl+C cancels.")
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			result, err := sampleLinkTraffic(ctx, selected.ID, duration, options)
			stop()
			menuScreen(out, "Tunnel / traffic sample")
			if err == nil {
				menuField(out, "Local IP", result.Link.LocalAddress)
				menuField(out, "Other IP", result.Link.PeerAddress)
			} else {
				menuField(out, "Selected local IP", selected.Addresses.Local.String())
				menuField(out, "Selected other IP", selected.Addresses.Peer.String())
			}
			writeTrafficSample(out, errOut, false, result, err)
			break
		}
		first = false
	}
}
