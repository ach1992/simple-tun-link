package main

import (
	"bufio"
	"context"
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
func menuTrafficAfterStatus(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, options *runtimeOptions, id domain.LinkID) {
	in, ok := input.(*os.File)
	if _, interactive := menuTerminal(out); !ok || !interactive || !terminalIsInteractive(in) {
		return
	}
	for {
		menuOption(out, "S", "Sample traffic", "Measure current local RX/TX; no test traffic")
		menuProse(out, "Enter S to sample or return with Enter.")
		prompt := "Press Enter to continue... "
		if cols := menuColumns(out); cols >= 24 && len(prompt) > cols {
			prompt = "Enter to continue... "
		}
		fmt.Fprint(out, menuPaint(out, menuDim, prompt))
		answer, err := readMenuAnswer(reader)
		if err != nil || answer == "" || answer == "0" || strings.EqualFold(answer, "b") || strings.EqualFold(answer, "q") {
			return
		}
		if !strings.EqualFold(answer, "s") {
			menuNotice(out, "WARNING", "Choose S to sample traffic, or Enter to return.")
			continue
		}
		for {
			fmt.Fprint(out, "Sample duration [3s] (0 = back): ")
			raw, err := readMenuAnswer(reader)
			if err != nil || raw == "0" || strings.EqualFold(raw, "b") || strings.EqualFold(raw, "q") {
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
			result, err := sampleLinkTraffic(ctx, id, duration, options)
			stop()
			menuScreen(out, "Tunnel / traffic sample")
			writeTrafficSample(out, errOut, false, result, err)
			break
		}
	}
}
