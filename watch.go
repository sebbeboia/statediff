package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// alertRecord is the structured form of a single change event (for --json and --log).
type alertRecord struct {
	Time    string   `json:"time"`
	Host    string   `json:"host"`
	Added   int      `json:"added"`
	Removed int      `json:"removed"`
	Changed int      `json:"changed"`
	Changes []Change `json:"changes"`
}

func cmdWatch(args []string) {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	interval := fs.Duration("interval", 60*time.Second, "time between snapshots")
	rootsCSV := fs.String("roots", strings.Join(defaultRoots, ","),
		"comma-separated roots to scan for SUID/SGID and world-writable files")
	state := fs.String("state", "", "load baseline from and persist latest snapshot to this file")
	sign := fs.String("sign", "", "private key file to sign persisted state")
	verify := fs.Bool("verify", false, "verify signature when loading state file")
	execCmd := fs.String("exec", "", "shell command run on each change; report on stdin, counts in env")
	logFile := fs.String("log", "", "append one JSON record per change to this file")
	asJSON := fs.Bool("json", false, "print alerts as JSON instead of text")
	once := fs.Bool("once", false, "run a single comparison then exit (for cron)")
	ignore := fs.String("ignore", "", "comma-separated substrings; drop matching changes (e.g. comm:kworker)")
	quiet := fs.Bool("quiet", false, "suppress the per-tick 'no changes' heartbeat")
	_ = fs.Parse(args)

	roots := splitCSV(*rootsCSV)
	ignorePats := splitCSV(*ignore)

	// Establish the baseline: from the state file if present, else a fresh capture.
	var baseline *Snapshot
	if *state != "" {
		if _, err := os.Stat(*state); err == nil {
			b, err := loadSnapshot(*state, *verify)
			check(err)
			baseline = b
			logLine("loaded baseline from %s (%s)", *state, baseline.CreatedAt.Format(time.RFC3339))
		}
	}
	if baseline == nil {
		baseline = BuildSnapshot(roots)
		persistState(baseline, *state, *sign)
		logLine("baseline established (%d sections)", len(baseline.Sections))
		if *once {
			// Nothing to compare against yet; baseline is now saved.
			return
		}
	}

	if *once {
		cur := BuildSnapshot(roots)
		handleTick(baseline, cur, ignorePats, *state, *sign, *execCmd, *logFile, *asJSON, *quiet)
		return
	}

	logLine("watching every %s (Ctrl-C to stop)", interval.String())
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	for {
		select {
		case <-ticker.C:
			cur := BuildSnapshot(roots)
			baseline = handleTick(baseline, cur, ignorePats, *state, *sign, *execCmd, *logFile, *asJSON, *quiet)
		case sig := <-stop:
			logLine("received %s, shutting down", sig)
			return
		}
	}
}

// handleTick diffs the new snapshot against the baseline, fires alerts on any
// change, persists the new snapshot, and returns it as the next baseline.
func handleTick(baseline, cur *Snapshot, ignore []string, state, sign, execCmd, logFile string, asJSON, quiet bool) *Snapshot {
	changes := filterChanges(DiffSnapshots(baseline, cur), ignore)
	if len(changes) == 0 {
		if !quiet {
			logLine("no changes")
		}
		persistState(cur, state, sign)
		return cur
	}

	added, removed, changed := countChanges(changes)
	rec := alertRecord{
		Time:    cur.CreatedAt.Format(time.RFC3339),
		Host:    cur.Host,
		Added:   added,
		Removed: removed,
		Changed: changed,
		Changes: changes,
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rec)
	} else {
		fmt.Printf("\n=== ALERT %s  %s  (+%d -%d ~%d) ===\n",
			rec.Time, rec.Host, added, removed, changed)
		fmt.Print(renderChangeReport(changes))
	}

	if logFile != "" {
		appendLog(logFile, rec)
	}
	if execCmd != "" {
		runHook(execCmd, rec, renderChangeReport(changes))
	}

	persistState(cur, state, sign)
	return cur
}

func persistState(s *Snapshot, path, sign string) {
	if path == "" {
		return
	}
	data, err := marshalEnvelope(s, sign)
	if err != nil {
		logLine("warning: could not marshal state: %v", err)
		return
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		logLine("warning: could not write state %s: %v", path, err)
	}
}

func appendLog(path string, rec alertRecord) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		logLine("warning: could not open log %s: %v", path, err)
		return
	}
	defer f.Close()
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
}

// runHook executes a shell command with the report on stdin and change counts
// exposed as environment variables.
func runHook(command string, rec alertRecord, report string) {
	cmd := exec.Command("sh", "-c", command)
	cmd.Env = append(os.Environ(),
		"STATEDIFF_HOST="+rec.Host,
		"STATEDIFF_TIME="+rec.Time,
		"STATEDIFF_ADDED="+strconv.Itoa(rec.Added),
		"STATEDIFF_REMOVED="+strconv.Itoa(rec.Removed),
		"STATEDIFF_CHANGED="+strconv.Itoa(rec.Changed),
	)
	cmd.Stdin = strings.NewReader(report)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		logLine("warning: exec hook failed: %v", err)
	}
}

// logLine writes a timestamped status line to stderr, keeping stdout clean for
// alert payloads.
func logLine(format string, a ...any) {
	ts := time.Now().Format("15:04:05")
	fmt.Fprintf(os.Stderr, "[%s] statediff: %s\n", ts, fmt.Sprintf(format, a...))
}
