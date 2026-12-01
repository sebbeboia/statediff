package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// defaultRoots are the privilege-escalation-relevant paths scanned for
// SUID/SGID and world-writable files. Broaden with --roots.
var defaultRoots = []string{
	"/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local", "/opt",
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "snapshot":
		cmdSnapshot(os.Args[2:])
	case "diff":
		cmdDiff(os.Args[2:])
	case "keygen":
		cmdKeygen(os.Args[2:])
	case "watch":
		cmdWatch(os.Args[2:])
	case "serve":
		cmdServe(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `statediff - diff the live state of a system, not its files

usage:
  statediff snapshot [-o FILE] [-sign KEY] [-roots a,b,c]
  statediff diff [--verify] [--json] <old> <new>
  statediff watch [-interval 60s] [-exec CMD] [-log FILE] [-state FILE] [-roots a,b,c]
  statediff serve [-addr 127.0.0.1:8787] [-state FILE] [-log FILE]
  statediff keygen [-o KEY]

examples:
  statediff keygen -o host.key
  statediff snapshot -sign host.key -o before.json
  # ... time passes, things change ...
  statediff snapshot -sign host.key -o after.json
  statediff diff --verify before.json after.json
`)
}

func cmdSnapshot(args []string) {
	fs := flag.NewFlagSet("snapshot", flag.ExitOnError)
	out := fs.String("o", "", "output file (default: stdout)")
	sign := fs.String("sign", "", "private key file to sign the snapshot")
	rootsCSV := fs.String("roots", strings.Join(defaultRoots, ","),
		"comma-separated roots to scan for SUID/SGID and world-writable files")
	_ = fs.Parse(args)

	snap := BuildSnapshot(splitCSV(*rootsCSV))
	data, err := marshalEnvelope(snap, *sign)
	check(err)

	if *out == "" {
		os.Stdout.Write(append(data, '\n'))
		return
	}
	check(os.WriteFile(*out, append(data, '\n'), 0o644))

	total := 0
	for _, items := range snap.Sections {
		total += len(items)
	}
	signed := "unsigned"
	if *sign != "" {
		signed = "signed"
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d sections, %d items, %s)\n",
		*out, len(snap.Sections), total, signed)
}

func cmdDiff(args []string) {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	verify := fs.Bool("verify", false, "verify signatures on both snapshots first")
	asJSON := fs.Bool("json", false, "emit changes as JSON")
	ignore := fs.String("ignore", "", "comma-separated substrings; drop matching changes")
	_ = fs.Parse(args)

	rest := fs.Args()
	if len(rest) != 2 {
		fmt.Fprintln(os.Stderr, "usage: statediff diff [--verify] [--json] [--ignore csv] <old> <new>")
		os.Exit(2)
	}

	oldS, err := loadSnapshot(rest[0], *verify)
	check(err)
	newS, err := loadSnapshot(rest[1], *verify)
	check(err)

	changes := filterChanges(DiffSnapshots(oldS, newS), splitCSV(*ignore))

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		check(enc.Encode(changes))
	} else {
		printChanges(oldS, newS, changes)
	}
	if len(changes) > 0 {
		os.Exit(1) // diff-style: non-zero when differences exist
	}
}

func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("o", "statediff.key", "output private key file")
	_ = fs.Parse(args)

	pub, err := generateKey(*out)
	check(err)
	fmt.Fprintf(os.Stderr, "wrote private key: %s (mode 0600)\nwrote public key:  %s.pub\npublic key: %s\n",
		*out, *out, pub)
}

func printChanges(oldS, newS *Snapshot, changes []Change) {
	fmt.Printf("statediff: %s @ %s  ->  %s @ %s\n",
		oldS.Host, oldS.CreatedAt.Format(time.RFC3339),
		newS.Host, newS.CreatedAt.Format(time.RFC3339))
	if len(changes) == 0 {
		fmt.Println("no changes")
		return
	}
	fmt.Print(renderChangeReport(changes))
}

// renderChangeReport formats a grouped, human-readable body + summary line.
func renderChangeReport(changes []Change) string {
	var b strings.Builder
	section := ""
	added, removed, changed := countChanges(changes)
	for _, c := range changes {
		if c.Section != section {
			fmt.Fprintf(&b, "\n## %s\n", c.Section)
			section = c.Section
		}
		switch c.Kind {
		case "added":
			fmt.Fprintf(&b, "  + %s\n", c.Key)
		case "removed":
			fmt.Fprintf(&b, "  - %s\n", c.Key)
		case "changed":
			fmt.Fprintf(&b, "  ~ %s (%s)\n", c.Key, c.Details)
		}
	}
	fmt.Fprintf(&b, "\nsummary: %d added, %d removed, %d changed\n", added, removed, changed)
	return b.String()
}

func countChanges(changes []Change) (added, removed, changed int) {
	for _, c := range changes {
		switch c.Kind {
		case "added":
			added++
		case "removed":
			removed++
		case "changed":
			changed++
		}
	}
	return added, removed, changed
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
