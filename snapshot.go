package main

import (
	"os"
	"sort"
	"time"
)

const snapshotVersion = "statediff/v1"

// Item is one identifiable piece of system state. Key is its stable identity
// (used to match items across snapshots); Attrs holds details whose changes
// are reported as a "changed" entry.
type Item struct {
	Key   string            `json:"key"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

// Snapshot is a point-in-time capture of system state, grouped into sections.
type Snapshot struct {
	Version   string            `json:"version"`
	Host      string            `json:"host"`
	CreatedAt time.Time         `json:"created_at"`
	Roots     []string          `json:"roots"`
	Sections  map[string][]Item `json:"sections"`
}

// BuildSnapshot runs every collector and returns a fully populated Snapshot.
// roots bounds the filesystem walk (SUID/SGID + world-writable scan).
func BuildSnapshot(roots []string) *Snapshot {
	host, _ := os.Hostname()
	s := &Snapshot{
		Version:   snapshotVersion,
		Host:      host,
		CreatedAt: time.Now().UTC(),
		Roots:     roots,
		Sections:  map[string][]Item{},
	}

	s.Sections["listeners"] = collectListeners()
	s.Sections["processes"] = collectProcesses()
	s.Sections["systemd_units"] = collectSystemdUnits()
	s.Sections["cron"] = collectCron()
	s.Sections["firewall"] = collectFirewall()
	s.Sections["packages"] = collectPackages()

	suid, ww := collectFilesystem(roots)
	s.Sections["suid_sgid"] = suid
	s.Sections["world_writable"] = ww

	// Deterministic ordering so signatures over the JSON are stable.
	for name := range s.Sections {
		sortItems(s.Sections[name])
	}
	return s
}

func sortItems(items []Item) {
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
}
