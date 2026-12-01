package main

import (
	"fmt"
	"sort"
	"strings"
)

// Change is a single difference between two snapshots.
type Change struct {
	Section string `json:"section"`
	Key     string `json:"key"`
	Kind    string `json:"kind"` // "added", "removed", "changed"
	Details string `json:"details,omitempty"`
}

// DiffSnapshots compares two snapshots section by section, matching items by
// their Key, and returns the ordered list of changes.
func DiffSnapshots(oldS, newS *Snapshot) []Change {
	names := unionKeys(oldS.Sections, newS.Sections)
	sort.Strings(names)

	var changes []Change
	for _, name := range names {
		oldItems := indexItems(oldS.Sections[name])
		newItems := indexItems(newS.Sections[name])

		keys := unionItemKeys(oldItems, newItems)
		sort.Strings(keys)

		for _, k := range keys {
			o, inOld := oldItems[k]
			n, inNew := newItems[k]
			switch {
			case inOld && !inNew:
				changes = append(changes, Change{name, k, "removed", ""})
			case !inOld && inNew:
				changes = append(changes, Change{name, k, "added", ""})
			default:
				if d := attrDiff(o.Attrs, n.Attrs); d != "" {
					changes = append(changes, Change{name, k, "changed", d})
				}
			}
		}
	}
	return changes
}

// filterChanges drops changes whose Key or Section contains any ignore
// substring. Used to silence known-noisy churn (e.g. "comm:kworker").
func filterChanges(changes []Change, patterns []string) []Change {
	if len(patterns) == 0 {
		return changes
	}
	out := changes[:0:0]
	for _, c := range changes {
		skip := false
		for _, p := range patterns {
			if p != "" && (strings.Contains(c.Key, p) || strings.Contains(c.Section, p)) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, c)
		}
	}
	return out
}

func indexItems(items []Item) map[string]Item {
	m := make(map[string]Item, len(items))
	for _, it := range items {
		m[it.Key] = it
	}
	return m
}

func unionKeys(a, b map[string][]Item) []string {
	set := map[string]bool{}
	for k := range a {
		set[k] = true
	}
	for k := range b {
		set[k] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

func unionItemKeys(a, b map[string]Item) []string {
	set := map[string]bool{}
	for k := range a {
		set[k] = true
	}
	for k := range b {
		set[k] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

func attrDiff(a, b map[string]string) string {
	set := map[string]bool{}
	for k := range a {
		set[k] = true
	}
	for k := range b {
		set[k] = true
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		if a[k] != b[k] {
			parts = append(parts, fmt.Sprintf("%s: %q -> %q", k, a[k], b[k]))
		}
	}
	return strings.Join(parts, ", ")
}
