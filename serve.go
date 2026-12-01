package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed dashboard.html
var dashboardHTML []byte

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8787", "listen address (keep on loopback)")
	state := fs.String("state", "/var/lib/statediff/state.json", "snapshot state file")
	logFile := fs.String("log", "/var/log/statediff/alerts.jsonl", "alert log (JSONL)")
	_ = fs.Parse(args)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(dashboardHTML)
	})
	mux.HandleFunc("/api/summary", func(w http.ResponseWriter, r *http.Request) {
		serveSummary(w, *state, *logFile)
	})
	mux.HandleFunc("/api/alerts", func(w http.ResponseWriter, r *http.Request) {
		serveAlerts(w, r, *logFile)
	})
	mux.HandleFunc("/api/section", func(w http.ResponseWriter, r *http.Request) {
		serveSection(w, r, *state)
	})

	logLine("dashboard on http://%s  (state=%s)", *addr, *state)
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	check(srv.ListenAndServe())
}

func serveSummary(w http.ResponseWriter, statePath, logPath string) {
	type resp struct {
		Host      string         `json:"host"`
		CreatedAt string         `json:"created_at"`
		Sections  map[string]int `json:"sections"`
		Alerts    int            `json:"alerts"`
		Err       string         `json:"error,omitempty"`
	}
	out := resp{Sections: map[string]int{}}
	if s, err := loadSnapshot(statePath, false); err == nil {
		out.Host = s.Host
		out.CreatedAt = s.CreatedAt.Format(time.RFC3339)
		for k, v := range s.Sections {
			out.Sections[k] = len(v)
		}
	} else {
		out.Err = err.Error()
	}
	out.Alerts = countLines(logPath)
	writeJSON(w, out)
}

func serveAlerts(w http.ResponseWriter, r *http.Request, logPath string) {
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		writeJSON(w, []alertRecord{})
		return
	}
	var recs []alertRecord
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec alertRecord
		if json.Unmarshal([]byte(line), &rec) == nil {
			recs = append(recs, rec)
		}
	}
	for i, j := 0, len(recs)-1; i < j; i, j = i+1, j-1 {
		recs[i], recs[j] = recs[j], recs[i] // newest first
	}
	if len(recs) > limit {
		recs = recs[:limit]
	}
	writeJSON(w, recs)
}

func serveSection(w http.ResponseWriter, r *http.Request, statePath string) {
	name := r.URL.Query().Get("name")
	s, err := loadSnapshot(statePath, false)
	if err != nil {
		writeJSON(w, []Item{})
		return
	}
	items := s.Sections[name]
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
	writeJSON(w, items)
}

func countLines(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := 0
	for _, l := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	return n
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
