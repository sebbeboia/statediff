package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// collectListeners parses /proc/net/{tcp,tcp6,udp,udp6} for genuine listeners.
// TCP is recorded only in the LISTEN state. For UDP there is no LISTEN state,
// so connected sockets (client flows like browser QUIC/DNS) and ephemeral
// high-port binds are excluded, leaving real service ports (DHCP, mDNS, ...).
func collectListeners() []Item {
	ephLow := ephemeralPortLow()
	var items []Item
	files := []struct{ path, proto string }{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp6"},
		{"/proc/net/udp", "udp"},
		{"/proc/net/udp6", "udp6"},
	}
	for _, f := range files {
		data, err := os.ReadFile(f.path)
		if err != nil {
			continue
		}
		isUDP := strings.HasPrefix(f.proto, "udp")
		for i, line := range strings.Split(string(data), "\n") {
			if i == 0 {
				continue // header row
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			if isUDP {
				// fields[2] is the remote addr:port; nonzero => connected client.
				if isConnectedPeer(fields[2]) {
					continue
				}
			} else if fields[3] != "0A" { // TCP must be in LISTEN
				continue
			}
			ip, port := parseHexAddr(fields[1])
			if port == 0 {
				continue
			}
			if isUDP && port >= ephLow {
				continue // ephemeral client-side bind, not a service
			}
			items = append(items, Item{
				Key: f.proto + "/" + ip + ":" + strconv.Itoa(port),
				Attrs: map[string]string{
					"proto": f.proto,
					"addr":  ip,
					"port":  strconv.Itoa(port),
					"scope": addrScope(ip),
				},
			})
		}
	}
	return items
}

// isConnectedPeer reports whether a /proc/net remote "ADDR:PORT" hex field is
// set (a connected socket) rather than all-zero (unbound).
func isConnectedPeer(hexAddrPort string) bool {
	parts := strings.SplitN(hexAddrPort, ":", 2)
	if len(parts) != 2 {
		return false
	}
	return strings.Trim(parts[0], "0") != "" || strings.Trim(parts[1], "0") != ""
}

// ephemeralPortLow returns the low bound of the local ephemeral port range
// (default 32768) so client-side UDP binds can be filtered out.
func ephemeralPortLow() int {
	const def = 32768
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return def
	}
	f := strings.Fields(string(data))
	if len(f) == 0 {
		return def
	}
	n, err := strconv.Atoi(f[0])
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// addrScope classifies a bind address for exposure tracking.
func addrScope(ip string) string {
	switch ip {
	case "0.0.0.0", "::":
		return "any"
	case "::1":
		return "loopback"
	}
	if strings.HasPrefix(ip, "127.") {
		return "loopback"
	}
	return "iface"
}

// parseHexAddr decodes the kernel's hex "ADDR:PORT" notation for v4 and v6.
func parseHexAddr(s string) (string, int) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return s, 0
	}
	port, _ := strconv.ParseInt(parts[1], 16, 32)
	hexIP := parts[0]
	switch len(hexIP) {
	case 8: // IPv4, little-endian
		b, err := hex.DecodeString(hexIP)
		if err != nil || len(b) != 4 {
			return hexIP, int(port)
		}
		return net.IPv4(b[3], b[2], b[1], b[0]).String(), int(port)
	case 32: // IPv6: four little-endian 32-bit words
		b, err := hex.DecodeString(hexIP)
		if err != nil || len(b) != 16 {
			return hexIP, int(port)
		}
		ipb := make([]byte, 16)
		for i := 0; i < 4; i++ {
			w := b[i*4 : i*4+4]
			ipb[i*4+0], ipb[i*4+1], ipb[i*4+2], ipb[i*4+3] = w[3], w[2], w[1], w[0]
		}
		return net.IP(ipb).String(), int(port)
	}
	return hexIP, int(port)
}

// collectProcesses aggregates running processes by executable path so the diff
// reports "a new kind of process appeared", not per-PID churn.
func collectProcesses() []Item {
	type agg struct {
		comm, exe, sample string
	}
	m := map[string]*agg{}

	self := os.Getpid()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue // not a PID dir
		}
		if pid == self {
			continue // never alert on the watcher itself
		}
		base := "/proc/" + e.Name()
		comm := readTrim(base + "/comm")
		exe, _ := os.Readlink(base + "/exe")
		key := exe
		if key == "" {
			if comm == "" {
				continue
			}
			key = "comm:" + comm
		}
		if _, ok := m[key]; ok {
			continue
		}
		raw, _ := os.ReadFile(base + "/cmdline")
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " "))
		m[key] = &agg{comm: comm, exe: exe, sample: cmdline}
	}

	var items []Item
	for k, a := range m {
		attrs := map[string]string{"comm": a.comm, "exe": a.exe}
		if a.sample != "" {
			attrs["cmdline_sample"] = a.sample
		}
		items = append(items, Item{Key: k, Attrs: attrs})
	}
	return items
}

// collectSystemdUnits lists all service units and their load/active/sub state.
func collectSystemdUnits() []Item {
	out, err := runCmd("systemctl", "list-units", "--type=service", "--all",
		"--no-legend", "--no-pager", "--plain")
	if err != nil {
		return nil
	}
	var items []Item
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		items = append(items, Item{
			Key: fields[0],
			Attrs: map[string]string{
				"load":   fields[1],
				"active": fields[2],
				"sub":    fields[3],
			},
		})
	}
	return items
}

// collectCron reads system crontabs and per-user spool files.
func collectCron() []Item {
	paths := []string{"/etc/crontab"}
	for _, g := range []string{
		"/etc/cron.d/*",
		"/var/spool/cron/crontabs/*",
		"/var/spool/cron/*",
	} {
		matches, _ := filepath.Glob(g)
		paths = append(paths, matches...)
	}

	var items []Item
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			items = append(items, Item{
				Key:   p + " :: " + t,
				Attrs: map[string]string{"file": p, "entry": t},
			})
		}
	}
	return items
}

// collectFirewall captures iptables and/or nftables rules, best-effort.
func collectFirewall() []Item {
	var items []Item
	if out, err := runCmd("iptables", "-S"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if line == "" {
				continue
			}
			items = append(items, Item{
				Key:   "iptables:" + line,
				Attrs: map[string]string{"backend": "iptables", "rule": line},
			})
		}
	}
	if out, err := runCmd("nft", "list", "ruleset"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			l := strings.TrimSpace(line)
			if l == "" {
				continue
			}
			items = append(items, Item{
				Key:   "nft:" + l,
				Attrs: map[string]string{"backend": "nft", "rule": l},
			})
		}
	}
	return items
}

// collectPackages lists installed packages (dpkg, falling back to rpm).
func collectPackages() []Item {
	var items []Item
	if out, err := runCmd("dpkg-query", "-W", "-f", "${Package} ${Version}\n"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			ver := ""
			if len(fields) > 1 {
				ver = fields[1]
			}
			items = append(items, Item{Key: fields[0], Attrs: map[string]string{"version": ver}})
		}
		return items
	}
	if out, err := runCmd("rpm", "-qa"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if line != "" {
				items = append(items, Item{Key: line})
			}
		}
	}
	return items
}

// collectFilesystem walks the given roots once, recording SUID/SGID binaries
// (with a content hash so tampering is visible) and world-writable files.
func collectFilesystem(roots []string) (suid, worldWritable []Item) {
	seen := map[string]bool{}
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				switch path {
				case "/proc", "/sys", "/dev", "/run":
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || seen[path] {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			mode := info.Mode()
			perm := mode.Perm()

			if mode&fs.ModeSetuid != 0 || mode&fs.ModeSetgid != 0 {
				seen[path] = true
				attrs := map[string]string{
					"mode":   fmt.Sprintf("%04o", perm),
					"setuid": strconv.FormatBool(mode&fs.ModeSetuid != 0),
					"setgid": strconv.FormatBool(mode&fs.ModeSetgid != 0),
					"size":   strconv.FormatInt(info.Size(), 10),
				}
				if h := hashFile(path); h != "" {
					attrs["sha256"] = h
				}
				suid = append(suid, Item{Key: path, Attrs: attrs})
			}
			if perm&0o002 != 0 {
				worldWritable = append(worldWritable, Item{
					Key:   path,
					Attrs: map[string]string{"mode": fmt.Sprintf("%04o", perm)},
				})
			}
			return nil
		})
	}
	return suid, worldWritable
}

func hashFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func runCmd(name string, args ...string) (string, error) {
	if _, err := exec.LookPath(name); err != nil {
		return "", err
	}
	out, err := exec.Command(name, args...).Output()
	return string(out), err
}
