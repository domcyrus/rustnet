// Run from the OpenSnitch v1.8.0 daemon module on Linux. No daemon or privileges needed.
package upstream_test

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/evilsocket/opensnitch/daemon/conman"
	"github.com/evilsocket/opensnitch/daemon/procmon"
	"github.com/evilsocket/opensnitch/daemon/rule"
)

func TestStagedRules(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const exe = "/usr/bin/demo"
	const timestamp = "2026-12-01T00:00:00.000Z"
	type object = map[string]any
	rows := []object{}
	for i, ip := range []string{"192.0.2.10", "2001:db8::10"} {
		rows = append(rows, object{
			"id": strconv.Itoa(i), "protocol": []string{"TCP", "UDP"}[i], "direction": "outbound",
			"local":     object{"ip": []string{"192.0.2.1", "2001:db8::1"}[i], "port": 50000, "address_kind": "unicast"},
			"remote":    object{"ip": ip, "port": 443, "address_kind": "unicast"},
			"container": nil, "kubernetes": nil, "historic": false, "created_at": timestamp, "last_activity": timestamp,
			"process":  object{"executable": exe, "attribution_match": "procfs-exact"},
			"security": object{"findings": []string{"tls_weak_cipher"}},
		})
	}
	data, err := json.Marshal(object{"schema_version": 1, "type": "snapshot", "timestamp": timestamp,
		"runtime":          object{"capture_status": "healthy", "snapshot_generation": 1},
		"stats":            object{"packets_dropped": 0, "capture_packets_dropped": 0, "interface_packets_dropped": 0},
		"connection_count": len(rows), "connections": rows})
	must(err)
	dir := t.TempDir()
	capture := filepath.Join(dir, "capture")
	must(os.WriteFile(capture, data, 0600))
	run := func(args ...string) []byte {
		t.Helper()
		out, err := exec.Command(os.Getenv("RUSTNET_OPENSNITCH"), append([]string{"--input", capture, "--json"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return out
	}
	var report struct{ Entries []struct{ ID string } }
	must(json.Unmarshal(run(), &report))
	stage := filepath.Join(dir, "stage")
	run("--action", "deny", "--output", stage, "--select", report.Entries[0].ID, "--select", report.Entries[1].ID)

	loader, err := rule.NewLoader(false)
	must(err)
	must(loader.Load(filepath.Join(stage, "rules")))
	if loader.NumRules() != 2 {
		t.Fatal("expected two rules")
	}
	match := func(path, ip string, port uint, proto string, want rule.Action) {
		t.Helper()
		got := loader.FindFirstMatch(&conman.Connection{Process: &procmon.Process{Path: path}, DstIP: net.ParseIP(ip), DstPort: port, Protocol: proto})
		if (got == nil && want != "") || (got != nil && got.Action != want) {
			t.Fatalf("%s %s:%d %s got %v, want %s", path, ip, port, proto, got, want)
		}
	}
	const ip = "192.0.2.10"
	match(exe, ip, 443, "tcp", "")
	match(exe, "2001:db8::10", 443, "udp6", "")
	// Compile enabled copies in memory. Never persist them.
	for _, r := range loader.GetAll() {
		if r.Enabled || r.Precedence || len(r.Operator.List) != 4 {
			t.Fatal("unsafe rule")
		}
		r.Enabled = true
		must(loader.Replace(r, false))
	}
	match(exe, ip, 443, "tcp", rule.Deny)
	match(exe, "2001:db8::10", 443, "udp6", rule.Deny)
	match(strings.ToUpper(exe), ip, 443, "tcp", "")
	match(exe+"-other", ip, 443, "tcp", "")
	match(exe, "192.0.2.11", 443, "tcp", "")
	match(exe, ip, 80, "tcp", "")
	match(exe, ip, 443, "udp", "")
	match(exe, "2001:db8::10", 443, "udp", "")
	earlier := &rule.Rule{Name: "000-existing", Enabled: true, Action: rule.Allow, Duration: rule.Always, Operator: rule.Operator{Type: rule.Simple, Operand: rule.OpTrue}}
	must(loader.Add(earlier, false))
	match(exe, ip, 443, "tcp", rule.Deny)
	earlier.Precedence = true
	must(loader.Replace(earlier, false))
	match(exe, ip, 443, "tcp", rule.Allow)
	earlier.Precedence = false
	earlier.Action = rule.Reject
	must(loader.Replace(earlier, false))
	match(exe, ip, 443, "tcp", rule.Reject)
}
