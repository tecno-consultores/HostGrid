package collectors

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

func TestParseSSNetstatAndProcNetEdgeCases(t *testing.T) {
	ssInput := strings.Join([]string{
		"Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process",
		`tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=101,fd=3))`,
		`tcp6  LISTEN 0      128    [::]:443           [::]:*            users:(("nginx",pid=202,fd=4))`,
		`udp   UNCONN 0      0      127.0.0.1:53       0.0.0.0:*         users:(("dnsmasq",pid=303,fd=5))`,
		`tcp   ESTAB  0      0      10.0.0.1:443       10.0.0.2:50000`,
		`udp   ESTAB  0      0      10.0.0.1:53000     8.8.8.8:53`,
		`raw   UNCONN 0      0      0.0.0.0:1          0.0.0.0:*`,
		`short`,
	}, "\n")
	ssSockets := ParseSSOutput(strings.NewReader(ssInput))
	if len(ssSockets) != 3 {
		t.Fatalf("expected exactly 3 listening sockets from ss (ESTAB excluded), got %+v", ssSockets)
	}
	for _, s := range ssSockets {
		if s.LocalAddr == "10.0.0.1" {
			t.Fatalf("ESTAB socket must not be included in ss output: %+v", s)
		}
	}

	netstatInput := strings.Join([]string{
		"Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
		"tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      404/apache2",
		"tcp6       0      0 :::8443                 :::*                    LISTEN      505/hostgrid-relay",
		"udp        0      0 127.0.0.1:123           0.0.0.0:*                           606/ntpd",
		"tcp        0      0 10.0.0.1:22             10.0.0.2:41234          ESTABLISHED 707/sshd",
		"udp        0      0 10.0.0.1:55555          8.8.8.8:53              ESTABLISHED 808/dig",
		"raw        0      0 0.0.0.0:1               0.0.0.0:*               LISTEN      909/raw",
	}, "\n")
	nsSockets := ParseNetstatOutput(strings.NewReader(netstatInput))
	if len(nsSockets) != 3 {
		t.Fatalf("expected exactly 3 listening sockets from netstat (ESTABLISHED excluded), got %+v", nsSockets)
	}
	for _, s := range nsSockets {
		if s.LocalAddr == "10.0.0.1" {
			t.Fatalf("ESTABLISHED socket must not be included in netstat output: %+v", s)
		}
	}

	// Empty reader edge case
	if empty := ParseProcNetTCP(strings.NewReader(""), "tcp"); len(empty) != 0 {
		t.Fatalf("expected 0 sockets for empty /proc/net reader, got %+v", empty)
	}

	// Fallback to /proc/net/{tcp,tcp6,udp,udp6} when ss and netstat are unavailable
	tmp := t.TempDir()
	procNet := filepath.Join(tmp, "proc", "net")
	if err := os.MkdirAll(procNet, 0o755); err != nil {
		t.Fatal(err)
	}
	tcpContent := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345",
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346",
		"   2: 0100007F:1F91 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 12347",
		"   3: 00000000:10000 00000000:0000 0A 00000000:00000000",
		"   4: 00000000:-1 00000000:0000 0A 00000000:00000000",
		"   5: MALFORMED_NO_COLON 00000000:0000 0A 00000000:00000000",
		"   6: ZZZZZZZZ:0050 00000000:0000 0A 00000000:00000000",
	}, "\n")
	tcp6Content := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue",
		"   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000",
		"   1: 00000000000000000000000001000000:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000",
	}, "\n")
	udpContent := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue",
		"   0: 0100007F:0035 00000000:0000 07 00000000:00000000",
		"   1: 0100007F:007B 00000000:0000 01 00000000:00000000",
	}, "\n")
	udp6Content := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue",
		"   0: 00000000000000000000000001000000:0222 00000000000000000000000000000000:0000 07 00000000:00000000",
	}, "\n")
	for name, content := range map[string]string{
		"tcp":  tcpContent,
		"tcp6": tcp6Content,
		"udp":  udpContent,
		"udp6": udp6Content,
	} {
		if err := os.WriteFile(filepath.Join(procNet, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	res := CollectNetwork(context.Background(), probe.Env{
		RootDir: tmp,
		LookPath: func(string) (string, error) {
			return "", errors.New("missing")
		},
	})
	if len(res.ListeningSockets) != 6 {
		t.Fatalf("expected 6 /proc/net listening sockets (2 tcp + 2 tcp6 + 1 udp + 1 udp6), got %+v", res.ListeningSockets)
	}
	if _, _, ok := parseProcEndpoint("00000000:10000"); ok {
		t.Fatal("expected out-of-range hex port 0x10000 (65536) to be rejected")
	}
	if _, _, ok := parseProcEndpoint("00000000:-1"); ok {
		t.Fatal("expected negative hex port -1 to be rejected")
	}
}
