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
		`tcp   LISTEN 0      128    [::]:443           [::]:*            users:(("nginx",pid=202,fd=4))`,
		`udp   UNCONN 0      0      127.0.0.1:53       0.0.0.0:*         users:(("dnsmasq",pid=303,fd=5))`,
		`tcp   ESTAB  0      0      10.0.0.1:443       10.0.0.2:50000`,
		`short`,
	}, "\n")
	ssSockets := ParseSSOutput(strings.NewReader(ssInput))
	if len(ssSockets) < 2 {
		t.Fatalf("expected >=2 listening sockets from ss, got %+v", ssSockets)
	}

	netstatInput := strings.Join([]string{
		"Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
		"tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      404/apache2",
		"tcp6       0      0 :::8443                 :::*                    LISTEN      505/hostgrid-relay",
		"udp        0      0 127.0.0.1:123           0.0.0.0:*                           606/ntpd",
		"tcp        0      0 10.0.0.1:22             10.0.0.2:41234          ESTABLISHED 707/sshd",
	}, "\n")
	nsSockets := ParseNetstatOutput(strings.NewReader(netstatInput))
	if len(nsSockets) < 2 {
		t.Fatalf("expected >=2 listening sockets from netstat, got %+v", nsSockets)
	}

	// Fallback to /proc/net/tcp and /proc/net/tcp6 when ss and netstat are unavailable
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
	}, "\n")
	tcp6Content := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue",
		"   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000",
		"   1: 00000000000000000000000001000000:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000",
	}, "\n")
	if err := os.WriteFile(filepath.Join(procNet, "tcp"), []byte(tcpContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procNet, "tcp6"), []byte(tcp6Content), 0o600); err != nil {
		t.Fatal(err)
	}

	res := CollectNetwork(context.Background(), probe.Env{
		RootDir: tmp,
		LookPath: func(string) (string, error) {
			return "", errors.New("missing")
		},
	})
	if len(res.ListeningSockets) != 4 {
		t.Fatalf("expected 4 /proc/net listening sockets (2 tcp + 2 tcp6), got %+v", res.ListeningSockets)
	}
}
