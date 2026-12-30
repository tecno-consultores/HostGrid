// SPDX-License-Identifier: GPL-3.0-only
package collectors

import (
	"strings"
	"testing"
)

func FuzzParseDpkgStatus(f *testing.F) {
	f.Add("Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nSource: openssh (1:9.2p1-2)\nVersion: 1:9.2p1-2\n\n")
	f.Add("Package: linux-image-amd64\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 6.1.106-3\n\n")
	f.Add("Package: removed\nStatus: deinstall ok config-files\nVersion: 1.0\n\n")
	f.Add("Package: half\nStatus: install ok half-installed\nVersion: 1.0\n\n")
	f.Add("Package: minimal\nStatus: install ok installed\nVersion: 2.0\n")
	f.Add("Malformed: line\n continuation\n\n")
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {
		pkgs, _ := ParseDpkgStatus(strings.NewReader(input))
		for _, p := range pkgs {
			if p.PackageManager != "dpkg" || p.Name == "" || p.SourcePackage == "" || p.Arch == "" {
				t.Fatalf("invariant violated for dpkg package: %+v", p)
			}
			if p.Version == "" && p.Epoch == "" {
				t.Fatalf("expected non-empty version or epoch: %+v", p)
			}
		}
	})
}

func FuzzParseSSOutput(f *testing.F) {
	f.Add("Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=101,fd=3))\n")
	f.Add("tcp6 LISTEN 0 128 [::]:443 [::]:* users:((\"nginx\",pid=202,fd=4))\n")
	f.Add("tcp6 LISTEN 0 128 [fe80::1]%eth0:48606 [::]:* users:((\"sshd\",pid=101,fd=3))\n")
	f.Add("tcp6 LISTEN 0 128 [fe80::1%eth0]:443 [::]:* users:((\"nginx\",pid=202,fd=4))\n")
	f.Add("udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:*\n")
	f.Add("tcp ESTAB 0 0 10.0.0.1:443 10.0.0.2:50000\n")
	f.Add("short line\n")

	f.Fuzz(func(t *testing.T, input string) {
		socks := ParseSSOutput(strings.NewReader(input))
		for _, s := range socks {
			switch s.Proto {
			case "tcp", "tcp6", "udp", "udp6":
			default:
				t.Fatalf("unexpected proto %q", s.Proto)
			}
			if s.Port < 0 || s.Port > 65535 || s.LocalAddr == "" {
				t.Fatalf("invalid socket bounds: %+v", s)
			}
			if strings.ContainsAny(s.LocalAddr, "[]%") {
				t.Fatalf("unstripped bracket or zone in LocalAddr: %+v", s)
			}
		}
	})
}

func FuzzParseDeb822Sources(f *testing.F) {
	f.Add("Types: deb\nURIs: https://deb.debian.org/debian\nSuites: bookworm\nComponents: main\n")
	f.Add("\xef\xbb\xbfURIs:\r\n https://a.internal/\r\n .\r\n https://b.internal/\r\nEnabled: yes\r\n")
	f.Add("Types: deb\nURIs: http://disabled.invalid/\nEnabled:\n no\n")
	f.Add("# comment\nmalformed-header\n\n")
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {
		uris := ParseDeb822Sources(strings.NewReader(input))
		for _, u := range uris {
			if u == "" || u == "." {
				t.Fatalf("invalid DEB822 URI emitted: %q", u)
			}
		}
	})
}
