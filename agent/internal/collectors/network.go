package collectors

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/tecno-consultores/HostGrid/agent/internal/probe"
)

// ListeningSocket matches SPEC.md section 4.5 network listener schema.
type ListeningSocket struct {
	Proto     string `json:"proto"`
	LocalAddr string `json:"local_addr"`
	Port      int    `json:"port"`
	Process   string `json:"process"`
	PID       *int   `json:"pid,omitempty"`
}

// NetworkPayload wraps collected listening sockets.
type NetworkPayload struct {
	ListeningSockets []ListeningSocket `json:"listening_sockets"`
}

var (
	ssProcRe      = regexp.MustCompile(`"([^"]+)",pid=(\d+)`)
	netstatProcRe = regexp.MustCompile(`^(\d+)/(.+)$`)
)

// CollectNetwork inspects active listening sockets using ss -> netstat -> /proc/net/tcp fallback.
func CollectNetwork(ctx context.Context, env probe.Env) NetworkPayload {
	root := normalizeRoot(env.RootDir)
	if sockets, ok := tryCollectNetworkCLI(ctx, env); ok {
		return NetworkPayload{ListeningSockets: sockets}
	}
	return NetworkPayload{ListeningSockets: collectProcNetSockets(root)}
}

func tryCollectNetworkCLI(ctx context.Context, env probe.Env) ([]ListeningSocket, bool) {
	if env.LookPath == nil {
		return nil, false
	}
	if out, ok := runNetCmd(ctx, env.LookPath, "ss", "-tulnp"); ok {
		return ParseSSOutput(bytes.NewReader(out)), true
	}
	if out, ok := runNetCmd(ctx, env.LookPath, "netstat", "-tulnp"); ok {
		return ParseNetstatOutput(bytes.NewReader(out)), true
	}
	return nil, false
}

func runNetCmd(
	ctx context.Context,
	lookPath func(string) (string, error),
	name string,
	args ...string,
) ([]byte, bool) {
	bin, err := lookPath(name)
	if err != nil {
		return nil, false
	}
	out, err := exec.CommandContext(ctx, bin, args...).Output() // #nosec G204 -- ss/netstat resolved via LookPath with fixed args
	return out, err == nil
}

func collectProcNetSockets(root string) []ListeningSocket {
	sockets := []ListeningSocket{}
	for _, spec := range []struct{ rel, proto, stateHex string }{
		{"proc/net/tcp", "tcp", "0A"},
		{"proc/net/tcp6", "tcp6", "0A"},
		{"proc/net/udp", "udp", "07"},
		{"proc/net/udp6", "udp6", "07"},
	} {
		sockets = append(sockets, readProcNetFile(filepath.Join(root, spec.rel), spec.proto, spec.stateHex)...)
	}
	return sockets
}

func readProcNetFile(path, proto, stateHex string) []ListeningSocket {
	f, err := os.Open(path) // #nosec G304 -- fixed /proc/net/{tcp,udp}* path under validated rootDir
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return parseProcNetWithState(f, proto, stateHex)
}

// ParseSSOutput parses output from `ss -tulnp`.
func ParseSSOutput(r io.Reader) []ListeningSocket {
	scanner := bufio.NewScanner(r)
	sockets := []ListeningSocket{}
	for scanner.Scan() {
		if sock, ok := parseSSLine(scanner.Text()); ok {
			sockets = append(sockets, sock)
		}
	}
	return sockets
}

func isListeningSSState(proto, state string) bool {
	if proto == "tcp" || proto == "tcp6" {
		return state == "LISTEN"
	}
	return state == "UNCONN"
}

func resolveSSProto(fields []string) string {
	proto := normalizeProto(fields[0])
	if proto == "" || !isListeningSSState(proto, fields[1]) {
		return ""
	}
	return proto
}

func parseSSLine(line string) (ListeningSocket, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return ListeningSocket{}, false
	}
	proto := resolveSSProto(fields)
	addr, port, ok := splitHostPort(fields[4])
	if proto == "" || !ok {
		return ListeningSocket{}, false
	}
	proc, pidPtr := extractSSProcess(fields)
	return ListeningSocket{
		Proto:     proto,
		LocalAddr: addr,
		Port:      port,
		Process:   proc,
		PID:       pidPtr,
	}, true
}

func extractSSProcess(fields []string) (string, *int) {
	if len(fields) < 7 {
		return "", nil
	}
	m := ssProcRe.FindStringSubmatch(strings.Join(fields[6:], " "))
	if len(m) != 3 {
		return "", nil
	}
	return m[1], parseOptionalInt(m[2])
}

func parseOptionalInt(raw string) *int {
	v, err := strconv.Atoi(raw)
	if err != nil {
		return nil
	}
	return &v
}

// ParseNetstatOutput parses output from `netstat -tulnp`.
func ParseNetstatOutput(r io.Reader) []ListeningSocket {
	scanner := bufio.NewScanner(r)
	sockets := []ListeningSocket{}
	for scanner.Scan() {
		if sock, ok := parseNetstatLine(scanner.Text()); ok {
			sockets = append(sockets, sock)
		}
	}
	return sockets
}

func isListeningNetstatState(proto, state string) bool {
	if proto == "tcp" || proto == "tcp6" {
		return state == "LISTEN"
	}
	return state != "ESTABLISHED"
}

func resolveNetstatProto(fields []string) string {
	proto := normalizeProto(fields[0])
	if proto == "" || !isListeningNetstatState(proto, fields[5]) {
		return ""
	}
	return proto
}

func parseNetstatLine(line string) (ListeningSocket, bool) {
	fields := strings.Fields(line)
	if len(fields) < 6 {
		return ListeningSocket{}, false
	}
	proto := resolveNetstatProto(fields)
	addr, port, ok := splitHostPort(fields[3])
	if proto == "" || !ok {
		return ListeningSocket{}, false
	}
	proc, pidPtr := extractNetstatProcess(fields[5:])
	return ListeningSocket{
		Proto:     proto,
		LocalAddr: addr,
		Port:      port,
		Process:   proc,
		PID:       pidPtr,
	}, true
}

func extractNetstatProcess(candidates []string) (string, *int) {
	for _, candidate := range candidates {
		if m := netstatProcRe.FindStringSubmatch(candidate); len(m) == 3 {
			return strings.TrimRight(m[2], ":"), parseOptionalInt(m[1])
		}
	}
	return "", nil
}

// ParseProcNetTCP decodes Linux /proc/net/tcp and /proc/net/tcp6 LISTEN (0A) sockets.
func ParseProcNetTCP(r io.Reader, proto string) []ListeningSocket {
	return parseProcNetWithState(r, proto, "0A")
}

func parseProcNetWithState(r io.Reader, proto, wantState string) []ListeningSocket {
	scanner := bufio.NewScanner(r)
	sockets := []ListeningSocket{}
	if !scanner.Scan() {
		return sockets
	}
	for scanner.Scan() {
		if sock, ok := parseProcNetLine(scanner.Text(), proto, wantState); ok {
			sockets = append(sockets, sock)
		}
	}
	return sockets
}

func parseProcNetLine(line, proto, wantState string) (ListeningSocket, bool) {
	fields := strings.Fields(line)
	if len(fields) < 4 || !strings.EqualFold(fields[3], wantState) {
		return ListeningSocket{}, false
	}
	ipStr, port, ok := parseProcEndpoint(fields[1])
	if !ok {
		return ListeningSocket{}, false
	}
	return ListeningSocket{Proto: proto, LocalAddr: ipStr, Port: port}, true
}

func parseProcEndpoint(raw string) (string, int, bool) {
	hexIP, hexPort, ok := strings.Cut(raw, ":")
	if !ok {
		return "", 0, false
	}
	port, portOK := parseProcHexPort(hexPort)
	ipStr, ipOK := decodeProcHexIP(hexIP)
	if !portOK || !ipOK {
		return "", 0, false
	}
	return ipStr, port, true
}

func parseProcHexPort(hexPort string) (int, bool) {
	port64, err := strconv.ParseInt(hexPort, 16, 32)
	if err != nil || port64 < 0 || port64 > 65535 {
		return 0, false
	}
	return int(port64), true
}

func decodeProcHexIP(hexAddr string) (string, bool) {
	raw, err := hex.DecodeString(hexAddr)
	if err != nil {
		return "", false
	}
	if len(raw) == 4 {
		return fmt.Sprintf("%d.%d.%d.%d", raw[3], raw[2], raw[1], raw[0]), true
	}
	if len(raw) == 16 {
		return decodeProcIPv6(raw), true
	}
	return "", false
}

func decodeProcIPv6(raw []byte) string {
	ip := make(net.IP, 16)
	for word := 0; word < 4; word++ {
		base := word * 4
		ip[base], ip[base+1], ip[base+2], ip[base+3] = raw[base+3], raw[base+2], raw[base+1], raw[base]
	}
	return ip.String()
}

func normalizeProto(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch lower {
	case "tcp", "tcp6", "udp", "udp6":
		return lower
	default:
		return ""
	}
}

func splitHostPort(endpoint string) (string, int, bool) {
	idx := strings.LastIndexByte(endpoint, ':')
	if idx < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(strings.TrimSpace(endpoint[idx+1:]))
	if err != nil || port < 0 || port > 65535 {
		return "", 0, false
	}
	return cleanEndpointAddr(endpoint[:idx]), port, true
}

var endpointBracketReplacer = strings.NewReplacer("[", "", "]", "")

func cleanEndpointAddr(raw string) string {
	addr := strings.TrimSpace(raw)
	if before, _, found := strings.Cut(addr, "%"); found {
		addr = before
	}
	addr = strings.TrimSpace(endpointBracketReplacer.Replace(addr))
	if addr == "*" || addr == "" {
		return "0.0.0.0"
	}
	return addr
}
