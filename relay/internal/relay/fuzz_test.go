// SPDX-License-Identifier: GPL-3.0-only
package relay

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func FuzzRelayRouteAndArch(f *testing.F) {
	f.Add(http.MethodGet, "/api/v1/bundles/lynis/3.1.4/download", "amd64")
	f.Add(http.MethodGet, "/api/v1/bundles/lynis/latest/manifest", "noarch")
	f.Add(http.MethodGet, "/api/v1/agents/550e8400-e29b-41d4-a716-446655440001/patch-jobs", "")
	f.Add(http.MethodPost, "/api/v1/agents/------------------------------------/heartbeat", "")
	f.Add(http.MethodPost, "/api/v1/agents/550e8400-e29b-41d4-a716-446655440001/patch-jobs/plan-1/result", "arm64")
	f.Add(http.MethodGet, "/api/v1/bundles/../../etc/passwd", "bad$arch")
	f.Add(http.MethodPost, "/api/v1/snapshots", "386")
	f.Add(http.MethodGet, "/api/v1/users", "mips")

	f.Fuzz(func(t *testing.T, method, path, arch string) {
		_ = hasUnsafePath(path)

		if tool, ver, action, ok := parseBundleRoute(path); ok {
			if !toolNameRe.MatchString(tool) || !toolVersionRe.MatchString(ver) || (action != "manifest" && action != "download") {
				t.Fatalf("parseBundleRoute accepted invalid parts: tool=%q ver=%q action=%q", tool, ver, action)
			}
		}

		if isAllowedForwardRoute(method, path) && strings.HasPrefix(path, "/api/v1/agents/") {
			parts := strings.Split(strings.TrimPrefix(path, "/api/v1/agents/"), "/")
			if len(parts) < 2 || !hostIDRe.MatchString(parts[0]) {
				t.Fatalf("isAllowedForwardRoute accepted invalid hostID in path=%q", path)
			}
		}

		q := url.Values{}
		if arch != "" {
			q.Set("arch", arch)
		}
		req := &http.Request{URL: &url.URL{Path: "/api/v1/bundles/lynis/3.1.4/download", RawQuery: q.Encode()}}
		parsedArch, errMsg := parseArchQuery(req)
		if errMsg == "" && parsedArch != "" && !toolArchRe.MatchString(parsedArch) {
			t.Fatalf("parseArchQuery accepted invalid arch %q from raw %q", parsedArch, arch)
		}
	})
}
