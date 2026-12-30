// SPDX-License-Identifier: GPL-3.0-only
package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func FuzzResolveSafeTarTarget(f *testing.F) {
	f.Add("lynis")
	f.Add("include/consts")
	f.Add("../../etc/passwd")
	f.Add("/etc/shadow")
	f.Add(`plugins\evil.sh`)
	f.Add("./sub/../lynis")
	f.Add("..")
	f.Add("")

	const absDest = "/tmp/hostgrid-fuzz-dest"
	f.Fuzz(func(t *testing.T, rawName string) {
		target, err := resolveSafeTarTarget(rawName, absDest)
		if err != nil {
			return
		}
		if filepath.Clean(target) != target {
			t.Fatalf("resolved target not clean: %q", target)
		}
		if target != absDest && !strings.HasPrefix(target, absDest+string(os.PathSeparator)) {
			t.Fatalf("resolved target escaped absDest: raw=%q target=%q", rawName, target)
		}
	})
}
