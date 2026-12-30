// SPDX-License-Identifier: GPL-3.0-only
package transport

import "testing"

func TestComputeBundleHMACPinnedKATVector(t *testing.T) {
	const (
		katCred     = "hg_agent_kat_credential_v1"
		katManifest = `{"bundle_format_version":"1.0","bundle_id":"00000000-0000-4000-8000-000000000001"}`
		katWantSig  = "f97SpWpfCsIQ1lx9LY5Dea4dSLDw7xfHDzPXxhcl/rI="
	)
	if got := computeBundleHMAC(katCred, []byte(katManifest)); got != katWantSig {
		t.Fatalf("computeBundleHMAC KAT mismatch: got=%q want=%q", got, katWantSig)
	}
}
