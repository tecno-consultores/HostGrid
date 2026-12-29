// SPDX-License-Identifier: GPL-3.0-only
package updater

import (
	"reflect"
	"slices"
	"testing"
)

func TestNativeArgBuildersLocaleAndRollbackCoverageWarnings(t *testing.T) {
	if got := capDetailRunes("unchanged", 0); got != "unchanged" {
		t.Fatalf("expected unchanged for maxRunes<=0, got %q", got)
	}

	wantC := []string{"LC_ALL=C"}
	for _, pm := range []PackageManager{
		PackageManagerDNF,
		PackageManagerYUM,
		PackageManagerZypper,
		PackageManagerAPK,
	} {
		applyArgs, applyEnv := buildApplyArgs(pm, []string{"openssl"})
		if len(applyArgs) == 0 || !reflect.DeepEqual(applyEnv, wantC) {
			t.Fatalf("%s buildApplyArgs: args=%v env=%v", pm, applyArgs, applyEnv)
		}
		rbArgs, rbEnv := buildRollbackArgs(pm, []string{"openssl=1.0"})
		if len(rbArgs) == 0 || !reflect.DeepEqual(rbEnv, wantC) {
			t.Fatalf("%s buildRollbackArgs: args=%v env=%v", pm, rbArgs, rbEnv)
		}
		rmArgs, rmEnv := buildRemoveArgs(pm, []string{"openssl"})
		if len(rmArgs) == 0 || !reflect.DeepEqual(rmEnv, wantC) {
			t.Fatalf("%s buildRemoveArgs: args=%v env=%v", pm, rmArgs, rmEnv)
		}
	}

	report := &DryRunReport{Warnings: []string{"rollback_coverage=online_only", "keep_me"}}
	applyPrePatchRollbackCoverage(report, RollbackCoveragePartialOffline)
	if report.RollbackCoverage != RollbackCoveragePartialOffline {
		t.Fatalf("expected RollbackCoveragePartialOffline, got %q", report.RollbackCoverage)
	}
	if !slices.Contains(report.Warnings, "rollback_coverage=partial_offline") || !slices.Contains(report.Warnings, "keep_me") {
		t.Fatalf("expected replaced rollback_coverage=partial_offline warning, got %v", report.Warnings)
	}
}
