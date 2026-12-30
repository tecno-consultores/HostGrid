// SPDX-License-Identifier: GPL-3.0-only
package updater

import (
	"strings"
	"testing"
)

func FuzzParseZypperDryRunLine(f *testing.F) {
	f.Add("openssh (8.4p1-1.1 -> 8.4p1-2.1)")
	f.Add("openssh               8.4p1-1.1 -> 8.4p1-2.1")
	f.Add("v | openSUSE-Leap-15.6-Update | openssl | 3.1.4-1.1 | 3.1.4-2.1 | x86_64")
	f.Add("v | curl | 7.88.0 | 7.88.1 | x86_64")
	f.Add("S | Repository | Name | Current Version | Available Version | Arch")
	f.Add("--+------------+------+-----------------+-------------------+-----")
	f.Add("note foo -> bar")
	f.Add("")

	f.Fuzz(func(t *testing.T, line string) {
		ch, ok := parseZypperDryRunLine(strings.TrimSpace(line))
		if !ok {
			return
		}
		if ch.Name == "" || ch.TargetVersion == "" || !containsDigit(ch.TargetVersion) || ch.Action != "upgrade" {
			t.Fatalf("invalid zypper PackageChange parsed: %+v", ch)
		}
	})
}

func FuzzValidatePatchRequest(f *testing.F) {
	f.Add("plan-001", "openssh-server", "sshd")
	f.Add("550e8400-e29b-41d4-a716-446655440000", "libssl3", "nginx")
	f.Add("", "curl", "sshd")
	f.Add("plan-1", "--assume-yes", "sshd")
	f.Add("plan-1", "curl;id", "sshd")
	f.Add("plan-1", "curl", "sshd;rm -rf /")

	f.Fuzz(func(t *testing.T, planID, pkg, svc string) {
		err := ValidatePatchRequest(PatchRequest{
			PlanID:   planID,
			Packages: []string{pkg},
			SafeMode: SafeModePolicy{
				Enabled:          true,
				CriticalServices: []string{svc},
			},
		})
		if err != nil {
			return
		}
		if strings.HasPrefix(pkg, "-") || !validPlanIDRe.MatchString(planID) ||
			!validPackageNameRe.MatchString(pkg) || !validServiceNameRe.MatchString(svc) {
			t.Fatalf("ValidatePatchRequest accepted invalid inputs: planID=%q pkg=%q svc=%q", planID, pkg, svc)
		}
	})
}
