// Package updater defines the Phase 3 governed patching interfaces and base
// invariants for the HostGrid agent: repository pre-verification, mandatory
// dry-run simulation, safe-mode health checks, and rollback snapshots.
package updater

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// PackageManager identifies the native Linux package manager on the host.
type PackageManager string

const (
	PackageManagerAPT     PackageManager = "apt"
	PackageManagerDNF     PackageManager = "dnf"
	PackageManagerYUM     PackageManager = "yum"
	PackageManagerZypper  PackageManager = "zypper"
	PackageManagerAPK     PackageManager = "apk"
	PackageManagerUnknown PackageManager = "unknown"
)

// ExecutionStatus describes the terminal or intermediate state of an updater run.
type ExecutionStatus string

const (
	StatusDryRunOnly        ExecutionStatus = "dry_run_only"
	StatusBlockedRepoCheck  ExecutionStatus = "blocked_repo_precheck"
	StatusFailedDryRun      ExecutionStatus = "failed_dry_run"
	StatusBlockedReadOnly   ExecutionStatus = "blocked_read_only"
	StatusFailedHealthCheck ExecutionStatus = "failed_healthcheck"
	StatusRolledBack        ExecutionStatus = "rolled_back"
	StatusCompleted         ExecutionStatus = "completed"
)

const detachedRollbackTimeout = 5 * time.Minute

var (
	// ErrMutationDisabled is returned whenever live package mutation is attempted in read-only mode.
	ErrMutationDisabled = errors.New("live package mutation is disabled in read-only mode")
	// ErrRepoPrecheckFailed indicates configured repositories are unreachable or lack valid signatures.
	ErrRepoPrecheckFailed = errors.New("repository pre-verification failed")
	// ErrDryRunFailed indicates the package manager dry-run simulation reported an error.
	ErrDryRunFailed = errors.New("dry-run simulation failed")
	// ErrVerifierRequired indicates no RepoVerifier was wired into the Executor.
	ErrVerifierRequired = errors.New("repository verifier is required")
	// ErrDryRunnerRequired indicates no DryRunner was wired into the Executor.
	ErrDryRunnerRequired = errors.New("dry-run simulator is required")
	// ErrApplierRequired indicates no PackageApplier was wired for live patching.
	ErrApplierRequired = errors.New("package applier is required for live mutation")
	// ErrGuardRequired indicates no SafeModeGuard was wired for live patching.
	ErrGuardRequired = errors.New("safe mode guard is required for live mutation")
	// ErrHealthCheckFailed indicates post-patch Safe Mode verification failed.
	ErrHealthCheckFailed = errors.New("post-patch safe mode health check failed")
	// ErrRollbackFailed indicates automatic Safe Mode rollback did not succeed.
	ErrRollbackFailed = errors.New("safe mode rollback failed")

	validPackageNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$`)
	validPlanIDRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	validServiceNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$`)
	validVersionRe     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+:~_-]{0,127}$`)
)

// RepoCheckResult captures the read-only pre-verification state of configured package repositories.
type RepoCheckResult struct {
	Accessible        bool      `json:"accessible"`
	SignedMetadataOK  bool      `json:"signed_metadata_ok"`
	ConfiguredSources []string  `json:"configured_sources"`
	Detail            string    `json:"detail"`
	CheckedAt         time.Time `json:"checked_at"`
}

// RepoVerifier validates repository reachability and signature metadata prior to any dry-run.
type RepoVerifier interface {
	VerifyRepos(ctx context.Context) (RepoCheckResult, error)
}

// SafeModePolicy governs post-patch health validation and automatic rollback triggers.
type SafeModePolicy struct {
	Enabled                        bool          `json:"enabled"`
	CriticalServices               []string      `json:"critical_services"`
	VerifyControlPlaneReachability bool          `json:"verify_control_plane_reachability"`
	RollbackOnFailure              bool          `json:"rollback_on_failure"`
	HealthCheckTimeout             time.Duration `json:"health_check_timeout"`
}

// DefaultSafeModePolicy returns the recommended conservative Safe Mode defaults.
func DefaultSafeModePolicy() SafeModePolicy {
	return SafeModePolicy{
		Enabled:                        true,
		CriticalServices:               []string{"sshd"},
		VerifyControlPlaneReachability: true,
		RollbackOnFailure:              true,
		HealthCheckTimeout:             30 * time.Second,
	}
}

// PatchRequest describes a governed patch operation requested by the Control Plane.
type PatchRequest struct {
	PlanID     string         `json:"plan_id"`
	Packages   []string       `json:"packages"`
	SafeMode   SafeModePolicy `json:"safe_mode"`
	DryRunOnly bool           `json:"dry_run_only"`
}

// PackageChange summarizes a single package mutation predicted during dry-run.
type PackageChange struct {
	Name           string `json:"name"`
	CurrentVersion string `json:"current_version,omitempty"`
	TargetVersion  string `json:"target_version"`
	Action         string `json:"action"`
}

// RollbackCoverage classifies how completely target packages can be rolled back offline.
type RollbackCoverage string

const (
	RollbackCoverageFullOffline    RollbackCoverage = "full_offline"
	RollbackCoveragePartialOffline RollbackCoverage = "partial_offline"
	RollbackCoverageOnlineOnly     RollbackCoverage = "online_only"
)

// DryRunReport captures the deterministic outcome of a non-mutating simulation.
type DryRunReport struct {
	PlanID           string           `json:"plan_id"`
	PackageManager   PackageManager   `json:"package_manager"`
	Succeeded        bool             `json:"succeeded"`
	RepoVerified     bool             `json:"repo_verified"`
	RollbackCoverage RollbackCoverage `json:"rollback_coverage,omitempty"`
	PlannedChanges   []PackageChange  `json:"planned_changes"`
	Warnings         []string         `json:"warnings,omitempty"`
	SimulatedAt      time.Time        `json:"simulated_at"`
}

// DryRunner simulates package upgrades without mutating host state (e.g. apt-get -s / dnf --assumeno).
type DryRunner interface {
	DryRun(ctx context.Context, req PatchRequest) (DryRunReport, error)
}

// PrePatchSnapshot records baseline host state before applying any governed patch wave.
type PrePatchSnapshot struct {
	PlanID           string            `json:"plan_id"`
	CapturedAt       time.Time         `json:"captured_at"`
	KernelVersion    string            `json:"kernel_version"`
	ActiveServices   []string          `json:"active_services"`
	PackageVersions  map[string]string `json:"package_versions"`
	TargetPackages   []string          `json:"target_packages,omitempty"`
	RollbackCoverage RollbackCoverage  `json:"rollback_coverage,omitempty"`
}

// HealthCheckResult records the outcome of Safe Mode verification after patching.
type HealthCheckResult struct {
	Healthy               bool     `json:"healthy"`
	FailedServices        []string `json:"failed_services,omitempty"`
	ControlPlaneReachable bool     `json:"control_plane_reachable"`
	RollbackRequired      bool     `json:"rollback_required"`
	Detail                string   `json:"detail"`
}

// SafeModeGuard captures pre-patch baselines, verifies post-patch health, and performs rollbacks.
type SafeModeGuard interface {
	CapturePrePatch(ctx context.Context, planID string) (PrePatchSnapshot, error)
	VerifyPostPatch(ctx context.Context, pre PrePatchSnapshot, policy SafeModePolicy) (HealthCheckResult, error)
	Rollback(ctx context.Context, pre PrePatchSnapshot) error
}

// ValidatePatchRequest enforces strict allow-list validation on plan metadata and package names.
func ValidatePatchRequest(req PatchRequest) error {
	if err := validatePlanID(req.PlanID); err != nil {
		return err
	}
	if err := validatePackagesList(req.Packages); err != nil {
		return err
	}
	return validateSafeModePolicy(req.SafeMode)
}

func validatePlanID(planID string) error {
	if strings.TrimSpace(planID) == "" {
		return errors.New("plan_id is required")
	}
	if !validPlanIDRe.MatchString(planID) {
		return errors.New("plan_id contains disallowed characters")
	}
	return nil
}

func validatePackagesList(packages []string) error {
	if len(packages) == 0 {
		return errors.New("at least one package must be specified")
	}
	seen := make(map[string]struct{}, len(packages))
	for _, pkg := range packages {
		if !validPackageNameRe.MatchString(pkg) {
			return fmt.Errorf("invalid package name %q", pkg)
		}
		if _, dup := seen[pkg]; dup {
			return fmt.Errorf("duplicate package name %q", pkg)
		}
		seen[pkg] = struct{}{}
	}
	return nil
}

func validateSafeModePolicy(policy SafeModePolicy) error {
	if policy.HealthCheckTimeout < 0 {
		return errors.New("safe_mode.health_check_timeout cannot be negative")
	}
	for _, svc := range policy.CriticalServices {
		if !validServiceNameRe.MatchString(svc) {
			return fmt.Errorf("invalid critical service name %q", svc)
		}
	}
	return nil
}

func makeTrimmedSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	return set
}

func collectFailedServices(required []string, preSet, activeSet map[string]struct{}) []string {
	var failed []string
	seen := make(map[string]struct{}, len(required))
	for _, svc := range required {
		trimmed := strings.TrimSpace(svc)
		if trimmed == "" || isCriticalServiceHealthy(trimmed, preSet, activeSet) {
			continue
		}
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			failed = append(failed, trimmed)
		}
	}
	return failed
}

// EvaluatePostPatchHealth determines whether a patched host remains healthy under SafeModePolicy.
func EvaluatePostPatchHealth(
	pre PrePatchSnapshot,
	activeAfter []string,
	controlPlaneReachable bool,
	policy SafeModePolicy,
) HealthCheckResult {
	required := policy.CriticalServices
	if len(required) == 0 {
		required = pre.ActiveServices
	}
	failed := collectFailedServices(required, makeTrimmedSet(pre.ActiveServices), makeTrimmedSet(activeAfter))
	cpFailed := policy.VerifyControlPlaneReachability && !controlPlaneReachable
	if len(failed) == 0 && !cpFailed {
		return HealthCheckResult{
			Healthy:               true,
			ControlPlaneReachable: controlPlaneReachable,
			Detail:                "post_patch_health_verified",
		}
	}
	return buildUnhealthyResult(failed, cpFailed, controlPlaneReachable, policy)
}

func buildUnhealthyResult(
	failed []string,
	cpFailed, controlPlaneReachable bool,
	policy SafeModePolicy,
) HealthCheckResult {
	reasons := make([]string, 0, 2)
	if len(failed) > 0 {
		reasons = append(reasons, "missing_critical_services:"+strings.Join(failed, ","))
	}
	if cpFailed {
		reasons = append(reasons, "control_plane_unreachable")
	}
	return HealthCheckResult{
		Healthy:               false,
		FailedServices:        failed,
		ControlPlaneReachable: controlPlaneReachable,
		RollbackRequired:      policy.Enabled && policy.RollbackOnFailure,
		Detail:                strings.Join(reasons, ";"),
	}
}

func isCriticalServiceHealthy(svc string, preSet, activeSet map[string]struct{}) bool {
	if _, ok := activeSet[svc]; ok {
		return true
	}
	alias := sshServiceAlias(svc)
	if alias == "" {
		return false
	}
	_, wasRunning := preSet[alias]
	_, stillRunning := activeSet[alias]
	return wasRunning && stillRunning
}

func sshServiceAlias(svc string) string {
	switch svc {
	case "sshd":
		return "ssh"
	case "ssh":
		return "sshd"
	default:
		return ""
	}
}

// PackageApplier executes validated package upgrades when AllowMutation is explicitly enabled.
type PackageApplier interface {
	ApplyPackages(ctx context.Context, req PatchRequest) error
}

// Executor orchestrates repository pre-checks, dry-run simulation, live apply, and Safe Mode guards.
// AllowMutation defaults to false so Phase 1/2 deployments remain strictly read-only.
type Executor struct {
	Verifier      RepoVerifier
	Runner        DryRunner
	Applier       PackageApplier
	Guard         SafeModeGuard
	AllowMutation bool
}

func (e *Executor) checkPlanPreconditions(req PatchRequest) error {
	if e == nil {
		return errors.New("executor cannot be nil")
	}
	if err := ValidatePatchRequest(req); err != nil {
		return err
	}
	if e.Verifier == nil {
		return ErrVerifierRequired
	}
	if e.Runner == nil {
		return ErrDryRunnerRequired
	}
	return nil
}

// PlanAndVerify executes mandatory repository pre-verification followed by dry-run simulation.
func (e *Executor) PlanAndVerify(ctx context.Context, req PatchRequest) (DryRunReport, error) {
	if err := e.checkPlanPreconditions(req); err != nil {
		return DryRunReport{}, err
	}
	if err := e.verifyRepositories(ctx); err != nil {
		return DryRunReport{}, err
	}
	return e.executeDryRun(ctx, req)
}

func (e *Executor) verifyRepositories(ctx context.Context) error {
	repoRes, err := e.Verifier.VerifyRepos(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRepoPrecheckFailed, err)
	}
	if !repoRes.Accessible || !repoRes.SignedMetadataOK {
		return fmt.Errorf("%w: %s", ErrRepoPrecheckFailed, repoRes.Detail)
	}
	return nil
}

func (e *Executor) executeDryRun(ctx context.Context, req PatchRequest) (DryRunReport, error) {
	report, err := e.Runner.DryRun(ctx, req)
	if err != nil {
		return report, fmt.Errorf("%w: %w", ErrDryRunFailed, err)
	}
	if err := normalizeDryRunPlanID(&report, req.PlanID); err != nil {
		return report, err
	}
	report.RepoVerified = true
	if !report.Succeeded {
		return report, ErrDryRunFailed
	}
	return report, nil
}

func normalizeDryRunPlanID(report *DryRunReport, wantPlanID string) error {
	if report.PlanID == "" {
		report.PlanID = wantPlanID
		return nil
	}
	if report.PlanID != wantPlanID {
		return fmt.Errorf("%w: report plan_id mismatch", ErrDryRunFailed)
	}
	return nil
}

func (e *Executor) checkLiveApplyPreconditions(req PatchRequest) error {
	if err := ValidatePatchRequest(req); err != nil {
		return err
	}
	if !e.AllowMutation {
		return ErrMutationDisabled
	}
	if e.Applier == nil {
		return ErrApplierRequired
	}
	if e.Guard == nil {
		return ErrGuardRequired
	}
	return nil
}

// Apply executes governed dry-run or live mutation with mandatory Safe Mode guardrails.
func (e *Executor) Apply(ctx context.Context, req PatchRequest) (ExecutionStatus, DryRunReport, error) {
	if e == nil {
		return StatusBlockedReadOnly, DryRunReport{}, errors.New("executor cannot be nil")
	}
	if req.DryRunOnly {
		return e.runDryRunOnly(ctx, req)
	}
	if err := e.checkLiveApplyPreconditions(req); err != nil {
		return StatusBlockedReadOnly, DryRunReport{}, err
	}
	status, report, err := e.runDryRunOnly(ctx, req)
	if err != nil {
		return status, report, err
	}
	return e.executeLiveMutation(ctx, req, report)
}

type targetAwareSafeModeGuard interface {
	CapturePrePatchForTargets(ctx context.Context, planID string, targetPackages []string) (PrePatchSnapshot, error)
}

func (e *Executor) capturePrePatchForRequest(ctx context.Context, req PatchRequest) (PrePatchSnapshot, error) {
	if aware, ok := e.Guard.(targetAwareSafeModeGuard); ok {
		return aware.CapturePrePatchForTargets(ctx, req.PlanID, req.Packages)
	}
	return e.Guard.CapturePrePatch(ctx, req.PlanID)
}

func applyPrePatchRollbackCoverage(report *DryRunReport, coverage RollbackCoverage) {
	if coverage == "" {
		return
	}
	report.RollbackCoverage = coverage
	report.Warnings = filterRollbackCoverageWarnings(report.Warnings)
	if coverage != RollbackCoverageFullOffline {
		report.Warnings = append(report.Warnings, "rollback_coverage="+string(coverage))
	}
}

func filterRollbackCoverageWarnings(warnings []string) []string {
	var filtered []string
	for _, w := range warnings {
		if !strings.HasPrefix(w, "rollback_coverage=") {
			filtered = append(filtered, w)
		}
	}
	return filtered
}

func (e *Executor) executeLiveMutation(
	ctx context.Context,
	req PatchRequest,
	report DryRunReport,
) (ExecutionStatus, DryRunReport, error) {
	pre, err := e.capturePrePatchForRequest(ctx, req)
	if err != nil {
		return StatusFailedHealthCheck, report, fmt.Errorf("capture pre-patch baseline: %w", err)
	}
	applyPrePatchRollbackCoverage(&report, pre.RollbackCoverage)
	if applyErr := e.Applier.ApplyPackages(ctx, req); applyErr != nil {
		return e.handleMutationFailure(ctx, pre, req.SafeMode, report, applyErr)
	}
	return e.verifyPostPatchHealth(ctx, pre, req.SafeMode, report)
}

func withOptionalTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d > 0 {
		return context.WithTimeout(ctx, d)
	}
	return ctx, func() {}
}

func (e *Executor) verifyPostPatchHealth(
	ctx context.Context,
	pre PrePatchSnapshot,
	policy SafeModePolicy,
	report DryRunReport,
) (ExecutionStatus, DryRunReport, error) {
	hcCtx, cancel := withOptionalTimeout(ctx, policy.HealthCheckTimeout)
	defer cancel()

	health, verifyErr := e.Guard.VerifyPostPatch(hcCtx, pre, policy)
	if verifyErr != nil {
		return e.handleMutationFailure(ctx, pre, policy, report, fmt.Errorf("%w: %w", ErrHealthCheckFailed, verifyErr))
	}
	if !health.Healthy {
		return e.handleUnhealthyResult(ctx, pre, report, health)
	}
	return StatusCompleted, report, nil
}

func (e *Executor) handleUnhealthyResult(
	ctx context.Context,
	pre PrePatchSnapshot,
	report DryRunReport,
	health HealthCheckResult,
) (ExecutionStatus, DryRunReport, error) {
	hcErr := fmt.Errorf("%w: %s", ErrHealthCheckFailed, health.Detail)
	if health.RollbackRequired {
		return e.triggerRollback(ctx, pre, report, hcErr)
	}
	return StatusFailedHealthCheck, report, hcErr
}

func (e *Executor) runDryRunOnly(ctx context.Context, req PatchRequest) (ExecutionStatus, DryRunReport, error) {
	report, err := e.PlanAndVerify(ctx, req)
	if err != nil {
		if errors.Is(err, ErrRepoPrecheckFailed) {
			return StatusBlockedRepoCheck, report, err
		}
		return StatusFailedDryRun, report, err
	}
	return StatusDryRunOnly, report, nil
}

func (e *Executor) handleMutationFailure(
	ctx context.Context,
	pre PrePatchSnapshot,
	policy SafeModePolicy,
	report DryRunReport,
	cause error,
) (ExecutionStatus, DryRunReport, error) {
	if policy.Enabled && policy.RollbackOnFailure {
		return e.triggerRollback(ctx, pre, report, cause)
	}
	return StatusFailedHealthCheck, report, cause
}

func (e *Executor) triggerRollback(
	ctx context.Context,
	pre PrePatchSnapshot,
	report DryRunReport,
	cause error,
) (ExecutionStatus, DryRunReport, error) {
	// Detach from parent cancellation so an aborted apply/SIGTERM still finishes Safe Mode rollback.
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), detachedRollbackTimeout)
	defer cancel()
	if rbErr := e.Guard.Rollback(rbCtx, pre); rbErr != nil {
		return StatusFailedHealthCheck, report, fmt.Errorf("%w: %w (cause: %v)", ErrRollbackFailed, rbErr, cause)
	}
	return StatusRolledBack, report, cause
}
