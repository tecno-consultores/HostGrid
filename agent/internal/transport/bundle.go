package transport

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	bundleHMACSalt = "hostgrid-bundle-hmac-v1"
	bundleHMACInfo = "hostgrid:bundle:hmac_host:v1"
)

// BundleManifestFile matches SPEC.md section 5.1 file integrity entry.
type BundleManifestFile struct {
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// BundleManifest matches SPEC.md section 5.1 manifest.json schema.
type BundleManifest struct {
	BundleFormatVersion string                        `json:"bundle_format_version"`
	BundleID            string                        `json:"bundle_id"`
	CreatedAt           string                        `json:"created_at"`
	Hostname            string                        `json:"hostname"`
	MachineIDHash       string                        `json:"machine_id_hash"`
	AgentVersion        string                        `json:"agent_version"`
	SignatureMode       string                        `json:"signature_mode"`
	Files               map[string]BundleManifestFile `json:"files"`
}

// ExportOptions controls cryptographic signing of an air-gapped .bundle export.
type ExportOptions struct {
	AgentCredential string
	Ed25519PrivKey  ed25519.PrivateKey
}

type bundleArchiveEntry struct {
	name string
	data []byte
}

// ExportOfflineBundle creates a SPEC.md section 5.1 compliant tar.gz .bundle file.
func ExportOfflineBundle(outputPath string, snap SnapshotPayload, opts ExportOptions) (string, error) {
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o700); err != nil {
		return "", fmt.Errorf("create output dir: %w", err)
	}
	entries, err := buildBundleEntries(snap, opts)
	if err != nil {
		return "", err
	}
	return writeSignedBundleArchive(outputPath, entries)
}

func buildBundleEntries(snap SnapshotPayload, opts ExportOptions) ([]bundleArchiveEntry, error) {
	snapCopy := snap
	snapCopy.ConnectivityMode = "airgapped"
	lynisDat := snapCopy.Lynis.ReportDat
	if lynisDat != "" {
		snapCopy.Lynis.ReportDat = ""
	}
	snapBytes, err := json.MarshalIndent(snapCopy, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal snapshot.json: %w", err)
	}
	filesMeta, archiveEntries := collectPayloadEntries(snapBytes, lynisDat)
	sigMode := resolveBundleSigMode(opts)
	manifestBytes, err := marshalBundleManifest(snapCopy, sigMode, filesMeta)
	if err != nil {
		return nil, err
	}
	sigBytes := computeBundleSignature(manifestBytes, sigMode, opts)
	headerEntries := []bundleArchiveEntry{
		{name: "manifest.json", data: manifestBytes},
		{name: "manifest.sig", data: sigBytes},
	}
	return append(headerEntries, archiveEntries...), nil
}

func collectPayloadEntries(snapBytes []byte, lynisDat string) (map[string]BundleManifestFile, []bundleArchiveEntry) {
	filesMeta := map[string]BundleManifestFile{
		"snapshot.json": {
			SHA256:    sha256HexBytes(snapBytes),
			SizeBytes: int64(len(snapBytes)),
		},
	}
	entries := []bundleArchiveEntry{{name: "snapshot.json", data: snapBytes}}
	if lynisDat != "" {
		lynisBytes := []byte(lynisDat)
		filesMeta["lynis-report.dat"] = BundleManifestFile{
			SHA256:    sha256HexBytes(lynisBytes),
			SizeBytes: int64(len(lynisBytes)),
		}
		entries = append(entries, bundleArchiveEntry{name: "lynis-report.dat", data: lynisBytes})
	}
	return filesMeta, entries
}

func resolveBundleSigMode(opts ExportOptions) string {
	if len(opts.Ed25519PrivKey) == ed25519.PrivateKeySize {
		return "ed25519"
	}
	if opts.AgentCredential != "" {
		return "hmac_host"
	}
	return "sha256_integrity_only"
}

func marshalBundleManifest(
	snapCopy SnapshotPayload,
	sigMode string,
	filesMeta map[string]BundleManifestFile,
) ([]byte, error) {
	manifest := BundleManifest{
		BundleFormatVersion: "1.0",
		BundleID:            newUUIDv4(),
		CreatedAt:           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Hostname:            snapCopy.Hostname,
		MachineIDHash:       snapCopy.MachineIDHash,
		AgentVersion:        snapCopy.AgentVersion,
		SignatureMode:       sigMode,
		Files:               filesMeta,
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("marshal manifest.json: %w", err)
	}
	return manifestBytes, nil
}

func writeSignedBundleArchive(outputPath string, entries []bundleArchiveEntry) (string, error) {
	outFile, err := os.CreateTemp(filepath.Dir(outputPath), ".hostgrid-bundle-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create bundle file: %w", err)
	}
	tmpPath := outFile.Name()
	digest, err := writeEntriesToTempTarGz(outFile, entries)
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := os.Rename(tmpPath, outputPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return digest, nil
}

func writeGzippedTar(dst io.Writer, entries []bundleArchiveEntry) error {
	gzw := gzip.NewWriter(dst)
	if err := writeTarEntries(gzw, entries); err != nil {
		_ = gzw.Close()
		return err
	}
	return gzw.Close()
}

func syncAndCloseFile(f *os.File) error {
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeEntriesToTempTarGz(outFile *os.File, entries []bundleArchiveEntry) (string, error) {
	if err := outFile.Chmod(0o600); err != nil {
		_ = outFile.Close()
		return "", fmt.Errorf("chmod bundle temp file: %w", err)
	}
	hasher := sha256.New()
	if err := writeGzippedTar(io.MultiWriter(outFile, hasher), entries); err != nil {
		_ = outFile.Close()
		return "", err
	}
	if err := syncAndCloseFile(outFile); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func writeTarEntries(dst io.Writer, entries []bundleArchiveEntry) error {
	tw := tar.NewWriter(dst)
	now := time.Now().UTC()
	for _, entry := range entries {
		hdr := &tar.Header{
			Name:     entry.name,
			Mode:     0o600,
			Uid:      0,
			Gid:      0,
			Uname:    "root",
			Gname:    "root",
			Size:     int64(len(entry.data)),
			Typeflag: tar.TypeReg,
			ModTime:  now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(entry.data); err != nil {
			return err
		}
	}
	return tw.Close()
}

// hkdfSHA256SingleBlock implements RFC 5869 HKDF-SHA256 for 32-byte output (zero external deps).
// Matches Python server's derive_bundle_hmac_key(cred_hash) byte-for-byte.
func hkdfSHA256SingleBlock(ikm, salt, info []byte) []byte {
	extract := hmac.New(sha256.New, salt)
	_, _ = extract.Write(ikm)
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	_, _ = expand.Write(info)
	_, _ = expand.Write([]byte{0x01})
	return expand.Sum(nil)
}

func deriveBundleHMACKey(agentCredential string) []byte {
	credHash := sha256HexBytes([]byte(agentCredential))
	return hkdfSHA256SingleBlock([]byte(credHash), []byte(bundleHMACSalt), []byte(bundleHMACInfo))
}

// DeriveExpectedBundleHMACForTest returns the base64 HKDF-SHA256 HMAC signature for manifestBytes.
func DeriveExpectedBundleHMACForTest(agentCredential string, manifestBytes []byte) string {
	key := deriveBundleHMACKey(agentCredential)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(manifestBytes)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func computeBundleSignature(manifestBytes []byte, sigMode string, opts ExportOptions) []byte {
	switch sigMode {
	case "ed25519":
		sig := ed25519.Sign(opts.Ed25519PrivKey, manifestBytes)
		return []byte(base64.StdEncoding.EncodeToString(sig))
	case "hmac_host":
		return []byte(DeriveExpectedBundleHMACForTest(opts.AgentCredential, manifestBytes))
	default:
		return []byte("sha256_integrity_only")
	}
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16],
	)
}
