// SPDX-License-Identifier: GPL-3.0-only

import crypto from "node:crypto";
import zlib from "node:zlib";
import type { APIRequestContext, Page } from "@playwright/test";

export const ADMIN_USER = process.env.HOSTGRID_QA_ADMIN_USER ?? "qa_admin";
export const ADMIN_PASS = process.env.HOSTGRID_QA_ADMIN_PASS ?? "placeholder-qa-admin-pass-2026!";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Decode(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** Generate RFC 6238 6-digit SHA-1 TOTP code for a given Base32 secret and optional step offset. */
export function generateTotp(secretBase32: string, stepOffset = 0): string {
  const key = base32Decode(secretBase32);
  const step = Math.floor(Date.now() / 1000 / 30) + stepOffset;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = (hmac[hmac.length - 1] ?? 0) & 0x0f;
  const code =
    (((hmac[offset] ?? 0) & 0x7f) << 24) |
    (((hmac[offset + 1] ?? 0) & 0xff) << 16) |
    (((hmac[offset + 2] ?? 0) & 0xff) << 8) |
    ((hmac[offset + 3] ?? 0) & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

function createTarHeader(name: string, size: number): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, "utf8");
  header.write("0000644\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(size.toString(8).padStart(11, "0") + "\0", 124, 12, "ascii");
  const mtime = Math.floor(Date.now() / 1000).toString(8).padStart(11, "0") + "\0";
  header.write(mtime, 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header.write("0", 156, 1, "ascii");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  let checksum = 0;
  for (let i = 0; i < 512; i += 1) {
    checksum += header[i] ?? 0;
  }
  header.write(checksum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  return header;
}

export function buildTarGz(entries: ReadonlyArray<{ readonly name: string; readonly data: Buffer }>, level = 1): Buffer {
  const chunks: Buffer[] = [];
  for (const entry of entries) {
    chunks.push(createTarHeader(entry.name, entry.data.length));
    chunks.push(entry.data);
    const rem = entry.data.length % 512;
    if (rem !== 0) {
      chunks.push(Buffer.alloc(512 - rem, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(chunks), { level });
}

export function createValidAirGapBundle(opts: {
  readonly hostname: string;
  readonly machineIdHash: string;
  readonly collectedAt: string;
  readonly hardeningIndex: number;
}): Buffer {
  const lynisReport = Buffer.from(
    [
      "lynis_version=3.1.4",
      `hardening_index=${opts.hardeningIndex}`,
      "warning[]=SSH-7408|Consider hardening SSH configuration|sshd_config|",
      "",
    ].join("\n"),
    "utf8"
  );
  const snapshotObj = {
    hostname: opts.hostname,
    machine_id_hash: opts.machineIdHash,
    environment: "prod",
    collected_at: opts.collectedAt,
    agent_version: "0.2.0",
    connectivity_mode: "airgapped",
    probe: {
      os_family: "debian",
      os_name: "Debian GNU/Linux",
      os_version: "12",
      kernel_version: "6.1.0-26-amd64",
      arch: "amd64",
      init_system: "systemd",
      capabilities: {
        package_manager: { status: "supported", binary: "/var/lib/dpkg/status", fallback_used: false },
        network_inspector: { status: "supported", binary: "ss", fallback_used: false },
      },
    },
    packages: [
      {
        package_manager: "dpkg",
        name: "openssl",
        source_package: "openssl",
        epoch: "",
        version: "3.0.11-1~deb12u2",
        release: "",
        arch: "amd64",
      },
    ],
    network: {
      listening_sockets: [
        { proto: "tcp", local_addr: "0.0.0.0", port: 22, process: "sshd", pid: 412 },
      ],
    },
    services: [{ name: "ssh.service", state: "running", init_system: "systemd" }],
    sysctl: { "net.ipv4.ip_forward": "0" },
    repos: { access_ok: true, gpg_verified: true, configured_sources: ["deb https://mirror.internal/debian bookworm main"] },
    lynis: { executed: true, lynis_version: "3.1.4", report_dat: lynisReport.toString("utf8") },
  };
  const snapshotBuf = Buffer.from(JSON.stringify(snapshotObj), "utf8");
  const manifestObj = {
    bundle_format_version: "1.0",
    bundle_id: crypto.randomUUID(),
    created_at: opts.collectedAt,
    hostname: opts.hostname,
    machine_id_hash: opts.machineIdHash,
    agent_version: "0.2.0",
    signature_mode: "sha256_integrity_only",
    files: {
      "snapshot.json": {
        sha256: crypto.createHash("sha256").update(snapshotBuf).digest("hex"),
        size_bytes: snapshotBuf.length,
      },
      "lynis-report.dat": {
        sha256: crypto.createHash("sha256").update(lynisReport).digest("hex"),
        size_bytes: lynisReport.length,
      },
    },
  };
  const manifestBuf = Buffer.from(JSON.stringify(manifestObj), "utf8");
  const sigBuf = Buffer.from("sha256_integrity_only\n", "utf8");
  return buildTarGz([
    { name: "manifest.json", data: manifestBuf },
    { name: "manifest.sig", data: sigBuf },
    { name: "snapshot.json", data: snapshotBuf },
    { name: "lynis-report.dat", data: lynisReport },
  ]);
}

export function createLargeTarGz(payloadBytes: number): Buffer {
  // Use random incompressible data at gzip level 0 so upload size exceeds 45 MB cleanly in <250ms.
  const payload = crypto.randomBytes(payloadBytes);
  return buildTarGz([{ name: "lynis/payload.bin", data: payload }], zlib.constants.Z_NO_COMPRESSION);
}

export const API_URL = process.env.E2E_API_URL ?? "http://api:8000";

let cachedAdminJwt: string | null = null;

export async function apiAdminToken(request: APIRequestContext): Promise<string> {
  if (cachedAdminJwt) {
    return cachedAdminJwt;
  }
  const res = await request.post(`${API_URL}/api/v1/auth/login`, {
    data: { username: ADMIN_USER, password: ADMIN_PASS },
  });
  if (!res.ok()) {
    throw new Error(`Admin API login failed (${res.status()}): ${await res.text()}`);
  }
  const body = (await res.json()) as { access_token: string };
  cachedAdminJwt = body.access_token;
  return cachedAdminJwt;
}

export async function ensureUser(
  request: APIRequestContext,
  adminJwt: string,
  user: { readonly username: string; readonly email: string; readonly password: string; readonly role: string }
): Promise<void> {
  const res = await request.post(`${API_URL}/api/v1/users`, {
    headers: { Authorization: `Bearer ${adminJwt}` },
    data: user,
  });
  if (res.status() !== 201 && res.status() !== 409) {
    throw new Error(`Failed creating user ${user.username}: ${res.status()} ${await res.text()}`);
  }
}

export async function loginViaUi(page: Page, username: string, password: string): Promise<void> {
  await page.goto("/");
  await page.getByLabel("Usuario").fill(username);
  await page.getByLabel("Contraseña").fill(password);
  await page.getByRole("button", { name: "Iniciar sesión" }).click();
}
