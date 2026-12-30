// SPDX-License-Identifier: GPL-3.0-only
// Realistic concurrent multi-agent fleet ingestion load suite (k6).
import http from "k6/http";
import { check, sleep } from "k6";

http.setResponseCallback(http.expectedStatuses(200, 201));

const BASE_URL = __ENV.API_BASE_URL || "http://api:8000";
const ADMIN_USER = __ENV.HOSTGRID_QA_ADMIN_USER || "qa_admin";
const ADMIN_PASS = __ENV.HOSTGRID_QA_ADMIN_PASS || "placeholder-qa-admin-pass-2026!";
const FLEET_VUS = Number(__ENV.HOSTGRID_FLEET_VUS || 20);
const FLEET_DURATION = __ENV.HOSTGRID_FLEET_DURATION || "25s";
const PACKAGE_COUNT = Number(__ENV.HOSTGRID_FLEET_PACKAGES || 250);

export const options = {
  vus: FLEET_VUS,
  duration: FLEET_DURATION,
  setupTimeout: "60s",
  teardownTimeout: "30s",
  thresholds: {
    http_req_failed: ["rate<0.01"],
    checks: ["rate>0.99"],
    "checks{phase:teardown}": ["rate==1"],
    "http_req_duration{endpoint:heartbeat}": ["p(95)<500"],
    "http_req_duration{endpoint:snapshot}": ["p(95)<2500"],
    "http_req_duration{endpoint:audit_verify}": ["p(95)<1500"],
  },
};

function makeMachineIdHash(index) {
  const hex = index.toString(16).padStart(8, "0");
  return `${hex}a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c`;
}

function makeIdempotencyUuid(vu, iter) {
  const v = (vu >>> 0).toString(16).padStart(8, "0");
  const i = (iter & 0xffff).toString(16).padStart(4, "0");
  const t = (Date.now() % 0x1000000000000).toString(16).padStart(12, "0");
  return `${v}-${i}-4000-8000-${t}`;
}

function buildPackages(vuIdx, iter) {
  const pkgs = [];
  for (let i = 0; i < PACKAGE_COUNT; i += 1) {
    const patch = i === 0 ? iter : 0;
    pkgs.push({
      package_manager: "dpkg",
      name: `hg-pkg-${String(i).padStart(3, "0")}`,
      source_package: `hg-src-${String(i).padStart(3, "0")}`,
      epoch: "",
      version: `1.${vuIdx}.${patch}-1+deb12u1`,
      release: "",
      arch: "amd64",
    });
  }
  return pkgs;
}

function buildSnapshotPayload(agent, vuIdx, iter) {
  return {
    host_id: agent.host_id,
    hostname: agent.hostname,
    machine_id_hash: agent.machine_id_hash,
    environment: "prod",
    collected_at: new Date().toISOString(),
    agent_version: "0.3.2",
    connectivity_mode: "lan",
    probe: {
      os_family: "debian",
      os_name: "Debian GNU/Linux",
      os_version: "12",
      kernel_version: "6.1.0-25-amd64",
      arch: "amd64",
      init_system: "systemd",
      capabilities: {
        package_manager: { status: "supported", binary: "dpkg", fallback_used: false },
        systemd_security: { status: "supported", binary: "systemd-analyze", fallback_used: false },
      },
    },
    packages: buildPackages(vuIdx, iter),
    network: {
      listening_sockets: [
        { proto: "tcp", local_addr: "0.0.0.0", port: 22, process: "sshd", pid: 412 },
        { proto: "tcp", local_addr: "127.0.0.1", port: 5432, process: "postgres", pid: 801 },
      ],
    },
    services: [
      { name: "sshd", state: "running", init_system: "systemd" },
      { name: "cron", state: "running", init_system: "systemd" },
    ],
    sysctl: {
      "net.ipv4.ip_forward": "0",
      "kernel.kptr_restrict": "2",
      "ssh.PermitRootLogin": "no",
    },
    repos: {
      access_ok: true,
      gpg_verified: true,
      configured_sources: ["deb http://deb.debian.org/debian bookworm main"],
      check_detail: "k6 fleet simulation",
    },
    lynis: {
      executed: true,
      lynis_version: "3.1.4",
      report_dat:
        "hardening_index=76\nlynis_tests_done=180\nwarning[]=SSH-7408|Check SSH config|-|\nsuggestion[]=KRNL-6000|Harden sysctl|-|\n",
    },
  };
}

export function setup() {
  const loginRes = http.post(
    `${BASE_URL}/api/v1/auth/login`,
    JSON.stringify({ username: ADMIN_USER, password: ADMIN_PASS }),
    { headers: { "Content-Type": "application/json" } }
  );
  const adminToken = loginRes.status === 200 ? loginRes.json("access_token") : null;
  const loginOk = check(loginRes, {
    "fleet setup login succeeded": (r) => r.status === 200 && Boolean(adminToken),
  });
  if (!loginOk || !adminToken) {
    throw new Error(
      `fleet setup admin login failed: status=${loginRes.status} body=${String(loginRes.body || "").slice(0, 200)}`
    );
  }
  const adminHeaders = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${adminToken}`,
  };

  const agents = [];
  for (let i = 0; i < FLEET_VUS; i += 1) {
    const tokenRes = http.post(
      `${BASE_URL}/api/v1/enrollments/tokens`,
      JSON.stringify({ label: `k6-fleet-${i}`, environment: "prod", ttl_minutes: 30 }),
      { headers: adminHeaders }
    );
    const enrollmentToken = tokenRes.status === 201 ? tokenRes.json("enrollment_token") : null;
    const tokenOk = check(tokenRes, {
      "fleet setup token created": (r) => r.status === 201 && Boolean(enrollmentToken),
    });
    if (!tokenOk || !enrollmentToken) {
      throw new Error(
        `fleet setup enrollment token failed for agent ${i}: status=${tokenRes.status} body=${String(tokenRes.body || "").slice(0, 200)}`
      );
    }

    const hostname = `k6-fleet-node-${String(i).padStart(3, "0")}`;
    const machineIdHash = makeMachineIdHash(i + 1);
    const regRes = http.post(
      `${BASE_URL}/api/v1/enrollments/register`,
      JSON.stringify({
        enrollment_token: enrollmentToken,
        hostname,
        machine_id_hash: machineIdHash,
        os_family: "debian",
        os_name: "Debian GNU/Linux",
        os_version: "12",
        kernel_version: "6.1.0-25-amd64",
        arch: "amd64",
        init_system: "systemd",
        connectivity_mode: "lan",
        environment: "prod",
      }),
      { headers: { "Content-Type": "application/json" } }
    );
    const hostId = regRes.status === 201 ? regRes.json("host_id") : null;
    const agentCred = regRes.status === 201 ? regRes.json("agent_credential") : null;
    const regOk = check(regRes, {
      "fleet setup agent enrolled": (r) =>
        r.status === 201 && Boolean(hostId) && Boolean(agentCred),
    });
    if (!regOk || !hostId || !agentCred) {
      throw new Error(
        `fleet setup agent enrollment failed for ${hostname}: status=${regRes.status} body=${String(regRes.body || "").slice(0, 200)}`
      );
    }
    agents.push({
      host_id: hostId,
      agent_credential: agentCred,
      hostname,
      machine_id_hash: machineIdHash,
    });
  }

  return { adminToken, agents };
}

export default function (data) {
  const agentIndex = (__VU - 1) % data.agents.length;
  const agent = data.agents[agentIndex];
  const agentHeaders = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${agent.agent_credential}`,
  };

  const hbRes = http.post(
    `${BASE_URL}/api/v1/agents/${agent.host_id}/heartbeat`,
    JSON.stringify({
      agent_version: "0.3.2",
      lynis_version: "3.1.4",
      uptime_sec: 3600 + __ITER * 60,
      repo_access_ok: true,
    }),
    { headers: agentHeaders, tags: { endpoint: "heartbeat" } }
  );
  check(hbRes, {
    "fleet heartbeat returned 200 ok": (r) => r.status === 200 && r.json("status") === "ok",
  });

  const idemKey = makeIdempotencyUuid(__VU, __ITER);
  const snapPayload = JSON.stringify(buildSnapshotPayload(agent, __VU, __ITER));
  const snapHeaders = Object.assign({}, agentHeaders, { "Idempotency-Key": idemKey });
  const snapRes = http.post(
    `${BASE_URL}/api/v1/snapshots`,
    snapPayload,
    {
      headers: snapHeaders,
      tags: { endpoint: "snapshot" },
    }
  );
  const snapshotId = snapRes.status === 201 ? snapRes.json("snapshot_id") : null;
  check(snapRes, {
    "fleet snapshot ingested with 201": (r) => r.status === 201 && Boolean(snapshotId),
  });

  if (__ITER === 0 && snapshotId) {
    const replayRes = http.post(
      `${BASE_URL}/api/v1/snapshots`,
      snapPayload,
      {
        headers: snapHeaders,
        tags: { endpoint: "snapshot" },
      }
    );
    check(replayRes, {
      "fleet snapshot idempotency replay returned identical snapshot_id": (r) =>
        r.status === 201 && r.json("snapshot_id") === snapshotId,
    });
  }

  sleep(0.5);
}

export function teardown(data) {
  const adminHeaders = { Authorization: `Bearer ${data.adminToken}` };

  const hostsRes = http.get(`${BASE_URL}/api/v1/hosts?limit=100`, {
    headers: adminHeaders,
    tags: { endpoint: "hosts_list" },
  });
  check(
    hostsRes,
    {
      "teardown fleet hosts persisted": (r) =>
        r.status === 200 && Number(r.json("total")) >= data.agents.length,
    },
    { phase: "teardown" }
  );

  const wormRes = http.get(`${BASE_URL}/api/v1/audit/verify`, {
    headers: adminHeaders,
    tags: { endpoint: "audit_verify" },
  });
  const wormValid = wormRes.status === 200 && wormRes.json("valid") === true;
  check(
    wormRes,
    {
      "teardown WORM audit chain intact under concurrent fleet load": () => wormValid,
    },
    { phase: "teardown" }
  );
  if (!wormValid) {
    throw new Error(
      `WORM audit chain verification failed in teardown: status=${wormRes.status} body=${String(wormRes.body || "").slice(0, 300)}`
    );
  }

  const metricsRes = http.get(`${BASE_URL}/api/v1/ops/metrics`, {
    headers: adminHeaders,
    tags: { endpoint: "metrics" },
  });
  const metricsBody = String(metricsRes.body || "");
  const metricsOk = check(
    metricsRes,
    {
      "teardown Prometheus metrics aggregated cleanly": (r) =>
        r.status === 200 &&
        metricsBody.includes("hostgrid_hosts_total") &&
        metricsBody.includes("hostgrid_audit_logs_total") &&
        metricsBody.includes("hostgrid_http_requests_total") &&
        metricsBody.includes('path="/snapshots"') &&
        metricsBody.includes('path="/agents/{host_id}/heartbeat"'),
    },
    { phase: "teardown" }
  );
  if (!metricsOk) {
    console.error(`metrics check failed status=${metricsRes.status} sample=${metricsBody.slice(0, 600)}`);
  }
}
