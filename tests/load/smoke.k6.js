// SPDX-License-Identifier: GPL-3.0-only
import http from "k6/http";
import { check, sleep } from "k6";

http.setResponseCallback(http.expectedStatuses(200, 201));

export const options = {
  vus: 5,
  duration: "12s",
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<500"],
    checks: ["rate==1"],
  },
};

const BASE_URL = __ENV.API_BASE_URL || "http://api:8000";
const ADMIN_USER = __ENV.HOSTGRID_QA_ADMIN_USER || "qa_admin";
const ADMIN_PASS = __ENV.HOSTGRID_QA_ADMIN_PASS || "placeholder-qa-admin-pass-2026!";

export function setup() {
  const res = http.post(
    `${BASE_URL}/api/v1/auth/login`,
    JSON.stringify({ username: ADMIN_USER, password: ADMIN_PASS }),
    { headers: { "Content-Type": "application/json" } }
  );
  const token = res.status === 200 ? res.json("access_token") : null;
  const ok = check(res, {
    "setup login succeeded": (r) => r.status === 200 && Boolean(token),
  });
  if (!ok || !token) {
    throw new Error(
      `smoke.k6 setup admin login failed: status=${res.status} body=${String(res.body || "").slice(0, 200)}`
    );
  }
  return { token };
}

export default function (data) {
  const healthRes = http.get(`${BASE_URL}/healthz`);
  check(healthRes, {
    "healthz status is 200": (r) => r.status === 200,
    "healthz emits nosniff header": (r) =>
      String(r.headers["X-Content-Type-Options"] || "").toLowerCase() === "nosniff",
  });

  const unauthRes = http.get(`${BASE_URL}/api/v1/hosts`, {
    responseCallback: http.expectedStatuses(401),
  });
  check(unauthRes, {
    "unauthenticated /api/v1/hosts fails closed with 401": (r) => r.status === 401,
  });

  if (!data || !data.token) {
    throw new Error("Missing admin token from setup()");
  }

  const authHeaders = { Authorization: `Bearer ${data.token}` };
  const hostsRes = http.get(`${BASE_URL}/api/v1/hosts`, { headers: authHeaders });
  check(hostsRes, {
    "authenticated /api/v1/hosts returns 200": (r) => r.status === 200,
  });

  const wormRes = http.get(`${BASE_URL}/api/v1/audit/verify`, { headers: authHeaders });
  check(wormRes, {
    "authenticated /api/v1/audit/verify valid": (r) =>
      r.status === 200 && r.json("valid") === true,
  });

  const metricsRes = http.get(`${BASE_URL}/api/v1/ops/metrics`, { headers: authHeaders });
  check(metricsRes, {
    "authenticated /api/v1/ops/metrics returns 200": (r) =>
      r.status === 200 && String(r.body).includes("hostgrid_hosts_total"),
  });

  sleep(0.5);
}
