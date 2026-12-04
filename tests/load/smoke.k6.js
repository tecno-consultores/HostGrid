// SPDX-License-Identifier: GPL-3.0-only
import http from "k6/http";
import { check, sleep } from "k6";

export const options = {
  vus: 5,
  duration: "15s",
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<250"],
  },
};

const BASE_URL = __ENV.API_BASE_URL || "http://api:8000";

export default function () {
  const healthRes = http.get(`${BASE_URL}/healthz`);
  check(healthRes, {
    "healthz status is 200": (r) => r.status === 200,
    "healthz emits nosniff header": (r) =>
      String(r.headers["X-Content-Type-Options"] || "").toLowerCase() === "nosniff",
  });

  const unauthRes = http.get(`${BASE_URL}/api/v1/hosts`);
  check(unauthRes, {
    "unauthenticated /api/v1/hosts fails closed with 401": (r) => r.status === 401,
  });

  sleep(0.5);
}
