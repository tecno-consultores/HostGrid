# SPDX-License-Identifier: GPL-3.0-only
"""Locust performance and chaos load profile for HostGrid Control Plane."""

from __future__ import annotations

from locust import HttpUser, between, task


class HostGridHealthAndAuthUser(HttpUser):
    """Simulates fleet probes and authenticated API traffic under load/chaos."""

    wait_time = between(0.2, 0.8)

    @task(3)
    def check_healthz(self) -> None:
        with self.client.get("/healthz", name="/healthz", catch_response=True) as resp:
            if resp.status_code != 200:
                resp.failure(f"Unexpected status {resp.status_code}")

    @task(1)
    def check_unauthenticated_guard(self) -> None:
        with self.client.get("/api/v1/hosts", name="/api/v1/hosts (401)", catch_response=True) as resp:
            if resp.status_code != 401:
                resp.failure(f"Expected 401, got {resp.status_code}")
