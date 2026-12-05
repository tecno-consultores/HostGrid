// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { hostGridApi, setStoredToken } from "../../api/client";
import { AuthProvider } from "../../context/AuthContext";
import { OperationsPage } from "../OperationsPage";
import { AlertWebhooksSection } from "../operations/AlertWebhooksSection";
import { EnrollmentTokensSection } from "../operations/EnrollmentTokensSection";
import { ToolBundlesSection } from "../operations/ToolBundlesSection";
import { UsersRbacSection } from "../operations/UsersRbacSection";
import { VaultSection } from "../operations/VaultSection";

describe("OperationsPage and subcomponents", () => {
  afterEach(() => {
    setStoredToken(null);
    vi.restoreAllMocks();
  });

  it("renders operator read-only webhooks view and directly unit-tests all 5 operations subcomponents", async () => {
    setStoredToken("jwt-op");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-op",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    vi.spyOn(hostGridApi, "listEnrollmentTokens").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listToolBundles").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listAlertWebhooks").mockResolvedValue({
      items: [
        {
          id: "wh-ro",
          name: "ReadOnly Hook",
          target_url: "https://soc.internal/hook",
          events: ["cve.critical_exposed"],
          is_active: false,
          vault_kid: "k1",
          created_at: "2026-12-04T20:00:00.000Z",
          updated_at: "2026-12-04T20:00:00.000Z",
        },
      ],
      total: 1,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "getOpsMetrics").mockResolvedValue("hostgrid_hosts_total 1\n");
    vi.spyOn(hostGridApi, "listAlertDeliveries").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });

    const { unmount } = render(
      <AuthProvider>
        <OperationsPage />
      </AuthProvider>
    );

    expect(await screen.findByText("ReadOnly Hook")).toBeInTheDocument();
    expect(screen.getByText("PAUSADO")).toBeInTheDocument();
    expect(screen.getByText(/Solo Lectura/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Registrar Webhook/i })).not.toBeInTheDocument();
    unmount();

    render(
      <AuthProvider>
        <EnrollmentTokensSection onAnnounce={() => undefined} />
        <ToolBundlesSection isAdmin={false} onAnnounce={() => undefined} />
        <UsersRbacSection
          currentUser={null}
          isAdmin={false}
          users={[]}
          usersTotal={0}
          usersLimit={25}
          usersOffset={0}
          loading={false}
          error={null}
          onReload={async () => undefined}
          onPageChange={() => undefined}
          onAnnounce={() => undefined}
        />
        <VaultSection
          vaultStatus={{
            active_kid: "k1",
            keyring_kids: ["k1"],
            key_source: "keyring",
            protected_secrets_count: 2,
            needs_rotation_count: 0,
          }}
          mfaEnabled={false}
          onStatusChange={() => undefined}
        />
        <AlertWebhooksSection
          isAdmin={false}
          webhooks={[]}
          total={0}
          limit={25}
          offset={0}
          onPageChange={() => undefined}
          onReload={async () => undefined}
          onTelemetryRefresh={() => undefined}
        />
      </AuthProvider>
    );
    expect(screen.getByText(/No hay webhooks de alerta configurados/i)).toBeInTheDocument();
  });
});
