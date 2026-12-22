// SPDX-License-Identifier: GPL-3.0-only

import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, hostGridApi, setStoredToken } from "../../api/client";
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

  it("exercises validation, error paths, Vault MFA guard, webhook edit/delete cancel, and bundle/user error alerts", async () => {
    const user = userEvent.setup({ delay: null });
    vi.spyOn(hostGridApi, "listEnrollmentTokens").mockResolvedValue({
      items: [
        {
          id: "tok-1",
          label: "dmz-node",
          environment: "dmz",
          created_by: "u1",
          created_at: "2026-12-04T19:00:00.000Z",
          expires_at: "2026-12-04T20:00:00.000Z",
          used_at: null,
          used_by_host_id: null,
          status: "active",
        },
      ],
      total: 1,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "deleteEnrollmentToken").mockRejectedValueOnce(
      new ApiError(500, "No se pudo revocar token")
    );
    vi.spyOn(hostGridApi, "listToolBundles").mockResolvedValue({
      items: [
        {
          id: "b-1",
          tool_name: "lynis",
          version: "3.1.4",
          arch: "noarch",
          filename: "lynis-3.1.4.tar.gz",
          sha256: "a".repeat(64),
          size_bytes: 1024,
          is_active: true,
          published_at: "2026-12-04T19:00:00.000Z",
          download_url: "/api/v1/bundles/lynis/3.1.4/download?arch=noarch",
        },
      ],
      total: 1,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "downloadToolBundle").mockRejectedValueOnce(
      new ApiError(500, "Error descarga bundle")
    );
    vi.spyOn(hostGridApi, "updateToolBundle").mockRejectedValueOnce(
      new ApiError(500, "Error estado bundle")
    );
    vi.spyOn(hostGridApi, "rotateVaultSecrets").mockRejectedValueOnce(
      new ApiError(403, "Step-Up inválido")
    );
    vi.spyOn(hostGridApi, "pruneExpiredAuthArtifacts").mockRejectedValueOnce(
      new ApiError(500, "Error purgando")
    );
    vi.spyOn(hostGridApi, "createAlertWebhook").mockRejectedValueOnce(
      new ApiError(422, "URL privada bloqueada")
    );
    vi.spyOn(hostGridApi, "updateAlertWebhook").mockRejectedValueOnce(
      new ApiError(400, "Error editando webhook")
    );
    vi.spyOn(hostGridApi, "deleteAlertWebhook").mockRejectedValueOnce(
      new ApiError(500, "Error borrando webhook")
    );
    vi.spyOn(hostGridApi, "createUser").mockRejectedValueOnce(new ApiError(409, "Usuario duplicado"));
    vi.spyOn(hostGridApi, "updateUser").mockRejectedValueOnce(new ApiError(400, "Error rol"));
    vi.spyOn(hostGridApi, "resetUserMfa").mockRejectedValueOnce(new ApiError(500, "Error MFA"));

    const announce = vi.fn();
    render(
      <AuthProvider>
        <EnrollmentTokensSection onAnnounce={announce} />
        <ToolBundlesSection isAdmin={true} onAnnounce={announce} />
        <UsersRbacSection
          currentUser={{
            id: "u-adm",
            username: "admin",
            email: "a@hostgrid.local",
            role: "admin",
            is_active: true,
            mfa_enabled: true,
          }}
          isAdmin={true}
          users={[
            {
              id: "u-2",
              username: "locked_op",
              email: "op@hostgrid.local",
              role: "operator",
              is_active: true,
              mfa_enabled: true,
            },
          ]}
          usersTotal={1}
          usersLimit={25}
          usersOffset={0}
          loading={false}
          error={null}
          onReload={async () => undefined}
          onPageChange={() => undefined}
          onAnnounce={announce}
        />
        <VaultSection
          vaultStatus={{
            active_kid: "k1",
            keyring_kids: ["k1"],
            key_source: "keyring",
            protected_secrets_count: 2,
            needs_rotation_count: 1,
          }}
          mfaEnabled={true}
          onStatusChange={() => undefined}
        />
        <AlertWebhooksSection
          isAdmin={true}
          webhooks={[
            {
              id: "wh-1",
              name: "SOC Hook",
              target_url: "https://siem.example.com/hook",
              events: ["cve.critical_exposed"],
              is_active: true,
              vault_kid: "k1",
              created_at: "2026-12-04T19:00:00.000Z",
              updated_at: "2026-12-04T19:00:00.000Z",
            },
          ]}
          total={1}
          limit={25}
          offset={0}
          onPageChange={() => undefined}
          onReload={async () => undefined}
          onTelemetryRefresh={() => undefined}
        />
      </AuthProvider>
    );

    // Enrollment token validation + revoke error
    await user.click(screen.getByRole("button", { name: /Emitir Token de Enrolamiento/i }));
    expect(await screen.findByText("dmz-node")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Revocar token dmz-node/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar revocación/i }));
    expect(await screen.findByText(/No se pudo revocar token/i)).toBeInTheDocument();

    // Tool bundle download & toggle errors + validation
    await user.click(screen.getByRole("button", { name: /Registrar Bundle Portable/i }));
    await user.click(screen.getByRole("button", { name: /Descargar lynis 3\.1\.4/i }));
    expect(await screen.findByText(/Error descarga bundle/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Desactivar bundle lynis 3\.1\.4/i }));
    expect(await screen.findByText(/Error estado bundle/i)).toBeInTheDocument();

    // Users RBAC validation + unlock/mfa reset errors
    await user.click(screen.getByRole("button", { name: /Crear Usuario/i }));
    await user.click(screen.getByRole("button", { name: /Desbloquear/i }));
    expect(await screen.findByText(/Error rol/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Reiniciar MFA/i }));
    expect(await screen.findByText(/Error MFA/i)).toBeInTheDocument();

    // Vault MFA required guard + rotate error
    await user.click(screen.getByRole("button", { name: /Rotar secretos al kid activo/i }));
    expect(await screen.findByText(/ingresa el código Step-Up TOTP/i)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Código Step-Up MFA/i), "123456");
    await user.click(screen.getByRole("button", { name: /Rotar secretos al kid activo/i }));
    expect(await screen.findByText(/Step-Up inválido/i)).toBeInTheDocument();

    // AlertWebhooks prune error + create validation + edit/delete errors
    await user.click(screen.getByRole("button", { name: /Purgar tokens y desafíos expirados/i }));
    expect(await screen.findByText(/Error purgando/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Registrar Webhook/i }));
    await user.type(screen.getByLabelText(/Nombre del webhook/i), "SIEM");
    await user.type(screen.getByLabelText(/URL destino/i), "https://siem.example.com/a");
    await user.type(screen.getByLabelText(/Secreto HMAC/i), "super-secret-hmac-key-2026");
    await user.click(screen.getByRole("button", { name: /Registrar Webhook/i }));
    expect(await screen.findByText(/URL privada bloqueada/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Editar webhook SOC Hook/i }));
    await user.type(screen.getByLabelText(/Editar nombre del webhook/i), " v2");
    await user.clear(screen.getByLabelText(/URL destino \(https:\/\/\)/i, { selector: "#edit-wh-url" }));
    await user.type(
      screen.getByLabelText(/URL destino \(https:\/\/\)/i, { selector: "#edit-wh-url" }),
      "https://siem2.example.com/hook"
    );
    await user.click(screen.getByLabelText(/Suscripción activa/i));
    await user.click(screen.getByRole("button", { name: /Guardar webhook/i }));
    expect(await screen.findByText(/Error editando webhook/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Cancelar/i }));

    vi.spyOn(hostGridApi, "testAlertWebhook").mockRejectedValueOnce(new Error("test err"));
    await user.click(screen.getByRole("button", { name: /Probar webhook SOC Hook/i }));
    expect(await screen.findByText(/Error enviando prueba de webhook/i)).toBeInTheDocument();

    // Toggle create event checkbox
    await user.click(screen.getByLabelText("hardening.score_drop"));

    await user.click(screen.getByRole("button", { name: /Eliminar webhook SOC Hook/i }));
    await user.click(screen.getByRole("button", { name: /Cancelar/i }));
    await user.click(screen.getByRole("button", { name: /Eliminar webhook SOC Hook/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar eliminación/i }));
    expect(await screen.findByText(/Error borrando webhook/i)).toBeInTheDocument();

    // ToolBundles blur/input branches
    const toolInput = screen.getByLabelText(/^Herramienta$/i);
    await user.clear(toolInput);
    await user.type(toolInput, "bad tool!");
    await user.tab();
    await user.selectOptions(screen.getByLabelText(/Arquitectura/i), "arm64");
    await user.type(screen.getByLabelText(/Firma Ed25519/i), "c2ln");

    // UsersRbacSection blur + role/toggle/reset-password error branches
    await user.click(screen.getByLabelText(/Usuario/i, { selector: "#new-user-username" }));
    await user.tab();
    await user.tab();
    await user.tab();
    await user.selectOptions(screen.getByLabelText(/Rol RBAC/i), "approver");
    vi.spyOn(hostGridApi, "updateUser").mockRejectedValueOnce(new Error("role fail"));
    await user.selectOptions(screen.getByLabelText(/Rol de locked_op/i), "admin");
    expect(await screen.findByText(/Error actualizando rol/i)).toBeInTheDocument();
    vi.spyOn(hostGridApi, "updateUser").mockRejectedValueOnce(new Error("toggle fail"));
    await user.click(screen.getByRole("button", { name: /Desactivar cuenta de locked_op/i }));
    expect(await screen.findByText(/Error actualizando estado/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Restablecer clave de locked_op/i }));
    await user.click(screen.getByRole("button", { name: /Mostrar/i }));
    const resetBtn = screen.getByRole("button", { name: /Confirmar restablecimiento/i });
    fireEvent.submit(resetBtn.closest("form")!);
    expect(await screen.findByText(/al menos 15 caracteres/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Cancelar$/i }));

    // EnrollmentTokensSection URL & TTL blur validation branches
    const ttlIn = screen.getByLabelText(/Vigencia TTL/i);
    await user.clear(ttlIn);
    await user.type(ttlIn, "1");
    await user.tab();
    const urlIn = screen.getByLabelText(/URL HTTPS del Control Plane/i);
    await user.clear(urlIn);
    await user.type(urlIn, "ftp://invalid.host");
    await user.tab();
    await user.clear(urlIn);
    await user.type(urlIn, "http://127.0.0.1:8000");
    await user.tab();
    await user.clear(urlIn);
    await user.type(urlIn, "https://user:pass@bad.host");
    await user.tab();

    // ToolBundlesSection invalid file extension & missing file branches
    const fileIn = screen.getByLabelText(/Archivo portable/i);
    fireEvent.change(fileIn, {
      target: { files: [new File(["bad"], "lynis.zip", { type: "application/zip" })] },
    });
    await user.type(screen.getByLabelText(/^Versión$/i), "3.1.4");
    await user.clear(toolInput);
    await user.type(toolInput, "lynis");
    await user.click(screen.getByRole("button", { name: /Registrar Bundle Portable/i }));
    expect(await screen.findByText(/Selecciona el archivo \.tar\.gz del bundle portable/i)).toBeInTheDocument();

    // Retention dry-run simulation notice with snapshot/delivery/idempotency counters
    vi.spyOn(hostGridApi, "pruneExpiredAuthArtifacts").mockResolvedValueOnce({
      pruned_revoked_tokens: 1,
      pruned_mfa_challenges: 2,
      pruned_snapshots: 4,
      pruned_alert_deliveries: 3,
      pruned_idempotency_records: 5,
      dry_run: true,
      executed_at: "2026-12-21T18:00:00Z",
    });
    await user.click(screen.getByRole("button", { name: /Simular retención/i }));
    expect(await screen.findByText(/Simulación de retención: 1 tokens JWT/i)).toBeInTheDocument();
    expect(screen.getByText(/4 snapshots, 3 entregas y 5 registros/i)).toBeInTheDocument();
  });
});
