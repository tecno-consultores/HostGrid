// SPDX-License-Identifier: GPL-3.0-only

import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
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

    // Closed webhook edit/delete dialogs must NOT have dangling aria-labelledby
    const allDialogs = Array.from(document.querySelectorAll("dialog"));
    const closedWebhookDialogs = allDialogs.filter(
      (d) => d.getAttribute("aria-labelledby") === "edit-webhook-title" ||
        d.getAttribute("aria-labelledby") === "delete-webhook-title"
    );
    expect(closedWebhookDialogs).toHaveLength(0);

    await user.click(screen.getByRole("button", { name: /Editar webhook SOC Hook/i }));
    const editDialog = document.querySelector('dialog[aria-labelledby="edit-webhook-title"]') as HTMLElement;
    expect(editDialog).not.toBeNull();
    const editScope = within(editDialog);

    // Reject empty event selection inside <dialog> without silent fallback overwrite
    const updateWhSpy = vi.mocked(hostGridApi.updateAlertWebhook);
    await user.click(editScope.getByLabelText("cve.critical_exposed"));
    await user.click(editScope.getByRole("button", { name: /Guardar webhook/i }));
    expect(editScope.getByRole("alert")).toHaveTextContent(/al menos un evento suscrito/i);
    expect(updateWhSpy).not.toHaveBeenCalled();

    // Re-check event, test short name & non-https URL validation inside <dialog>
    await user.click(editScope.getByLabelText("cve.critical_exposed"));
    const editNameIn = editScope.getByLabelText(/Editar nombre del webhook/i);
    await user.clear(editNameIn);
    await user.type(editNameIn, "ab");
    await user.click(editScope.getByRole("button", { name: /Guardar webhook/i }));
    expect(editScope.getByRole("alert")).toHaveTextContent(/nombre \(>= 3 caracteres\)/i);
    expect(updateWhSpy).not.toHaveBeenCalled();

    await user.clear(editNameIn);
    await user.type(editNameIn, "SOC Hook v2");
    const editUrlIn = editScope.getByLabelText(/URL destino \(https:\/\/\)/i);
    await user.clear(editUrlIn);
    await user.type(editUrlIn, "http://plain.example.com/hook");
    await user.click(editScope.getByRole("button", { name: /Guardar webhook/i }));
    expect(editScope.getByRole("alert")).toHaveTextContent(/URL https:\/\//i);
    expect(updateWhSpy).not.toHaveBeenCalled();

    // Valid edit hitting API error renders modal-scoped alert INSIDE <dialog>
    await user.clear(editUrlIn);
    await user.type(editUrlIn, "https://siem2.example.com/hook");
    await user.click(editScope.getByLabelText(/Suscripción activa/i));
    await user.click(editScope.getByRole("button", { name: /Guardar webhook/i }));
    expect(await editScope.findByRole("alert")).toHaveTextContent(/Error editando webhook/i);

    // Non-ApiError update fallback also stays inside <dialog>
    updateWhSpy.mockRejectedValueOnce(new Error("network"));
    await user.click(editScope.getByRole("button", { name: /Guardar webhook/i }));
    expect(await editScope.findByRole("alert")).toHaveTextContent(/Error actualizando webhook/i);
    await user.click(editScope.getByRole("button", { name: /Cancelar/i }));

    // Native <dialog> close event (e.g. Escape key) clears editTarget and editError cleanly
    await user.click(screen.getByRole("button", { name: /Editar webhook SOC Hook/i }));
    const editDialogOnClose = document.querySelector(
      'dialog[aria-labelledby="edit-webhook-title"]'
    ) as HTMLElement;
    expect(editDialogOnClose).not.toBeNull();
    fireEvent(editDialogOnClose, new Event("close"));
    expect(document.querySelector('dialog[aria-labelledby="edit-webhook-title"]')).toBeNull();

    vi.spyOn(hostGridApi, "testAlertWebhook")
      .mockRejectedValueOnce(new Error("test err"))
      .mockRejectedValueOnce(new ApiError(502, "Gateway timeout"))
      .mockResolvedValueOnce({
        id: "del-1",
        webhook_id: "wh-1",
        event_type: "ops.test",
        payload_sha256: "a".repeat(64),
        status: "delivered",
        http_status: 200,
        error_detail: null,
        delivered_at: "2026-12-21T18:00:00Z",
      })
      .mockResolvedValueOnce({
        id: "del-2",
        webhook_id: "wh-1",
        event_type: "ops.test",
        payload_sha256: "b".repeat(64),
        status: "skipped_ssrf",
        http_status: null,
        error_detail: "blocked",
        delivered_at: "2026-12-21T18:01:00Z",
      });
    await user.click(screen.getByRole("button", { name: /Probar webhook SOC Hook/i }));
    expect(await screen.findByText(/Error enviando prueba de webhook/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Probar webhook SOC Hook/i }));
    expect(await screen.findByText(/Gateway timeout/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Probar webhook SOC Hook/i }));
    expect(await screen.findByText(/HTTP 200/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Probar webhook SOC Hook/i }));
    expect(await screen.findByText(/estado skipped_ssrf\./i)).toBeInTheDocument();

    // Toggle create event checkbox on and off
    const scoreDropCb = screen.getByLabelText("hardening.score_drop");
    await user.click(scoreDropCb);
    await user.click(scoreDropCb);

    await user.click(screen.getByRole("button", { name: /Eliminar webhook SOC Hook/i }));
    expect(document.querySelector('dialog[aria-labelledby="delete-webhook-title"]')).not.toBeNull();
    await user.click(screen.getByRole("button", { name: /Cancelar/i }));
    await user.click(screen.getByRole("button", { name: /Eliminar webhook SOC Hook/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar eliminación/i }));
    expect(await screen.findByText(/Error borrando webhook/i)).toBeInTheDocument();
    vi.spyOn(hostGridApi, "deleteAlertWebhook").mockRejectedValueOnce(new Error("raw del err"));
    await user.click(screen.getByRole("button", { name: /Eliminar webhook SOC Hook/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar eliminación/i }));
    expect(await screen.findByText(/Error eliminando webhook/i)).toBeInTheDocument();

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

    // Retention dry-run simulation notice with snapshot/delivery/idempotency counters & non-ApiError prune
    vi.spyOn(hostGridApi, "pruneExpiredAuthArtifacts")
      .mockResolvedValueOnce({
        pruned_revoked_tokens: 1,
        pruned_mfa_challenges: 2,
        pruned_snapshots: 4,
        pruned_alert_deliveries: 3,
        pruned_idempotency_records: 5,
        dry_run: true,
        executed_at: "2026-12-21T18:00:00Z",
      })
      .mockResolvedValueOnce({
        pruned_revoked_tokens: 0,
        pruned_mfa_challenges: 0,
        dry_run: false,
        executed_at: "2026-12-21T18:01:00Z",
      })
      .mockRejectedValueOnce(new Error("raw prune err"));
    await user.click(screen.getByRole("button", { name: /Simular retención/i }));
    expect(await screen.findByText(/Simulación de retención: 1 tokens JWT/i)).toBeInTheDocument();
    expect(screen.getByText(/4 snapshots, 3 entregas y 5 registros/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Purgar tokens y desafíos expirados/i }));
    expect(await screen.findByText(/Mantenimiento completado: 0 tokens JWT/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Purgar tokens y desafíos expirados/i }));
    expect(await screen.findByText(/Error ejecutando purga de mantenimiento/i)).toBeInTheDocument();
  });

  it("covers remaining OperationsPage admin error, EnrollmentTokens, ToolBundles, and UsersRbac edge branches", async () => {
    const user = userEvent.setup({ delay: null });
    setStoredToken("jwt-adm-ops");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "admin",
      email: "a@hostgrid.local",
      role: "admin",
      is_active: true,
      mfa_enabled: false,
    });
    vi.spyOn(hostGridApi, "listUsers").mockRejectedValueOnce(new ApiError(500, "Error RBAC API"));
    vi.spyOn(hostGridApi, "getVaultStatus").mockRejectedValueOnce(new Error("vault err"));
    vi.spyOn(hostGridApi, "listAlertWebhooks").mockRejectedValueOnce(new Error("wh err"));
    vi.spyOn(hostGridApi, "listEnrollmentTokens").mockRejectedValueOnce(new Error("tok list err"));
    vi.spyOn(hostGridApi, "listToolBundles").mockRejectedValueOnce(new Error("bundle list err"));
    vi.spyOn(hostGridApi, "getOpsMetrics").mockResolvedValue("");
    vi.spyOn(hostGridApi, "listAlertDeliveries").mockResolvedValue({
      items: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "listOpsJobs").mockResolvedValue({
      items: [],
      total: 0,
      limit: 10,
      offset: 0,
    });

    const { unmount } = render(
      <AuthProvider>
        <OperationsPage />
      </AuthProvider>
    );
    expect(await screen.findByText(/Error RBAC API/i)).toBeInTheDocument();
    unmount();

    // Subcomponents edge branches: control-char URL, invalid TTL submit, DMZ token command, >50MB bundle, non-ApiError fallbacks
    vi.spyOn(hostGridApi, "listEnrollmentTokens").mockResolvedValue({
      items: [
        {
          id: "tok-used",
          label: "used-node",
          environment: "dmz",
          created_by: "u1",
          created_at: "2026-12-04T19:00:00.000Z",
          expires_at: "2026-12-04T20:00:00.000Z",
          used_at: "2026-12-04T19:30:00.000Z",
          used_by_host_id: "h-1",
          status: "used",
        },
      ],
      total: undefined as unknown as number,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "createEnrollmentToken")
      .mockRejectedValueOnce(new Error("raw tok err"))
      .mockResolvedValueOnce({
        id: "tok-dmz",
        enrollment_token: "hg_tok_dmz_123",
        label: "dmz-relay",
        environment: "dmz",
        expires_at: "2026-12-05T00:00:00.000Z",
      });
    vi.spyOn(hostGridApi, "deleteEnrollmentToken").mockRejectedValueOnce(new Error("raw revoke err"));
    vi.spyOn(hostGridApi, "listToolBundles").mockResolvedValue({
      items: [
        {
          id: "b-2",
          tool_name: "lynis",
          version: "3.1.5",
          arch: "amd64",
          filename: "lynis-3.1.5.tar.gz",
          sha256: "b".repeat(64),
          size_bytes: 2048,
          is_active: false,
          published_at: "2026-12-04T19:00:00.000Z",
          download_url: "/api/v1/bundles/lynis/3.1.5/download?arch=amd64",
        },
      ],
      total: undefined as unknown as number,
      limit: 25,
      offset: 0,
    });
    vi.spyOn(hostGridApi, "registerToolBundle").mockRejectedValueOnce(new Error("raw reg err"));
    vi.spyOn(hostGridApi, "downloadToolBundle").mockRejectedValueOnce(new Error("raw dl err"));
    vi.spyOn(hostGridApi, "updateToolBundle").mockRejectedValueOnce(new Error("raw upd err"));
    vi.spyOn(hostGridApi, "createUser").mockRejectedValueOnce(new Error("raw create user"));
    vi.spyOn(hostGridApi, "updateUser")
      .mockResolvedValueOnce({
        id: "u-3",
        username: "op3",
        email: "op3@hostgrid.local",
        role: "operator",
        is_active: true,
        mfa_enabled: true,
      })
      .mockRejectedValueOnce(new Error("raw unlock err"));
    vi.spyOn(hostGridApi, "resetUserMfa").mockRejectedValueOnce(new Error("raw mfa reset"));
    vi.spyOn(hostGridApi, "resetUserPassword").mockRejectedValueOnce(new Error("raw pw reset"));
    vi.spyOn(hostGridApi, "createAlertWebhook").mockRejectedValueOnce(new Error("raw wh create"));

    render(
      <AuthProvider>
        <EnrollmentTokensSection onAnnounce={() => undefined} />
        <ToolBundlesSection isAdmin={true} onAnnounce={() => undefined} />
        <UsersRbacSection
          currentUser={{
            id: "u-adm",
            username: "admin",
            email: "a@hostgrid.local",
            role: "admin",
            is_active: true,
          }}
          isAdmin={true}
          users={[
            {
              id: "u-3",
              username: "op3",
              email: "op3@hostgrid.local",
              role: "operator",
              is_active: false,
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
          onAnnounce={() => undefined}
        />
        <AlertWebhooksSection
          isAdmin={true}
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

    // EnrollmentTokensSection: invalid TTL submit, control char URL, create error -> DMZ success, revoke non-ApiError
    await user.type(screen.getByLabelText(/Etiqueta del token/i), "dmz-relay");
    const ttlField = screen.getByLabelText(/Vigencia TTL/i);
    await user.clear(ttlField);
    await user.type(ttlField, "2");
    await user.click(screen.getByRole("button", { name: /Emitir Token de Enrolamiento/i }));
    expect(ttlField).toHaveFocus();

    await user.clear(ttlField);
    await user.type(ttlField, "60");
    const serverUrlField = screen.getByLabelText(/URL HTTPS del Control Plane/i);
    fireEvent.change(serverUrlField, { target: { value: "https://cp.local/\x07bad" } });
    await user.click(screen.getByRole("button", { name: /Emitir Token de Enrolamiento/i }));
    expect(serverUrlField).toHaveFocus();

    fireEvent.change(serverUrlField, { target: { value: "https://cp.local:8443" } });
    await user.selectOptions(screen.getByLabelText(/Entorno objetivo/i), "dmz");
    await user.click(screen.getByRole("button", { name: /Emitir Token de Enrolamiento/i }));
    expect(await screen.findByText(/Error emitiendo token de enrolamiento/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Emitir Token de Enrolamiento/i }));
    expect(await screen.findByText(/--mode relay --env dmz/i)).toBeInTheDocument();

    await user.click(await screen.findByRole("button", { name: /Revocar token used-node/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar revocación de token/i }));
    expect(await screen.findByText(/Error revocando token/i)).toBeInTheDocument();

    // ToolBundlesSection: bad tool submit, empty file, >50MB file, register/download/toggle non-ApiError
    const toolField = screen.getByLabelText(/^Herramienta$/i);
    await user.clear(toolField);
    await user.type(toolField, "bad..tool");
    await user.click(screen.getByRole("button", { name: /Registrar Bundle Portable/i }));
    expect(toolField).toHaveFocus();

    await user.clear(toolField);
    await user.type(toolField, "lynis");
    await user.type(screen.getByLabelText(/^Versión$/i), "3.1.5");
    const bundleFileInput = screen.getByLabelText(/Archivo portable/i);
    fireEvent.change(bundleFileInput, { target: { files: [] } });
    const hugeBundle = new File(["x"], "huge.tar.gz", { type: "application/gzip" });
    Object.defineProperty(hugeBundle, "size", { value: 51 * 1024 * 1024 });
    fireEvent.change(bundleFileInput, { target: { files: [hugeBundle] } });
    expect(screen.getByText(/límite máximo permitido de 50 MB/i)).toBeInTheDocument();

    const goodBundle = new File(["gz"], "lynis-3.1.5.tar.gz", { type: "application/gzip" });
    fireEvent.change(bundleFileInput, { target: { files: [goodBundle] } });
    await user.click(screen.getByRole("button", { name: /Registrar Bundle Portable/i }));
    expect(await screen.findByText(/Error registrando bundle portable firmado/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Descargar lynis 3\.1\.5/i }));
    expect(await screen.findByText(/Error descargando bundle portable/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Activar bundle lynis 3\.1\.5/i }));
    expect(await screen.findByText(/Error actualizando estado del bundle/i)).toBeInTheDocument();

    // UsersRbacSection: invalid email focus, createUser/unlock/resetMfa/resetPassword non-ApiError + activate user
    await user.type(screen.getByLabelText(/Usuario/i, { selector: "#new-user-username" }), "validuser");
    const emailField = screen.getByLabelText(/Correo/i);
    await user.type(emailField, "not-an-email");
    await user.click(screen.getByRole("button", { name: /Crear Usuario/i }));
    expect(emailField).toHaveFocus();

    await user.clear(emailField);
    await user.type(emailField, "valid@hostgrid.local");
    await user.type(screen.getByLabelText(/Contraseña inicial/i), "StrongPassword15Chars!");
    await user.click(screen.getByRole("button", { name: /Crear Usuario/i }));
    expect(await screen.findByText(/Error creando cuenta de usuario/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Activar cuenta de op3/i }));
    expect(await screen.findByText(/Cuenta "op3" activada/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Desbloquear/i }));
    expect(await screen.findByText(/Error desbloqueando cuenta/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Reiniciar MFA/i }));
    expect(await screen.findByText(/Error reiniciando MFA del usuario/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Restablecer clave de op3/i }));
    await user.type(screen.getByLabelText(/Nueva contraseña \(mín\. 15 caracteres\)/i), "StrongResetPass15!!");
    await user.click(screen.getByRole("button", { name: /Confirmar restablecimiento/i }));
    expect(await screen.findByText(/Error restableciendo contraseña/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Cancelar$/i }));

    // AlertWebhooksSection create generic error
    await user.type(screen.getByLabelText(/Nombre del webhook/i), "SIEM2");
    await user.type(screen.getByLabelText(/URL destino/i), "https://siem.example.com/b");
    await user.type(screen.getByLabelText(/Secreto HMAC/i), "placeholder-hmac-key-2026");
    await user.click(screen.getByRole("button", { name: /Registrar Webhook/i }));
    expect(await screen.findByText(/Error registrando webhook de alerta/i)).toBeInTheDocument();
  });

  it("M-06/M-07/M-08/M-11/L-20: steps back on page-2 last-item delete, wipes reset password on Escape, focuses modals after commit, surfaces all load errors, and supports manual refresh", async () => {
    const user = userEvent.setup({ delay: null });

    // 1. EnrollmentTokensSection: page-2 last-item revoke steps back to page 1 + defensive step-back + error alerts + refresh button + h2 + onClose
    const tokPage1 = {
      id: "tok-p1",
      label: "node-p1",
      environment: "prod" as const,
      created_by: "u1",
      created_at: "2026-12-29T19:00:00.000Z",
      expires_at: "2026-12-29T20:00:00.000Z",
      used_at: null,
      used_by_host_id: null,
      status: "active" as const,
    };
    const tokPage2 = { ...tokPage1, id: "tok-p2", label: "node-p2-last" };
    const listTokSpy = vi
      .spyOn(hostGridApi, "listEnrollmentTokens")
      .mockResolvedValueOnce({ items: [tokPage1], total: 26, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [tokPage2], total: 26, limit: 25, offset: 25 })
      .mockResolvedValueOnce({ items: [tokPage1], total: 25, limit: 25, offset: 0 })
      .mockRejectedValueOnce(new ApiError(500, "Tokens 500 API"))
      .mockRejectedValueOnce(new Error("raw tok load"))
      .mockResolvedValueOnce({ items: [tokPage1], total: 26, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [], total: 25, limit: 25, offset: 25 })
      .mockResolvedValueOnce({ items: [tokPage1], total: 25, limit: 25, offset: 0 });
    vi.spyOn(hostGridApi, "deleteEnrollmentToken").mockResolvedValueOnce(undefined);

    const rTok = render(<EnrollmentTokensSection onAnnounce={() => undefined} />);
    expect(await screen.findByText("node-p1")).toBeInTheDocument();
    expect(document.querySelector("dialog h2#revoke-token-title")).not.toBeNull();
    expect(document.querySelector("dialog h1")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    expect(await screen.findByText("node-p2-last")).toBeInTheDocument();

    // Open revoke dialog -> Cancel button focused; close event clears target
    await user.click(screen.getByRole("button", { name: /Revocar token node-p2-last/i }));
    const tokDlg = document.querySelector('dialog[aria-labelledby="revoke-token-title"]') as HTMLDialogElement;
    expect(document.activeElement).toBe(tokDlg.querySelector("button[data-autofocus]"));
    fireEvent(tokDlg, new Event("close"));
    expect(tokDlg.textContent).not.toContain("node-p2-last");

    // Reopen and confirm revoke -> steps back cleanly to offset 0
    await user.click(screen.getByRole("button", { name: /Revocar token node-p2-last/i }));
    await user.click(screen.getByRole("button", { name: /Confirmar revocación de token/i }));
    expect(await screen.findByText("node-p1")).toBeInTheDocument();
    expect(listTokSpy).toHaveBeenNthCalledWith(3, 25, 0, expect.any(AbortSignal));

    // Manual refresh surfaces ApiError then generic Error
    const refreshTokBtn = screen.getByRole("button", { name: /Actualizar tokens/i });
    await user.click(refreshTokBtn);
    expect(await screen.findByText(/Tokens 500 API/i)).toBeInTheDocument();
    await user.click(refreshTokBtn);
    expect(await screen.findByText(/Error cargando tokens de enrolamiento/i)).toBeInTheDocument();

    // Defensive empty page-2 step-back
    await user.click(refreshTokBtn);
    await waitFor(() => expect(listTokSpy).toHaveBeenCalledTimes(6));
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await waitFor(() => expect(listTokSpy).toHaveBeenNthCalledWith(8, 25, 0, expect.any(AbortSignal)));
    rTok.unmount();

    // 2. ToolBundlesSection: explicit ApiError + generic Error + manual refresh + unmount abort
    let bundleAbortSig: AbortSignal | undefined;
    const listBundlesSpy = vi
      .spyOn(hostGridApi, "listToolBundles")
      .mockRejectedValueOnce(new ApiError(503, "Bundles 503"))
      .mockRejectedValueOnce(new Error("raw bundles err"))
      .mockImplementationOnce((_l, _o, sig) => {
        bundleAbortSig = sig;
        return new Promise((_res, rej) => {
          sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
        });
      });
    const rBun = render(<ToolBundlesSection isAdmin={true} onAnnounce={() => undefined} />);
    expect(await screen.findByText(/Bundles 503/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar bundles/i }));
    expect(await screen.findByText(/Error cargando catálogo de bundles portables/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar bundles/i }));
    await waitFor(() => expect(listBundlesSpy).toHaveBeenCalledTimes(3));
    rBun.unmount();
    expect(bundleAbortSig?.aborted).toBe(true);

    // 3. UsersRbacSection: Escape / onClose wipes password, visibility toggle, error, and target + h2 heading + focus
    const rUsers = render(
      <UsersRbacSection
        currentUser={{
          id: "u-adm",
          username: "admin",
          email: "a@hostgrid.local",
          role: "admin",
          is_active: true,
        }}
        isAdmin={true}
        users={[
          {
            id: "u-target",
            username: "op_wipe",
            email: "op@hostgrid.local",
            role: "operator",
            is_active: true,
          },
        ]}
        usersTotal={1}
        usersLimit={25}
        usersOffset={0}
        loading={false}
        error={null}
        onReload={async () => undefined}
        onPageChange={() => undefined}
        onAnnounce={() => undefined}
      />
    );
    expect(document.querySelector("dialog h2#admin-reset-pw-title")).not.toBeNull();
    expect(document.querySelector("dialog h1")).toBeNull();
    await user.click(screen.getByRole("button", { name: /Restablecer clave de op_wipe/i }));
    const resetPwInput = screen.getByLabelText(/Nueva contraseña \(mín\. 15 caracteres\)/i);
    expect(document.activeElement).toBe(resetPwInput);
    await user.type(resetPwInput, "mock-temp-pw");
    await user.click(screen.getByRole("button", { name: /Mostrar/i }));
    expect(resetPwInput).toHaveAttribute("type", "text");
    fireEvent.submit(resetPwInput.closest("form")!);
    expect(await screen.findByText(/al menos 15 caracteres/i)).toBeInTheDocument();

    // Native Escape / close event wipes password, resets visibility to password, clears error & target
    const resetDlg = document.querySelector('dialog[aria-labelledby="admin-reset-pw-title"]') as HTMLDialogElement;
    fireEvent(resetDlg, new Event("close"));
    expect(resetPwInput).toHaveValue("");
    expect(resetPwInput).toHaveAttribute("type", "password");
    expect(screen.queryByText(/al menos 15 caracteres/i)).not.toBeInTheDocument();
    expect(resetDlg.textContent).not.toContain("op_wipe");
    rUsers.unmount();

    // 4. AlertWebhooksSection: page-2 last-item delete calls onPageChange(0), modals open AFTER target commits with focus + h2 + loadError + refresh button
    const onPageChangeSpy = vi.fn();
    const onReloadSpy = vi.fn().mockResolvedValue(undefined);
    vi.spyOn(hostGridApi, "deleteAlertWebhook").mockResolvedValueOnce(undefined);
    const whItem = {
      id: "wh-p2",
      name: "Page2 Hook",
      target_url: "https://siem.example.com/p2",
      events: ["cve.critical_exposed"],
      is_active: true,
      vault_kid: "k1",
      created_at: "2026-12-29T19:00:00.000Z",
      updated_at: "2026-12-29T19:00:00.000Z",
    };
    const rWh = render(
      <AlertWebhooksSection
        isAdmin={true}
        webhooks={[whItem]}
        total={26}
        limit={25}
        offset={25}
        loading={false}
        loadError="Error precargando webhooks"
        onPageChange={onPageChangeSpy}
        onReload={onReloadSpy}
        onTelemetryRefresh={() => undefined}
      />
    );
    expect(screen.getByText(/Error precargando webhooks/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar webhooks/i }));
    expect(onReloadSpy).toHaveBeenCalledTimes(1);

    // Edit modal opens in useEffect AFTER editTarget commits -> h2 present & #edit-wh-name focused
    await user.click(screen.getByRole("button", { name: /Editar webhook Page2 Hook/i }));
    await waitFor(() =>
      expect(document.querySelector("dialog h2#edit-webhook-title")).not.toBeNull()
    );
    expect(document.querySelector("dialog h1")).toBeNull();
    expect(document.activeElement).toBe(screen.getByLabelText(/Editar nombre del webhook/i));
    await user.click(screen.getByRole("button", { name: /^Cancelar$/i }));

    // Delete modal opens in useEffect AFTER deleteTarget commits -> Cancel focused; confirming steps back to offset=0
    await user.click(screen.getByRole("button", { name: /Eliminar webhook Page2 Hook/i }));
    await waitFor(() =>
      expect(document.querySelector("dialog h2#delete-webhook-title")).not.toBeNull()
    );
    const delWhDlg = document.querySelector('dialog[aria-labelledby="delete-webhook-title"]') as HTMLDialogElement;
    expect(document.activeElement).toBe(delWhDlg.querySelector("button[data-autofocus]"));
    await user.click(screen.getByRole("button", { name: /Confirmar eliminación/i }));
    await waitFor(() => expect(onPageChangeSpy).toHaveBeenCalledWith(0));
    rWh.unmount();

    // 5. OperationsPage: surfaces explicit role="alert" for vault/webhooks errors on both admin & operator, plus defensive page-2 step-back
    setStoredToken("jwt-adm-alerts");
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "admin",
      email: "a@hostgrid.local",
      role: "admin",
      is_active: true,
    });
    vi.spyOn(hostGridApi, "listEnrollmentTokens").mockResolvedValue({ items: [], total: 0, limit: 25, offset: 0 });
    vi.spyOn(hostGridApi, "listToolBundles").mockResolvedValue({ items: [], total: 0, limit: 25, offset: 0 });
    vi.spyOn(hostGridApi, "getOpsMetrics").mockResolvedValue("");
    vi.spyOn(hostGridApi, "listAlertDeliveries").mockResolvedValue({ items: [], total: 0, limit: 25, offset: 0 });
    vi.spyOn(hostGridApi, "listOpsJobs").mockResolvedValue({ items: [], total: 0, limit: 10, offset: 0 });
    vi.spyOn(hostGridApi, "listUsers")
      .mockRejectedValueOnce(new Error("raw users err"))
      .mockResolvedValue({ items: [], total: 0, limit: 25, offset: 0 });
    vi.spyOn(hostGridApi, "getVaultStatus")
      .mockRejectedValueOnce(new ApiError(503, "Vault bloqueado"))
      .mockRejectedValueOnce(new Error("raw vault err"));
    vi.spyOn(hostGridApi, "listAlertWebhooks")
      .mockRejectedValueOnce(new ApiError(500, "Webhooks API 500"))
      .mockRejectedValueOnce(new Error("raw wh err"));

    const rOpsAdm = render(
      <AuthProvider>
        <OperationsPage />
      </AuthProvider>
    );
    expect(await screen.findByText(/Error cargando usuarios RBAC/i)).toBeInTheDocument();
    expect(await screen.findByText(/Vault bloqueado/i)).toBeInTheDocument();
    expect(await screen.findByText(/Webhooks API 500/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar webhooks/i }));
    expect(await screen.findByText(/Error consultando estado del Vault de secretos/i)).toBeInTheDocument();
    expect(await screen.findByText(/Error cargando webhooks de alerta/i)).toBeInTheDocument();
    rOpsAdm.unmount();

    // Operator role surfaces listAlertWebhooks ApiError & generic Error + defensive empty page-2 step-back
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-op",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    const opWhSpy = vi
      .spyOn(hostGridApi, "listAlertWebhooks")
      .mockRejectedValueOnce(new ApiError(502, "Op webhooks 502"))
      .mockRejectedValueOnce(new Error("op raw wh"))
      .mockResolvedValueOnce({ items: [whItem], total: 26, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [], total: 25, limit: 25, offset: 25 })
      .mockResolvedValueOnce({ items: [whItem], total: 25, limit: 25, offset: 0 });

    const rOpsOp = render(
      <AuthProvider>
        <OperationsPage />
      </AuthProvider>
    );
    expect(await screen.findByText(/Op webhooks 502/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar webhooks/i }));
    expect(await screen.findByText(/Error cargando webhooks de alerta/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Actualizar webhooks/i }));
    expect(await screen.findByText("Page2 Hook")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Siguiente" }));
    await waitFor(() =>
      expect(opWhSpy).toHaveBeenNthCalledWith(5, 25, 0, expect.objectContaining({ signal: expect.any(AbortSignal) }))
    );
    rOpsOp.unmount();

    // Admin defensive empty page-2 step-back for users & webhooks + abort on unmount
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-adm",
      username: "admin",
      email: "a@hostgrid.local",
      role: "admin",
      is_active: true,
    });
    const sampleU = {
      id: "u-1",
      username: "op_p1",
      email: "op1@hostgrid.local",
      role: "operator" as const,
      is_active: true,
    };
    const admUsersSpy = vi
      .spyOn(hostGridApi, "listUsers")
      .mockResolvedValueOnce({ items: [sampleU], total: 26, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [], total: 25, limit: 25, offset: 25 })
      .mockResolvedValue({ items: [sampleU], total: 25, limit: 25, offset: 0 });
    vi.spyOn(hostGridApi, "getVaultStatus").mockResolvedValue({
      active_kid: "k1",
      keyring_kids: ["k1"],
      key_source: "keyring",
      protected_secrets_count: 1,
      needs_rotation_count: 0,
    });
    const admWhSpy = vi
      .spyOn(hostGridApi, "listAlertWebhooks")
      .mockResolvedValueOnce({ items: [whItem], total: 26, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [whItem], total: 26, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [whItem], total: 26, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [], total: 25, limit: 25, offset: 25 })
      .mockResolvedValue({ items: [whItem], total: 25, limit: 25, offset: 0 });

    const rAdmStep = render(
      <AuthProvider>
        <OperationsPage />
      </AuthProvider>
    );
    expect(await screen.findByText("op_p1")).toBeInTheDocument();
    const nextBtns = screen.getAllByRole("button", { name: "Siguiente" });
    await user.click(nextBtns[0]!);
    await waitFor(() => expect(admUsersSpy).toHaveBeenCalledTimes(3));
    expect(admUsersSpy).toHaveBeenLastCalledWith(25, 0, expect.any(AbortSignal));
    await user.click(screen.getAllByRole("button", { name: "Siguiente" }).at(-1)!);
    await waitFor(() => expect(admWhSpy).toHaveBeenCalledTimes(5));
    expect(admWhSpy).toHaveBeenLastCalledWith(25, 0, expect.anything());
    rAdmStep.unmount();

    // Abort in-flight admin & operator requests cleanly on unmount
    let admAbortSig: AbortSignal | undefined;
    vi.spyOn(hostGridApi, "listUsers").mockImplementationOnce((_l, _o, sig) => {
      admAbortSig = sig;
      return new Promise((_res, rej) => {
        sig?.addEventListener("abort", () => rej(new DOMException("Aborted", "AbortError")));
      });
    });
    const rAdmAbort = render(
      <AuthProvider>
        <OperationsPage />
      </AuthProvider>
    );
    await waitFor(() => expect(admAbortSig).toBeDefined());
    rAdmAbort.unmount();
    expect(admAbortSig?.aborted).toBe(true);

    let opAbortSig: AbortSignal | undefined;
    vi.spyOn(hostGridApi, "me").mockResolvedValue({
      id: "u-op",
      username: "op",
      email: "op@hostgrid.local",
      role: "operator",
      is_active: true,
    });
    vi.spyOn(hostGridApi, "listAlertWebhooks").mockImplementationOnce((_l, _o, opts) => {
      opAbortSig = opts?.signal;
      return new Promise((_res, rej) => {
        opts?.signal?.addEventListener("abort", () =>
          rej(new DOMException("Aborted", "AbortError"))
        );
      });
    });
    const rOpAbort = render(
      <AuthProvider>
        <OperationsPage />
      </AuthProvider>
    );
    await waitFor(() => expect(opAbortSig).toBeDefined());
    rOpAbort.unmount();
    expect(opAbortSig?.aborted).toBe(true);
  });
});
