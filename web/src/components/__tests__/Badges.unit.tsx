// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import {
  CapabilityBadge,
  EolBadge,
  ModeBadge,
  RepoBadge,
  SeverityBadge,
} from "../Badges";

describe("Badges components", () => {
  it("renders all SeverityBadge levels with accessible text", () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <SeverityBadge severity="high" />
        <SeverityBadge severity="medium" />
        <SeverityBadge severity="low" />
        <SeverityBadge severity="info" />
        <SeverityBadge severity={"other" as never} />
        <EolBadge status={"other" as never} />
        <ModeBadge mode={"custom" as never} />
      </div>
    );
    expect(screen.getByText("CRÍTICO")).toBeInTheDocument();
    expect(screen.getByText("ALTO")).toBeInTheDocument();
    expect(screen.getByText("MEDIO")).toBeInTheDocument();
    expect(screen.getByText("BAJO")).toBeInTheDocument();
    expect(screen.getAllByText("INFO")).toHaveLength(2);
    expect(screen.getByText("DESCONOCIDO")).toBeInTheDocument();
    expect(screen.getByText("custom")).toBeInTheDocument();
  });

  it("renders all EolBadge and ModeBadge states", () => {
    render(
      <div>
        <EolBadge status="eol" />
        <EolBadge status="approaching_eol" />
        <EolBadge status="supported" />
        <EolBadge status="unknown" />
        <ModeBadge mode="lan" />
        <ModeBadge mode="relay" />
        <ModeBadge mode="airgapped" />
        <ModeBadge mode="agentless" />
      </div>
    );
    expect(screen.getByText("EOL")).toBeInTheDocument();
    expect(screen.getByText("PRÓX. EOL")).toBeInTheDocument();
    expect(screen.getByText("SOPORTADO")).toBeInTheDocument();
    expect(screen.getByText("DESCONOCIDO")).toBeInTheDocument();
    expect(screen.getByText("LAN Pull")).toBeInTheDocument();
    expect(screen.getByText("Relay DMZ")).toBeInTheDocument();
    expect(screen.getByText("Air-Gapped")).toBeInTheDocument();
    expect(screen.getByText("Agentless SSH")).toBeInTheDocument();
  });

  it("renders RepoBadge and CapabilityBadge branches", () => {
    render(
      <div>
        <RepoBadge ok={true} />
        <RepoBadge ok={false} />
        <RepoBadge ok={null} />
        <CapabilityBadge
          cap={{ status: "supported", binary: "netstat", fallback_used: true }}
        />
        <CapabilityBadge
          cap={{ status: "supported", binary: "ss", fallback_used: false }}
        />
        <CapabilityBadge
          cap={{ status: "not_supported_on_os", reason: "sysvinit", fallback_used: false }}
        />
        <CapabilityBadge
          cap={{ status: "error", reason: "probe_timeout", fallback_used: false }}
        />
        <CapabilityBadge cap={{ status: "supported", fallback_used: false }} />
        <CapabilityBadge cap={{ status: "supported", fallback_used: true }} />
        <CapabilityBadge cap={{ status: "not_supported_on_os", fallback_used: false }} />
      </div>
    );
    expect(screen.getByText("OK")).toBeInTheDocument();
    expect(screen.getByText("Sin acceso")).toBeInTheDocument();
    expect(screen.getByText("Offline / N/D")).toBeInTheDocument();
    expect(screen.getByText("Fallback (netstat)")).toBeInTheDocument();
    expect(screen.getByText("Soportado (ss)")).toBeInTheDocument();
    expect(screen.getAllByText("not_supported_on_os")).toHaveLength(2);
    expect(screen.getByText("Error de sonda")).toBeInTheDocument();
    expect(screen.getByText("Soportado (nativo)")).toBeInTheDocument();
    expect(screen.getByText("Fallback (clásico)")).toBeInTheDocument();
  });
});
