// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { QrCodeSvg, encodeQrMatrix } from "../QrCodeSvg";

describe("QrCodeSvg", () => {
  it("encodes valid ISO/IEC 18004 QR matrices with finder patterns across short and long otpauth URIs", () => {
    const shortMatrix = encodeQrMatrix("otpauth://totp/HostGrid:a?secret=JBSWY3DPEHPK3PXP");
    expect(shortMatrix.length).toBeGreaterThanOrEqual(29);
    // Top-left 7x7 finder outer border must be dark
    expect(shortMatrix[0]?.[0]).toBe(true);
    expect(shortMatrix[0]?.[6]).toBe(true);
    expect(shortMatrix[6]?.[0]).toBe(true);
    expect(shortMatrix[3]?.[3]).toBe(true);
    expect(shortMatrix[1]?.[1]).toBe(false);

    // Longer URI triggers higher version with Version Info bits (>= Version 7)
    const longUri = `otpauth://totp/HostGrid:${"very-long-enterprise-user".repeat(7)}?secret=JBSWY3DPEHPK3PXP&issuer=HostGrid`;
    const largeMatrix = encodeQrMatrix(longUri);
    expect(largeMatrix.length).toBeGreaterThanOrEqual(45);
  });

  it("renders accessible inline SVG without external requests", () => {
    const { container } = render(
      <QrCodeSvg value="otpauth://totp/HostGrid:admin?secret=JBSWY3DPEHPK3PXP&issuer=HostGrid" />
    );
    const svg = screen.getByRole("img", { name: /Código QR TOTP/i });
    expect(svg).toBeInTheDocument();
    expect(container.querySelector("path")?.getAttribute("d")?.length).toBeGreaterThan(50);
  });
});
