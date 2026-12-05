// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { QrCodeSvg, encodeQrMatrix } from "../QrCodeSvg";

describe("QrCodeSvg", () => {
  it("encodes valid ISO/IEC 18004 QR matrices with finder patterns across short and long otpauth URIs", () => {
    const shortMatrix = encodeQrMatrix(
      "otpauth://totp/HostGrid:a?secret=JBSWY3DPEHPK3PXP" // qa-secret-fixture-ok
    );
    expect(shortMatrix.length).toBeGreaterThanOrEqual(29);
    // Top-left 7x7 finder outer border must be dark
    expect(shortMatrix[0]?.[0]).toBe(true);
    expect(shortMatrix[0]?.[6]).toBe(true);
    expect(shortMatrix[6]?.[0]).toBe(true);
    expect(shortMatrix[3]?.[3]).toBe(true);
    expect(shortMatrix[1]?.[1]).toBe(false);

    // Verify both ISO/IEC 18004 format information copies decode MSB-first to FORMAT_L_MASK0 (0x77c4)
    const size = shortMatrix.length;
    const readFormatCopy1 = () => {
      const coords: readonly [number, number][] = [
        [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
        [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
      ];
      return coords.reduce((acc, [r, c]) => (acc << 1) | (shortMatrix[r]?.[c] ? 1 : 0), 0);
    };
    const readFormatCopy2 = () => {
      const coords: readonly [number, number][] = [
        [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8], [size - 5, 8],
        [size - 6, 8], [size - 7, 8],
        [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5], [8, size - 4],
        [8, size - 3], [8, size - 2], [8, size - 1],
      ];
      return coords.reduce((acc, [r, c]) => (acc << 1) | (shortMatrix[r]?.[c] ? 1 : 0), 0);
    };
    expect(readFormatCopy1()).toBe(0x77c4);
    expect(readFormatCopy2()).toBe(0x77c4);

    // Longer URI triggers higher version with Version Info bits (>= Version 7)
    const longUri =
      `otpauth://totp/HostGrid:${"very-long-enterprise-user".repeat(7)}` +
      "?secret=JBSWY3DPEHPK3PXP&issuer=HostGrid"; // qa-secret-fixture-ok
    const largeMatrix = encodeQrMatrix(longUri);
    expect(largeMatrix.length).toBeGreaterThanOrEqual(45);
  });

  it("renders accessible inline SVG without external requests", () => {
    const { container } = render(
      <QrCodeSvg
        value="otpauth://totp/HostGrid:admin?secret=JBSWY3DPEHPK3PXP&issuer=HostGrid" // qa-secret-fixture-ok
      />
    );
    const svg = screen.getByRole("img", { name: /Código QR TOTP/i });
    expect(svg).toBeInTheDocument();
    expect(container.querySelector("path")?.getAttribute("d")?.length).toBeGreaterThan(50);
  });
});
