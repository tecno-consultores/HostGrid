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

  it("places all 6 alignment patterns, alternating timing strips, valid format/version bits, and round-trip decodable codewords across Versions 7–10 (>134 UTF-8 bytes)", () => {
    interface VersionCase {
      readonly version: number;
      readonly size: number;
      readonly alignment: readonly number[];
      readonly versionBits: number;
      readonly totalCodewords: number;
      readonly blocksGroup1: number;
      readonly dataGroup1: number;
      readonly blocksGroup2: number;
      readonly dataGroup2: number;
      readonly payload: string;
    }

    const cases: readonly VersionCase[] = [
      {
        version: 7,
        size: 45,
        alignment: [6, 22, 38],
        versionBits: 0x07c94,
        totalCodewords: 196,
        blocksGroup1: 2,
        dataGroup1: 78,
        blocksGroup2: 0,
        dataGroup2: 0,
        payload: `v7-hostgrid-qr-${"0123456789abcdef".repeat(8)}`,
      },
      {
        version: 8,
        size: 49,
        alignment: [6, 24, 42],
        versionBits: 0x085bc,
        totalCodewords: 242,
        blocksGroup1: 2,
        dataGroup1: 97,
        blocksGroup2: 0,
        dataGroup2: 0,
        payload: `v8-hostgrid-qr-${"fedcba9876543210".repeat(10)}`,
      },
      {
        version: 9,
        size: 53,
        alignment: [6, 26, 46],
        versionBits: 0x09a99,
        totalCodewords: 292,
        blocksGroup1: 2,
        dataGroup1: 116,
        blocksGroup2: 0,
        dataGroup2: 0,
        payload: `v9-hostgrid-qr-${"abcdefghijklmnop".repeat(12)}`,
      },
      {
        version: 10,
        size: 57,
        alignment: [6, 28, 50],
        versionBits: 0x0a4d3,
        totalCodewords: 346,
        blocksGroup1: 2,
        dataGroup1: 68,
        blocksGroup2: 2,
        dataGroup2: 69,
        payload: `v10-hostgrid-qr-${"ABCDEFGHIJKLMNOP".repeat(15)}`,
      },
    ];

    for (const tc of cases) {
      const matrix = encodeQrMatrix(tc.payload);
      expect(matrix.length).toBe(tc.size);
      expect(matrix.every((row) => row.length === tc.size)).toBe(true);

      // 1. All 6 non-finder alignment patterns (including (6, mid) and (mid, 6) on the timing strips)
      const maxCoord = tc.alignment[tc.alignment.length - 1]!;
      const validCenters: Array<readonly [number, number]> = [];
      for (const ar of tc.alignment) {
        for (const ac of tc.alignment) {
          if (
            (ar === 6 && ac === 6) ||
            (ar === 6 && ac === maxCoord) ||
            (ar === maxCoord && ac === 6)
          ) {
            continue;
          }
          validCenters.push([ar, ac]);
          for (let dr = -2; dr <= 2; dr += 1) {
            for (let dc = -2; dc <= 2; dc += 1) {
              const expectedDark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
              expect(matrix[ar + dr]?.[ac + dc]).toBe(expectedDark);
            }
          }
        }
      }
      expect(validCenters).toHaveLength(6);

      // 2. Timing strips on row 6 and column 6 alternate dark/light cleanly
      for (let i = 8; i < tc.size - 8; i += 1) {
        expect(matrix[6]?.[i]).toBe(i % 2 === 0);
        expect(matrix[i]?.[6]).toBe(i % 2 === 0);
      }

      // 3. Dark module, both format info copies (0x77c4), and both 18-bit BCH version info blocks
      expect(matrix[tc.size - 8]?.[8]).toBe(true);
      const formatCopy1Coords: readonly [number, number][] = [
        [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
        [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
      ];
      const formatCopy2Coords: readonly [number, number][] = [
        [tc.size - 1, 8], [tc.size - 2, 8], [tc.size - 3, 8], [tc.size - 4, 8], [tc.size - 5, 8],
        [tc.size - 6, 8], [tc.size - 7, 8],
        [8, tc.size - 8], [8, tc.size - 7], [8, tc.size - 6], [8, tc.size - 5], [8, tc.size - 4],
        [8, tc.size - 3], [8, tc.size - 2], [8, tc.size - 1],
      ];
      const formatCopy1 = formatCopy1Coords.reduce(
        (acc, [r, c]) => (acc << 1) | (matrix[r]?.[c] ? 1 : 0),
        0
      );
      const formatCopy2 = formatCopy2Coords.reduce(
        (acc, [r, c]) => (acc << 1) | (matrix[r]?.[c] ? 1 : 0),
        0
      );
      expect(formatCopy1).toBe(0x77c4);
      expect(formatCopy2).toBe(0x77c4);

      let topRightVersion = 0;
      let bottomLeftVersion = 0;
      for (let i = 0; i < 18; i += 1) {
        const a = Math.floor(i / 3);
        const b = tc.size - 11 + (i % 3);
        if (matrix[a]?.[b]) topRightVersion |= 1 << i;
        if (matrix[b]?.[a]) bottomLeftVersion |= 1 << i;
      }
      expect(topRightVersion).toBe(tc.versionBits);
      expect(bottomLeftVersion).toBe(tc.versionBits);

      // 4. Independent ISO/IEC 18004 unmask + zig-zag extraction + de-interleave round-trip proof
      const isFunctionModule = (r: number, c: number): boolean => {
        if ((r <= 7 && c <= 7) || (r <= 7 && c >= tc.size - 8) || (r >= tc.size - 8 && c <= 7)) {
          return true;
        }
        if (r === 6 || c === 6) return true;
        if (
          (r === 8 && (c <= 8 || c >= tc.size - 8)) ||
          (c === 8 && (r <= 8 || r >= tc.size - 8))
        ) {
          return true;
        }
        if (
          (r <= 5 && c >= tc.size - 11 && c <= tc.size - 9) ||
          (c <= 5 && r >= tc.size - 11 && r <= tc.size - 9)
        ) {
          return true;
        }
        return validCenters.some(([ar, ac]) => Math.abs(r - ar) <= 2 && Math.abs(c - ac) <= 2);
      };

      const rawBits: number[] = [];
      let upward = true;
      for (let right = tc.size - 1; right >= 1; right -= 2) {
        if (right === 6) right = 5;
        for (let step = 0; step < tc.size; step += 1) {
          const row = upward ? tc.size - 1 - step : step;
          for (let colOffset = 0; colOffset < 2; colOffset += 1) {
            const col = right - colOffset;
            if (isFunctionModule(row, col)) continue;
            const dark = Boolean(matrix[row]?.[col]);
            const unmasked = (row + col) % 2 === 0 ? !dark : dark;
            rawBits.push(unmasked ? 1 : 0);
          }
        }
        upward = !upward;
      }
      expect(rawBits).toHaveLength(tc.totalCodewords * 8);

      const codewords: number[] = [];
      for (let i = 0; i < rawBits.length; i += 8) {
        let byte = 0;
        for (let b = 0; b < 8; b += 1) {
          byte = (byte << 1) | (rawBits[i + b] ?? 0);
        }
        codewords.push(byte);
      }

      const blockLens = [
        ...Array.from({ length: tc.blocksGroup1 }, () => tc.dataGroup1),
        ...Array.from({ length: tc.blocksGroup2 }, () => tc.dataGroup2),
      ];
      const blocks: number[][] = blockLens.map(() => []);
      const maxDataLen = Math.max(...blockLens);
      let cwIdx = 0;
      for (let i = 0; i < maxDataLen; i += 1) {
        for (let b = 0; b < blocks.length; b += 1) {
          if (i < blockLens[b]!) {
            blocks[b]!.push(codewords[cwIdx]!);
            cwIdx += 1;
          }
        }
      }

      const dataBits: number[] = [];
      for (const byte of blocks.flat()) {
        for (let bit = 7; bit >= 0; bit -= 1) {
          dataBits.push((byte >> bit) & 1);
        }
      }
      const readInt = (start: number, len: number): number => {
        let val = 0;
        for (let i = 0; i < len; i += 1) {
          val = (val << 1) | (dataBits[start + i] ?? 0);
        }
        return val;
      };

      expect(readInt(0, 4)).toBe(0b0100);
      const countBits = tc.version <= 9 ? 8 : 16;
      const charCount = readInt(4, countBits);
      const expectedBytes = new TextEncoder().encode(tc.payload);
      expect(charCount).toBe(expectedBytes.length);
      const decoded = new Uint8Array(charCount);
      for (let i = 0; i < charCount; i += 1) {
        decoded[i] = readInt(4 + countBits + i * 8, 8);
      }
      expect(new TextDecoder().decode(decoded)).toBe(tc.payload);
    }

    // Payloads exceeding Version 10 capacity (>271 bytes) clip gracefully into a 57x57 Version 10 matrix
    const clippedMatrix = encodeQrMatrix("Z".repeat(280));
    expect(clippedMatrix).toHaveLength(57);
  });
});
