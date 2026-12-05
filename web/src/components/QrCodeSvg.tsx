// SPDX-License-Identifier: GPL-3.0-only
// Offline ISO/IEC 18004 QR Code (Versions 1..10, Byte mode, Error Correction Level L, Mask 0).

interface QrVersionSpec {
  readonly version: number;
  readonly dataCodewords: number;
  readonly ecPerBlock: number;
  readonly blocksGroup1: number;
  readonly dataGroup1: number;
  readonly blocksGroup2: number;
  readonly dataGroup2: number;
  readonly alignment: readonly number[];
}

const VERSION_SPECS: readonly QrVersionSpec[] = [
  { version: 1, dataCodewords: 19, ecPerBlock: 7, blocksGroup1: 1, dataGroup1: 19, blocksGroup2: 0, dataGroup2: 0, alignment: [] },
  { version: 2, dataCodewords: 34, ecPerBlock: 10, blocksGroup1: 1, dataGroup1: 34, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 18] },
  { version: 3, dataCodewords: 55, ecPerBlock: 15, blocksGroup1: 1, dataGroup1: 55, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 22] },
  { version: 4, dataCodewords: 80, ecPerBlock: 20, blocksGroup1: 1, dataGroup1: 80, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 26] },
  { version: 5, dataCodewords: 108, ecPerBlock: 26, blocksGroup1: 1, dataGroup1: 108, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 30] },
  { version: 6, dataCodewords: 136, ecPerBlock: 18, blocksGroup1: 2, dataGroup1: 68, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 34] },
  { version: 7, dataCodewords: 156, ecPerBlock: 20, blocksGroup1: 2, dataGroup1: 78, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 22, 38] },
  { version: 8, dataCodewords: 194, ecPerBlock: 24, blocksGroup1: 2, dataGroup1: 97, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 24, 42] },
  { version: 9, dataCodewords: 232, ecPerBlock: 30, blocksGroup1: 2, dataGroup1: 116, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 26, 46] },
  { version: 10, dataCodewords: 274, ecPerBlock: 18, blocksGroup1: 2, dataGroup1: 68, blocksGroup2: 2, dataGroup2: 69, alignment: [6, 28, 50] },
];

// Version information bits (18-bit BCH) for Versions 7..10
const VERSION_INFO_BITS: Readonly<Record<number, number>> = {
  7: 0x07c94,
  8: 0x085bc,
  9: 0x09a99,
  10: 0x0a4d3,
};

// Format information bits for EC Level L (01) + Mask 0 (000) -> 01000 -> BCH + mask 0x5412 = 0x77c4
const FORMAT_L_MASK0 = 0x77c4;

function gfMul(a: number, b: number): number {
  let res = 0;
  let x = a;
  let y = b;
  for (let i = 0; i < 8; i += 1) {
    if ((y & 1) !== 0) res ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi !== 0) x ^= 0x1d;
    y >>= 1;
  }
  return res;
}

function rsGenerator(degree: number): number[] {
  let poly = [1];
  let root = 1;
  for (let i = 0; i < degree; i += 1) {
    const next = new Array<number>(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j += 1) {
      next[j] = (next[j] ?? 0) ^ (poly[j] ?? 0);
      next[j + 1] = (next[j + 1] ?? 0) ^ gfMul(poly[j] ?? 0, root);
    }
    poly = next;
    root = gfMul(root, 2);
  }
  return poly;
}

function rsRemainder(data: readonly number[], ecLen: number): number[] {
  const gen = rsGenerator(ecLen);
  const rem = new Array<number>(ecLen).fill(0);
  for (const byte of data) {
    const factor = byte ^ (rem.shift() ?? 0);
    rem.push(0);
    for (let i = 0; i < ecLen; i += 1) {
      rem[i] = (rem[i] ?? 0) ^ gfMul(gen[i + 1] ?? 0, factor);
    }
  }
  return rem;
}

function selectSpec(byteLen: number): QrVersionSpec {
  for (const spec of VERSION_SPECS) {
    const countBits = spec.version <= 9 ? 8 : 16;
    const capacityBits = spec.dataCodewords * 8;
    if (4 + countBits + byteLen * 8 <= capacityBits) {
      return spec;
    }
  }
  return VERSION_SPECS[VERSION_SPECS.length - 1]!;
}

function buildCodewords(bytes: Uint8Array, spec: QrVersionSpec): number[] {
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >> i) & 1);
    }
  };
  const countBits = spec.version <= 9 ? 8 : 16;
  const maxBytes = Math.floor((spec.dataCodewords * 8 - 4 - countBits) / 8);
  const clipped = bytes.slice(0, maxBytes);

  pushBits(0b0100, 4); // Byte mode
  pushBits(clipped.length, countBits);
  for (const b of clipped) pushBits(b, 8);

  const totalBits = spec.dataCodewords * 8;
  const term = Math.min(4, totalBits - bits.length);
  for (let i = 0; i < term; i += 1) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let b = 0; b < 8; b += 1) {
      byte = (byte << 1) | (bits[i + b] ?? 0);
    }
    data.push(byte);
  }
  let padToggle = true;
  while (data.length < spec.dataCodewords) {
    data.push(padToggle ? 0xec : 0x11);
    padToggle = !padToggle;
  }

  const dataBlocks: number[][] = [];
  const ecBlocks: number[][] = [];
  let cursor = 0;
  for (let i = 0; i < spec.blocksGroup1; i += 1) {
    const block = data.slice(cursor, cursor + spec.dataGroup1);
    cursor += spec.dataGroup1;
    dataBlocks.push(block);
    ecBlocks.push(rsRemainder(block, spec.ecPerBlock));
  }
  for (let i = 0; i < spec.blocksGroup2; i += 1) {
    const block = data.slice(cursor, cursor + spec.dataGroup2);
    cursor += spec.dataGroup2;
    dataBlocks.push(block);
    ecBlocks.push(rsRemainder(block, spec.ecPerBlock));
  }

  const interleaved: number[] = [];
  const maxDataLen = Math.max(spec.dataGroup1, spec.dataGroup2);
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const blk of dataBlocks) {
      if (i < blk.length) interleaved.push(blk[i]!);
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (const blk of ecBlocks) {
      interleaved.push(blk[i]!);
    }
  }
  return interleaved;
}

export function encodeQrMatrix(text: string): readonly (readonly boolean[])[] {
  const bytes = new TextEncoder().encode(text);
  const spec = selectSpec(bytes.length);
  const size = 17 + spec.version * 4;
  const modules: boolean[][] = Array.from({ length: size }, () =>
    new Array<boolean>(size).fill(false)
  );
  const reserved: boolean[][] = Array.from({ length: size }, () =>
    new Array<boolean>(size).fill(false)
  );

  const setFixed = (r: number, c: number, dark: boolean) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      modules[r]![c] = dark;
      reserved[r]![c] = true;
    }
  };

  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const dark =
          dr >= 0 &&
          dr <= 6 &&
          dc >= 0 &&
          dc <= 6 &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFixed(top + dr, left + dc, dark);
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i += 1) {
    setFixed(6, i, i % 2 === 0);
    setFixed(i, 6, i % 2 === 0);
  }

  for (const r of spec.alignment) {
    for (const c of spec.alignment) {
      if (reserved[r]?.[c]) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFixed(r + dr, c + dc, dark);
        }
      }
    }
  }

  setFixed(size - 8, 8, true); // Dark module

  // Format info reservation + write (ISO/IEC 18004 §7.9.1, Level L, Mask 0: 0x77c4 MSB-first)
  // Copy 1 (around top-left finder): bits 14..9 at (8,0..5), bit 8 at (8,7), bit 7 at (8,8),
  // bit 6 at (7,8), bits 5..0 at (5..0,8).
  // Copy 2 (bottom-left & top-right): bits 14..8 at (size-1..size-7,8), bits 7..0 at (8,size-8..size-1).
  for (let i = 0; i <= 5; i += 1) {
    const msbBit = ((FORMAT_L_MASK0 >> (14 - i)) & 1) === 1;
    setFixed(8, i, msbBit);
    setFixed(size - 1 - i, 8, msbBit);
    const lsbBit = ((FORMAT_L_MASK0 >> i) & 1) === 1;
    setFixed(i, 8, lsbBit);
    setFixed(8, size - 1 - i, lsbBit);
  }
  const bit8 = ((FORMAT_L_MASK0 >> 8) & 1) === 1;
  const bit7 = ((FORMAT_L_MASK0 >> 7) & 1) === 1;
  const bit6 = ((FORMAT_L_MASK0 >> 6) & 1) === 1;
  setFixed(8, 7, bit8);
  setFixed(8, 8, bit7);
  setFixed(7, 8, bit6);
  setFixed(size - 7, 8, bit8);
  setFixed(8, size - 8, bit7);
  setFixed(8, size - 7, bit6);

  const verBits = VERSION_INFO_BITS[spec.version];
  if (verBits !== undefined) {
    for (let i = 0; i < 18; i += 1) {
      const bit = ((verBits >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFixed(a, b, bit);
      setFixed(b, a, bit);
    }
  }

  // Place interleaved codewords zig-zag + Mask 0: (r + c) % 2 === 0
  const codewords = buildCodewords(bytes, spec);
  let bitIdx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step += 1) {
      const row = upward ? size - 1 - step : step;
      for (let colOffset = 0; colOffset < 2; colOffset += 1) {
        const col = right - colOffset;
        if (reserved[row]?.[col]) continue;
        const cw = codewords[Math.floor(bitIdx / 8)] ?? 0;
        const rawBit = ((cw >> (7 - (bitIdx % 8))) & 1) === 1;
        bitIdx += 1;
        modules[row]![col] = (row + col) % 2 === 0 ? !rawBit : rawBit;
      }
    }
    upward = !upward;
  }

  return modules;
}

interface QrCodeSvgProps {
  readonly value: string;
  readonly label?: string;
}

export function QrCodeSvg({
  value,
  label = "Código QR TOTP para aplicación autenticadora",
}: QrCodeSvgProps) {
  const matrix = encodeQrMatrix(value);
  const quietZone = 4;
  const dim = matrix.length + quietZone * 2;
  const cells: string[] = [];

  for (let r = 0; r < matrix.length; r += 1) {
    const row = matrix[r]!;
    for (let c = 0; c < row.length; c += 1) {
      if (row[c]) {
        cells.push(`M${c + quietZone},${r + quietZone}h1v1h-1z`);
      }
    }
  }

  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${dim} ${dim}`}
      className="mx-auto h-40 w-40 rounded border border-slate-700 bg-white p-1"
      shapeRendering="crispEdges"
    >
      <rect width={dim} height={dim} fill="#ffffff" />
      <path d={cells.join("")} fill="#090e1a" />
    </svg>
  );
}
