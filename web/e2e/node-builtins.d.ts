// SPDX-License-Identifier: GPL-3.0-only

type BufferEncoding = "ascii" | "utf8" | "utf-8" | "hex" | "base64" | "latin1" | "binary";

interface Buffer extends Uint8Array {
  write(string: string, offset?: number, length?: number, encoding?: BufferEncoding): number;
  writeBigUInt64BE(value: bigint, offset?: number): number;
  fill(value: number, offset?: number, end?: number): this;
  toString(encoding?: BufferEncoding, start?: number, end?: number): string;
}

interface BufferConstructor {
  alloc(size: number, fill?: number): Buffer;
  from(data: ArrayLike<number>): Buffer;
  from(data: string, encoding?: BufferEncoding): Buffer;
  concat(list: ReadonlyArray<Uint8Array>, totalLength?: number): Buffer;
}

declare const Buffer: BufferConstructor;

declare const process: {
  readonly env: Record<string, string | undefined>;
};

declare module "node:crypto" {
  interface Hash {
    update(data: string | Uint8Array): this;
    digest(encoding: "hex" | "base64"): string;
    digest(): Buffer;
  }
  interface Hmac {
    update(data: string | Uint8Array): this;
    digest(): Buffer;
    digest(encoding: "hex" | "base64"): string;
  }
  function createHash(algorithm: string): Hash;
  function createHmac(algorithm: string, key: string | Uint8Array): Hmac;
  function randomBytes(size: number): Buffer;
  function randomUUID(): string;
  const cryptoDefault: {
    createHash: typeof createHash;
    createHmac: typeof createHmac;
    randomBytes: typeof randomBytes;
    randomUUID: typeof randomUUID;
  };
  export default cryptoDefault;
}

declare module "node:zlib" {
  interface ZlibOptions {
    level?: number;
  }
  const constants: {
    readonly Z_NO_COMPRESSION: number;
  };
  function gzipSync(buf: Uint8Array | string, options?: ZlibOptions): Buffer;
  const zlibDefault: {
    constants: typeof constants;
    gzipSync: typeof gzipSync;
  };
  export default zlibDefault;
}

declare module "node:fs" {
  function readFileSync(path: string, encoding: BufferEncoding): string;
  function writeFileSync(path: string, data: Uint8Array | string): void;
  function rmSync(path: string, options?: { readonly force?: boolean }): void;
  const fsDefault: {
    readFileSync: typeof readFileSync;
    writeFileSync: typeof writeFileSync;
    rmSync: typeof rmSync;
  };
  export default fsDefault;
}

declare module "node:os" {
  function tmpdir(): string;
  const osDefault: {
    tmpdir: typeof tmpdir;
  };
  export default osDefault;
}

declare module "node:path" {
  function join(...paths: readonly string[]): string;
  const pathDefault: {
    join: typeof join;
  };
  export default pathDefault;
}
