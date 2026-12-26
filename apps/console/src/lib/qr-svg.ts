// A QR Code (ISO/IEC 18004) encoder for the TOTP `otpauth://` URI: byte mode, error
// correction level M, versions 1 to 40. It runs in memory and draws an inline SVG path,
// so the secret never leaves the page: no image request, no canvas, no storage.

/** Level M: error correction codewords per block, and block count, indexed by version. */
const ECC_PER_BLOCK = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28];
const BLOCKS = [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49];

const MASKS: readonly ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0,
  (_, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

/** Codewords (data and error correction together) that fit in a symbol of this version. */
function rawCodewords(version: number): number {
  let modules = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const align = Math.floor(version / 7) + 2;
    modules -= (25 * align - 10) * align - 55;
    if (version >= 7) modules -= 36;
  }
  return Math.floor(modules / 8);
}

const dataCodewords = (version: number) => rawCodewords(version) - ECC_PER_BLOCK[version]! * BLOCKS[version]!;

/** The most bytes a symbol of this version holds at level M in byte mode. */
export function qrByteCapacity(version: number): number {
  return Math.floor((dataCodewords(version) * 8 - 4 - (version < 10 ? 8 : 16)) / 8);
}

/** Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1. */
function gfMul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

/** Reed-Solomon error correction codewords: the remainder of `data` by the degree-`degree` generator. */
function reedSolomon(data: readonly number[], degree: number): number[] {
  const divisor = Array<number>(degree).fill(0);
  divisor[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) divisor[j] = gfMul(divisor[j]!, root) ^ (divisor[j + 1] ?? 0);
    root = gfMul(root, 2);
  }
  const remainder = Array<number>(degree).fill(0);
  for (const byte of data) {
    const factor = byte ^ remainder.shift()!;
    remainder.push(0);
    divisor.forEach((coefficient, i) => (remainder[i]! ^= gfMul(coefficient, factor)));
  }
  return remainder;
}

/** Mode, length, data, terminator and padding, then the blocks' codewords interleaved. */
function codewords(bytes: Uint8Array, version: number): number[] {
  const bits: number[] = [];
  const push = (value: number, length: number) => {
    for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  push(0b0100, 4);
  push(bytes.length, version < 10 ? 8 : 16);
  bytes.forEach((byte) => push(byte, 8));
  const capacity = dataCodewords(version) * 8;
  push(0, Math.min(4, capacity - bits.length));
  push(0, (8 - (bits.length % 8)) % 8);
  for (let pad = 0xec; bits.length < capacity; pad ^= 0xec ^ 0x11) push(pad, 8);
  const data = Array.from({ length: bits.length / 8 }, (_, i) => bits.slice(i * 8, i * 8 + 8).reduce((byte, bit) => (byte << 1) | bit, 0));

  const blockCount = BLOCKS[version]!;
  const eccLength = ECC_PER_BLOCK[version]!;
  const total = rawCodewords(version);
  const shortBlocks = blockCount - (total % blockCount);
  const shortData = Math.floor(total / blockCount) - eccLength;
  const blocks: { data: number[]; ecc: number[] }[] = [];
  for (let i = 0, offset = 0; i < blockCount; i++) {
    const block = data.slice(offset, offset + shortData + (i < shortBlocks ? 0 : 1));
    offset += block.length;
    blocks.push({ data: block, ecc: reedSolomon(block, eccLength) });
  }
  const out: number[] = [];
  for (let i = 0; i <= shortData; i++) for (const block of blocks) if (i < block.data.length) out.push(block.data[i]!);
  for (let i = 0; i < eccLength; i++) for (const block of blocks) out.push(block.ecc[i]!);
  return out;
}

function alignmentPositions(version: number): number[] {
  if (version === 1) return [];
  const count = Math.floor(version / 7) + 2;
  const step = Math.floor((version * 8 + count * 3 + 5) / (count * 4 - 4)) * 2;
  const positions = [6];
  for (let position = version * 4 + 10; positions.length < count; position -= step) positions.splice(1, 0, position);
  return positions;
}

/** Appends the BCH remainder of `value` by `polynomial`, `length` bits long. */
function bch(value: number, polynomial: number, length: number): number {
  let remainder = value;
  for (let i = 0; i < length; i++) remainder = (remainder << 1) ^ ((remainder >>> (length - 1)) * polynomial);
  return (value << length) | remainder;
}

const bit = (value: number, i: number) => ((value >>> i) & 1) === 1;

/** Row and column runs of five or more, 2x2 blocks, finder look-alikes, and dark/light imbalance. */
function penalty(modules: readonly boolean[][]): number {
  const size = modules.length;
  const lines = [
    ...modules.map((row) => row.map(Number).join("")),
    ...modules.map((_, x) => modules.map((row) => Number(row[x])).join("")),
  ];
  let score = 0;
  for (const line of lines) {
    for (const run of line.match(/0{5,}|1{5,}/g) ?? []) score += run.length - 2;
    score += (line.match(/(?=10111010000|00001011101)/g)?.length ?? 0) * 40;
  }
  let dark = 0;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const color = modules[y]![x]!;
      if (color) dark++;
      if (x + 1 < size && y + 1 < size && color === modules[y]![x + 1] && color === modules[y + 1]![x] && color === modules[y + 1]![x + 1]) {
        score += 3;
      }
    }
  }
  return score + (Math.ceil(Math.abs(dark * 20 - size * size * 10) / (size * size)) - 1) * 10;
}

/** The symbol for `text` as rows of modules (true is dark), without the quiet zone. */
export function qrModules(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);
  let version = 1;
  while (version <= 40 && qrByteCapacity(version) < bytes.length) version++;
  if (version > 40) throw new RangeError("Text is too long for a QR Code");

  const size = version * 4 + 17;
  const modules = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const reserved = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const set = (x: number, y: number, dark: boolean) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    modules[y]![x] = dark;
    reserved[y]![x] = true;
  };
  const square = (cx: number, cy: number, radius: number, dark: (ring: number) => boolean) => {
    for (let dy = -radius; dy <= radius; dy++) {
      for (let dx = -radius; dx <= radius; dx++) set(cx + dx, cy + dy, dark(Math.max(Math.abs(dx), Math.abs(dy))));
    }
  };

  for (let i = 0; i < size; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  // Finders with their light separators, then alignment patterns everywhere but on a finder.
  for (const [x, y] of [[3, 3], [size - 4, 3], [3, size - 4]] as const) square(x, y, 4, (ring) => ring !== 2 && ring !== 4);
  const align = alignmentPositions(version);
  align.forEach((y, i) =>
    align.forEach((x, j) => {
      const last = align.length - 1;
      const onFinder = (i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0);
      if (!onFinder) square(x, y, 2, (ring) => ring !== 1);
    }),
  );
  const drawFormat = (mask: number) => {
    // Level M is 00; the two copies sit around the top-left finder and split across the others.
    const format = bch(mask, 0x537, 10) ^ 0x5412;
    for (let i = 0; i <= 5; i++) set(8, i, bit(format, i));
    set(8, 7, bit(format, 6));
    set(8, 8, bit(format, 7));
    set(7, 8, bit(format, 8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(format, i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(format, i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(format, i));
    set(8, size - 8, true);
  };
  drawFormat(0);
  if (version >= 7) {
    const info = bch(version, 0x1f25, 12);
    for (let i = 0; i < 18; i++) {
      set(size - 11 + (i % 3), Math.floor(i / 3), bit(info, i));
      set(Math.floor(i / 3), size - 11 + (i % 3), bit(info, i));
    }
  }

  // Codewords snake upward and downward in two-module columns from the bottom-right corner.
  const data = codewords(bytes, version);
  let index = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      for (const x of [right, right - 1]) {
        const y = ((right + 1) & 2) === 0 ? size - 1 - step : step;
        if (reserved[y]![x] || index >= data.length * 8) continue;
        modules[y]![x] = bit(data[index >>> 3]!, 7 - (index & 7));
        index++;
      }
    }
  }

  let best: { score: number; modules: boolean[][] } | null = null;
  for (let mask = 0; mask < MASKS.length; mask++) {
    drawFormat(mask);
    const masked = modules.map((row, y) => row.map((dark, x) => dark !== (!reserved[y]![x] && MASKS[mask]!(x, y))));
    const score = penalty(masked);
    if (!best || score < best.score) best = { score, modules: masked };
  }
  return best!.modules;
}

/** `text` as an SVG path of dark modules inside a `size` x `size` view box, quiet zone included. */
export function qrSvgPath(text: string, border = 4): { size: number; path: string } {
  const modules = qrModules(text);
  const runs: string[] = [];
  modules.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      if (!row[x]) continue;
      const start = x;
      while (row[x + 1]) x++;
      const length = x - start + 1;
      runs.push(`M${start + border} ${y + border}h${length}v1h-${length}z`);
    }
  });
  return { size: modules.length + border * 2, path: runs.join("") };
}
