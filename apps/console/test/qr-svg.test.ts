import jsQR from "jsqr";
import { expect, it, vi } from "vitest";
import { qrByteCapacity, qrModules, qrSvgPath } from "@/lib/qr-svg";

const URI = "otpauth://totp/rustsso:018f3c1e-6f0a-7d7e-9a53-1f2e3d4c5b6a?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=rustsso&algorithm=SHA1&digits=6&period=30";

/** Rasterizes the path a scanner would see (white field, black runs) and decodes it with jsQR. */
function scan(text: string): { version: number; data: string | undefined } {
  const { size, path } = qrSvgPath(text);
  const scale = 3;
  const width = size * scale;
  const pixels = new Uint8ClampedArray(width * width * 4).fill(255);
  for (const [, x, y, length] of path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
    for (let py = Number(y) * scale; py < (Number(y) + 1) * scale; py++) {
      for (let px = Number(x) * scale; px < (Number(x) + Number(length)) * scale; px++) pixels.fill(0, (py * width + px) * 4, (py * width + px) * 4 + 3);
    }
  }
  return { version: (size - 8 - 17) / 4, data: jsQR(pixels, width, width)?.data };
}

it("draws real otpauth:// URIs as an SVG path that an independent decoder reads back exactly", () => {
  const uris = [
    URI,
    "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP",
    "otpauth://totp/Acme%20SSO:ops%2Bkim%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme%20SSO&algorithm=SHA256&digits=6&period=30",
    "otpauth://totp/렐름:운영자?secret=JBSWY3DPEHPK3PXP&issuer=렐름", // UTF-8, byte mode
  ];
  for (const uri of uris) expect(scan(uri).data).toBe(uri);

  const { size, path } = qrSvgPath(URI);
  expect(size).toBe(qrModules(URI).length + 8); // four quiet modules on every side
  expect(path).toMatch(/^(M\d+ \d+h\d+v1h-\d+z)+$/);
  expect(path.startsWith("M4 4h7v1h-7z")).toBe(true); // top edge of the top-left finder
});

it("builds a decodable symbol at full capacity for every version from 1 to 40", () => {
  expect([1, 2, 10, 40].map(qrByteCapacity)).toEqual([14, 26, 213, 2331]); // ISO/IEC 18004 table 7, level M
  for (let version = 1; version <= 40; version++) {
    const text = "otpauth://totp/x?secret=".padEnd(qrByteCapacity(version), "aB3-").slice(0, qrByteCapacity(version));
    expect(scan(text)).toEqual({ version, data: text });
  }
  expect(() => qrModules("x".repeat(2332))).toThrow(RangeError);
}, 30_000); // all CPU: over the default 5 s on a busy machine

it("draws the fixed patterns of the standard and is deterministic", () => {
  const modules = qrModules(URI);
  const size = modules.length;
  const finder = ["1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"];
  const at = (x: number, y: number) => finder.map((_, dy) => modules[y + dy]!.slice(x, x + 7).map(Number).join(""));
  expect([at(0, 0), at(size - 7, 0), at(0, size - 7)]).toEqual([finder, finder, finder]);
  expect(modules[6]!.slice(8, size - 8).map(Number).join("")).toMatch(/^(10)+1$/); // timing row
  expect(modules[size - 8]![8]).toBe(true); // the dark module
  expect(qrModules(URI)).toEqual(modules);
});

it("makes no network request and references nothing external", () => {
  const fetchSpy = vi.fn();
  vi.stubGlobal("fetch", fetchSpy);
  vi.stubGlobal("XMLHttpRequest", vi.fn());
  vi.stubGlobal("Image", vi.fn());
  const { path } = qrSvgPath(URI);
  expect(fetchSpy).not.toHaveBeenCalled();
  expect(XMLHttpRequest).not.toHaveBeenCalled();
  expect(Image).not.toHaveBeenCalled();
  expect(path).not.toMatch(/http|url|href|JBSWY3DP/i);
});
