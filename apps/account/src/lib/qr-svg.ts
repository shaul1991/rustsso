import { create } from "qrcode";

const QUIET_ZONE = 4;

export type QrSvg = { viewBox: string; path: string };

/**
 * Encodes an `otpauth://` URI as the geometry of an inline `<svg>` QR code. The matrix is computed
 * in this process; the TOTP secret is never put in a URL, an image request, or a canvas data URI.
 */
export function qrSvg(uri: string): QrSvg {
  if (!uri.startsWith("otpauth://")) throw new Error("qrSvg only encodes otpauth:// URIs");
  const { size, data } = create(uri, { errorCorrectionLevel: "M" }).modules;
  let path = "";
  for (let row = 0; row < size; row++) {
    for (let col = 0; col < size; col++) {
      if (!data[row * size + col]) continue;
      // Merge each horizontal run of dark modules into one rectangle.
      let run = 1;
      while (col + run < size && data[row * size + col + run]) run++;
      path += `M${col + QUIET_ZONE} ${row + QUIET_ZONE}h${run}v1h-${run}z`;
      col += run - 1;
    }
  }
  const side = size + QUIET_ZONE * 2;
  return { viewBox: `0 0 ${side} ${side}`, path };
}
