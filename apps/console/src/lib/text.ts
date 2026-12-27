/** Rust's `str::trim()`: the Unicode `White_Space` property. `String.trim()` leaves U+0085 and takes U+FEFF. */
export const trim = (value: string) => value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");

/**
 * Why the admin API would refuse `typed`, or "". It trims, counts code points and takes no control
 * character; a `pattern` cannot say that, as its `.` leaves out U+2028 and U+2029 and lets a tab through.
 */
export function textError(typed: string, max: number, optional = false): string {
  const text = trim(typed);
  const length = [...text].length;
  const fits = length <= max && (optional || length > 0);
  if (fits && !/\p{Cc}/u.test(text)) return "";
  return `Use ${optional ? "at most" : "1 to"} ${max} characters, without tabs or other control characters.`;
}
