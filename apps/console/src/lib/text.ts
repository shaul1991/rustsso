import type { MessageKey } from "./i18n";

/** Rust's `str::trim()`: the Unicode `White_Space` property. `String.trim()` leaves U+0085 and takes U+FEFF. */
export const trim = (value: string) => value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");

/**
 * Why the admin API would refuse `typed` (a message about `{max}`), or null. It trims, counts code points and takes no control
 * character; a `pattern` cannot say that, as its `.` leaves out U+2028 and U+2029 and lets a tab through.
 */
export function textError(typed: string, max: number, optional = false): MessageKey | null {
  const text = trim(typed);
  const length = [...text].length;
  const fits = length <= max && (optional || length > 0);
  if (fits && !/\p{Cc}/u.test(text)) return null;
  return optional ? "common.text_optional" : "common.text_required";
}
