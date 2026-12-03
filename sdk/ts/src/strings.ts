/**
 * Strips all trailing occurrences of `ch` from `value` in linear time without
 * regular-expression backtracking.
 */
export function stripTrailingChar(value: string, ch: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === ch) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}
