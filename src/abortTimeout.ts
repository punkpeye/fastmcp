/**
 * The longest delay a Node.js timer accepts. Node fires a longer one after
 * 1 ms, and AbortSignal.timeout throws for Infinity.
 */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

/**
 * Normalize a delay for AbortSignal.timeout(), which rejects non-integer,
 * negative, and NaN values with a RangeError.
 *
 * Fractional delays are floored, negative delays become an immediate timeout
 * (0 ms), and NaN uses fallback. Infinity and other delays above the largest
 * timer delay are capped at that maximum.
 */
export function normalizeAbortTimeoutMs(
  value: number,
  fallback: number,
): number {
  if (Number.isNaN(value)) {
    return fallback;
  }

  if (value < 0) {
    return 0;
  }

  return Math.min(Math.floor(value), MAX_TIMER_DELAY_MS);
}
