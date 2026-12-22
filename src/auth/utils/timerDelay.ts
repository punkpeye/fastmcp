/**
 * The longest delay a Node.js timer accepts. Node fires a longer one,
 * `Infinity` included, after 1 ms instead.
 */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

/**
 * A configured interval, or `fallback` when Node would not honour it. A value
 * below 1 ms, above `MAX_TIMER_DELAY_MS` or `NaN` is clamped by Node to 1 ms,
 * which turns a periodic cleanup into a tight loop instead of a long wait.
 */
export function usableTimerDelay(
  value: number | undefined,
  fallback: number,
): number {
  return value && value >= 1 && value <= MAX_TIMER_DELAY_MS ? value : fallback;
}
