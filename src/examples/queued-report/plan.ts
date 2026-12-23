import { z } from "zod";

export const durations = z
  .array(z.number().int().min(1).max(3600))
  .min(2)
  .max(22);

// Place each test suite on one of two identical runners. Minimize the
// slower runner's time, keeping the first suite on runner 0 to break symmetry.
export function plan(input: unknown) {
  const seconds = durations.parse(input);
  const total = seconds.reduce((sum, time) => sum + time, 0);
  let best = total;
  let bestMask = 1;
  for (let mask = 1; mask < 1 << seconds.length; mask += 2) {
    let first = 0;
    for (let i = 0; i < seconds.length; i++) {
      if (mask & (1 << i)) first += seconds[i];
    }
    const finish = Math.max(first, total - first);
    if (finish < best) {
      best = finish;
      bestMask = mask;
      if (best === Math.ceil(total / 2)) break;
    }
  }
  const runners: number[][] = [[], []];
  seconds.forEach((_, i) => runners[bestMask & (1 << i) ? 0 : 1].push(i));
  return { runners, seconds: best };
}
