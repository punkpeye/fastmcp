# Read a test plan after the stdio server exits

A tool can finish as soon as it saves a request. Here `queue_plan` returns a `resource_link`. A later client passes its URI to `readResource`, even if the original client and server have both exited.

The example splits test suites between two CI runners to minimize the slower runner's time. The five test suites here are quick to plan inline. Use this pattern when the calculation can outlive the connection or someone needs to review the request before running it.

## Try it

Use a private checkout with the repository dependencies installed (`pnpm install` at the root) and Node 24.20 or newer on the 24.x line. From the repository root, generate a local SQLite worker once and review `plan.ts` and `first-job/job.json`.

```sh
cd src/examples/queued-report
npx --ignore-scripts --yes @primitivesystemsdev/first-worker@0.3.0 --init --from './plan.ts#plan'
```

Each client command launches a fresh FastMCP process over stdio and closes it. Save the URI printed by the first command if you want to switch terminals.

```sh
uri=$(node --import tsx client.ts request)
echo "$uri"
node --import tsx client.ts read "$uri"
node first-job/worker.mjs work-next --id "${uri##*/}"
node --import tsx client.ts read "$uri"
```

The first read returns `{"status":"pending"}`. Only `work-next` runs the calculation. The second read returns this plan for `[8, 7, 6, 5, 4]` seconds. The numbers in each runner's list are zero-based suite indices.

```json
{
  "plan": {
    "runners": [
      [0, 1],
      [2, 3, 4]
    ],
    "seconds": 15
  },
  "status": "succeeded"
}
```

- If you lose the URI, request the same durations in the same order. You get the same link and a completed request stays complete. Reading a link never queues work.
- If the worker stops before saving the result, rerun the worker command. A calculation can run more than once, so keep it free of side effects.
- `unavailable` means the server couldn't confirm the saved state or read the result. Check the URI and the local `first-job/` directory.

Use one trusted user and synthetic durations only. Supply 2–22 durations, each an integer between 1 and 3600 seconds. The search tries up to 2²¹ splits. Inputs and results stay in `first-job/requests.sqlite`. Anyone with access to this checkout can read them. Keep the function and dependencies unchanged while work is pending.
