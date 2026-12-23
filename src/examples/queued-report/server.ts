import { execFile } from "node:child_process";
import { hash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { z } from "zod";

import { FastMCP, UserError } from "../../FastMCP.js";
import { durations } from "./plan.js";

// The optional setup step creates the client and worker beside this example.
const { readJobStatus, requestJob } = await import(
  new URL("./first-job/client.mjs", import.meta.url).href
);
const worker = fileURLToPath(
  new URL("./first-job/worker.mjs", import.meta.url),
);
const server = new FastMCP({ name: "Test planner", version: "1.0.0" });
const resource = { mimeType: "application/json", name: "Test plan" };

server.addTool({
  annotations: {
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
    readOnlyHint: false,
  },
  description:
    "Queue a local two-runner plan for the supplied test durations in seconds. Save the returned URI to read it later.",
  execute: async ({ seconds }) => {
    // A retry with the same ordered durations returns the same URI.
    const input = Buffer.from(JSON.stringify(seconds));
    const id = hash("sha256", input);
    const saved = await requestJob(id, input);
    if (!saved.ok) {
      throw new UserError(
        "Could not confirm the request. Retry with the same durations in the same order.",
      );
    }
    return {
      ...resource,
      type: "resource_link" as const,
      uri: `ci-plan://runs/${id}`,
    };
  },
  name: "queue_plan",
  parameters: z.object({ seconds: durations }),
});

server.addResourceTemplate({
  ...resource,
  arguments: [{ name: "id", required: true }],
  async load({ id }) {
    const unavailable = { text: '{"status":"unavailable"}' };
    if (!/^[a-f0-9]{64}$/.test(id)) return unavailable;
    const status = await readJobStatus(id);
    if (!status.ok) return unavailable;
    if (status.receipt.status === "pending")
      return { text: '{"status":"pending"}' };
    try {
      const { stdout } = await promisify(execFile)(
        process.execPath,
        [worker, "result", id],
        {
          env: {},
          timeout: 5000,
        },
      );
      return {
        text: JSON.stringify({ plan: JSON.parse(stdout), status: "succeeded" }),
      };
    } catch {
      return unavailable;
    }
  },
  uriTemplate: "ci-plan://runs/{id}",
});

await server.start({ transportType: "stdio" });
