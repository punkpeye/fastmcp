import { describe, expect, it } from "vitest";

import { FastMCP, ServerState } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const listening = async (port: number): Promise<boolean> => {
  try {
    await fetch(`http://localhost:${port}/mcp`, { method: "DELETE" });
    return true;
  } catch {
    return false;
  }
};

const make = () => {
  const s = new FastMCP({ name: "t", version: "1.0.0" });
  s.addTool({ execute: async () => "x", name: "x" });
  return s;
};

describe("httpStream start/stop lifecycle races", () => {
  it("rejects a second start() issued while the first is still starting", async () => {
    const a = await getTestPort();
    const b = await getTestPort();
    const server = make();
    const first = server.start({
      httpStream: { port: a },
      transportType: "httpStream",
    });
    const second = server.start({
      httpStream: { port: b },
      transportType: "httpStream",
    });
    const results = await Promise.allSettled([first, second]);
    try {
      expect(results[0].status).toBe("fulfilled");
      expect(results[1].status).toBe("rejected");
      expect(await listening(b)).toBe(false);
    } finally {
      await server.stop();
    }
    expect(await listening(a)).toBe(false);
  });

  it("stop() issued while start() is in flight leaves nothing listening", async () => {
    const port = await getTestPort();
    const server = make();
    const starting = server.start({
      httpStream: { port },
      transportType: "httpStream",
    });
    const stopping = server.stop();
    await Promise.allSettled([starting, stopping]);
    try {
      expect(await listening(port)).toBe(false);
      expect(server.serverState).toBe(ServerState.Stopped);
    } finally {
      await server.stop();
    }
  });

  it("concurrent stop() calls close the listener once", async () => {
    const port = await getTestPort();
    const server = make();
    await server.start({ httpStream: { port }, transportType: "httpStream" });
    const results = await Promise.allSettled([server.stop(), server.stop()]);
    expect(results.map((r) => r.status)).toEqual(["fulfilled", "fulfilled"]);
    expect(await listening(port)).toBe(false);
  });

  it("a failed start() does not block the next start()", async () => {
    const port = await getTestPort();
    const blocker = make();
    await blocker.start({
      httpStream: { port },
      transportType: "httpStream",
    });
    const server = make();
    try {
      const other = await getTestPort();
      const [failed, ok] = await Promise.allSettled([
        server.start({ httpStream: { port }, transportType: "httpStream" }),
        server.start({
          httpStream: { port: other },
          transportType: "httpStream",
        }),
      ]);
      expect(failed.status).toBe("rejected");
      expect(ok.status).toBe("fulfilled");
      expect(await listening(other)).toBe(true);
    } finally {
      await server.stop();
      await blocker.stop();
    }
  });

  it("start(), stop(), start() issued back to back ends up running", async () => {
    const port = await getTestPort();
    const server = make();
    const calls = [
      server.start({ httpStream: { port }, transportType: "httpStream" }),
      server.stop(),
      server.start({ httpStream: { port }, transportType: "httpStream" }),
    ];
    try {
      const results = await Promise.allSettled(calls);
      expect(results.map((r) => r.status)).toEqual([
        "fulfilled",
        "fulfilled",
        "fulfilled",
      ]);
      expect(await listening(port)).toBe(true);
      expect(server.serverState).toBe(ServerState.Running);
    } finally {
      await server.stop();
    }
    expect(await listening(port)).toBe(false);
    expect(server.serverState).toBe(ServerState.Stopped);
  });
});
