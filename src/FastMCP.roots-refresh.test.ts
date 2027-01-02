import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  ListRootsRequestSchema,
  type Root,
} from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";

import { FastMCP, type FastMCPSession } from "./FastMCP.js";

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const connectRootsClient = async (
  listRoots: () => { roots: Root[] } | Promise<{ roots: Root[] }>,
) => {
  const server = new FastMCP({ name: "Test", version: "1.0.0" });
  const client = new Client(
    { name: "test-client", version: "1.0.0" },
    { capabilities: { roots: { listChanged: true } } },
  );
  client.setRequestHandler(ListRootsRequestSchema, listRoots);

  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const [session] = await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  return { client, server, session };
};

describe("roots refresh order", () => {
  it("keeps the latest roots when list_changed replies arrive out of order", async () => {
    let roots: Root[] = [{ name: "A", uri: "file:///a" }];
    let calls = 0;
    const { client, server, session } = await connectRootsClient(async () => {
      calls += 1;
      const snapshot = roots.map((root) => ({ ...root }));
      // The first change notification is answered after the second one.
      if (calls === 2) {
        await delay(150);
      }
      return { roots: snapshot };
    });

    try {
      expect(session.roots).toEqual([{ name: "A", uri: "file:///a" }]);

      roots = [{ name: "B", uri: "file:///b" }];
      const first = client.sendRootsListChanged();
      await delay(20);
      roots = [{ name: "C", uri: "file:///c" }];
      const second = client.sendRootsListChanged();
      await Promise.all([first, second]);
      await delay(250);

      expect(session.roots).toEqual([{ name: "C", uri: "file:///c" }]);
    } finally {
      await client.close();
      await session.close();
      await server.stop();
    }
  });

  it("does not let a slow initial roots/list overwrite a later list_changed", async () => {
    let roots: Root[] = [{ name: "A", uri: "file:///a" }];
    let calls = 0;
    const firstStarted = Promise.withResolvers<void>();
    const server = new FastMCP({ name: "Test", version: "1.0.0" });
    const client = new Client(
      { name: "test-client", version: "1.0.0" },
      { capabilities: { roots: { listChanged: true } } },
    );
    client.setRequestHandler(ListRootsRequestSchema, async () => {
      calls += 1;
      const snapshot = roots.map((root) => ({ ...root }));
      if (calls === 1) {
        firstStarted.resolve();
        await delay(200);
      }
      return { roots: snapshot };
    });

    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const connecting = Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    let session: FastMCPSession | undefined;
    try {
      await firstStarted.promise;
      roots = [{ name: "B", uri: "file:///b" }];
      await client.sendRootsListChanged();
      [session] = await connecting;
      await delay(300);

      expect(session.roots).toEqual([{ name: "B", uri: "file:///b" }]);
    } finally {
      await client.close();
      await session?.close();
      await server.stop();
    }
  });
});
