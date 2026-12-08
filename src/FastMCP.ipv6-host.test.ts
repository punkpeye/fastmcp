import { createServer } from "node:net";
import { expect, test } from "vitest";

import { FastMCP } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const hasIpv6Loopback = (): Promise<boolean> =>
  new Promise((resolve) => {
    const server = createServer();
    server.once("error", () => resolve(false));
    server.listen(0, "::1", () => server.close(() => resolve(true)));
  });

test("serves health, custom routes and OAuth metadata on an IPv6 host", async (context) => {
  if (!(await hasIpv6Loopback())) {
    context.skip("this host has no IPv6 loopback");
  }

  const port = await getTestPort();
  const server = new FastMCP({
    name: "Test",
    oauth: {
      authorizationServer: {
        authorizationEndpoint: "https://auth.example.com/authorize",
        issuer: "https://auth.example.com",
        responseTypesSupported: ["code"],
        tokenEndpoint: "https://auth.example.com/token",
      },
      enabled: true,
    },
    version: "1.0.0",
  });

  server.getApp().get("/hello", (c) => c.json({ message: "hi" }));

  await server.start({
    httpStream: { host: "::1", port },
    transportType: "httpStream",
  });

  try {
    const health = await fetch(`http://[::1]:${port}/health`);
    expect(health.status).toBe(200);
    expect(await health.text()).toBe("✓ Ok");

    const route = await fetch(`http://[::1]:${port}/hello`);
    expect(route.status).toBe(200);
    expect(await route.json()).toEqual({ message: "hi" });

    const metadata = await fetch(
      `http://[::1]:${port}/.well-known/oauth-authorization-server`,
    );
    expect(metadata.status).toBe(200);
    expect(await metadata.json()).toMatchObject({
      issuer: "https://auth.example.com",
    });
  } finally {
    await server.stop();
  }
});
