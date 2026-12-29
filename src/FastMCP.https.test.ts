import https from "https";
import path from "path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { z } from "zod";

import { FastMCP } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

describe("HTTPS support", () => {
  let server: FastMCP;
  let port: number;

  beforeEach(async () => {
    port = await getTestPort();
    server = new FastMCP({
      name: "HTTPS Test Server",
      version: "1.0.0",
    });

    server.getApp().get("/where", (c) => c.text(c.req.url));

    server.addTool({
      description: "Test tool",
      execute: async ({ message }) => {
        return `Received: ${message}`;
      },
      name: "test",
      parameters: z.object({
        message: z.string(),
      }),
    });
  });

  afterEach(async () => {
    await server.stop();
  });

  test("starts server with HTTPS when SSL options provided", async () => {
    const certPath = path.join(
      process.cwd(),
      "src/fixtures/certs/server-cert.pem",
    );
    const keyPath = path.join(
      process.cwd(),
      "src/fixtures/certs/server-key.pem",
    );

    await server.start({
      httpStream: {
        port,
        sslCert: certPath,
        sslKey: keyPath,
      },
      transportType: "httpStream",
    });

    const get = (path: string) =>
      new Promise<{ statusCode?: number; text: string }>((resolve, reject) => {
        https
          .get(
            {
              hostname: "localhost",
              path,
              port,
              rejectUnauthorized: false, // Accept self-signed cert
            },
            (res) => {
              let data = "";
              res.on("data", (chunk) => {
                data += chunk;
              });
              res.on("end", () => {
                resolve({ statusCode: res.statusCode, text: data });
              });
              res.on("error", reject);
            },
          )
          .on("error", reject);
      });

    // Test that the server responds to HTTPS requests
    const response = await get("/ping");
    expect(response.statusCode).toBe(200);
    expect(response.text).toBe("pong");

    // Custom routes see the scheme the client used
    expect((await get("/where")).text).toBe(`https://localhost:${port}/where`);
  });

  test("starts server with HTTP when no SSL options provided", async () => {
    await server.start({
      httpStream: {
        port,
      },
      transportType: "httpStream",
    });

    // Test that the server responds to HTTP requests
    const response = await fetch(`http://localhost:${port}/ping`);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("pong");
  });
});
