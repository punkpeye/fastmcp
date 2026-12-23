import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";

const client = new Client({ name: "test-planner-client", version: "1.0.0" });
const transport = new StdioClientTransport({
  args: ["--import", "tsx", "server.ts"],
  command: process.execPath,
  cwd: import.meta.dirname,
});

const [action, uri] = process.argv.slice(2);
try {
  await client.connect(transport);
  if (action === "request") {
    const result = await client.callTool({
      arguments: { seconds: [8, 7, 6, 5, 4] },
      name: "queue_plan",
    });
    const [link] = CallToolResultSchema.parse(result).content;
    if (link?.type !== "resource_link") throw new Error("No plan URI returned");
    console.log(link.uri);
  } else if (action === "read" && uri) {
    const { contents } = await client.readResource({ uri });
    const [report] = contents;
    if (!report || !("text" in report))
      throw new Error("Expected a text resource");
    console.log(report.text);
  } else {
    throw new Error("Use request or read <uri>");
  }
} finally {
  await client.close();
}
