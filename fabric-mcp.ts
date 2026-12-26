// MCP over HTTP, as much of it as a list of tools needs: one JSON-RPC request per POST and no
// session. The caller has already checked who is asking.

export interface McpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  /** Returns the result, or throws an Error whose message the agent can act on. */
  run(args: Record<string, unknown>): Promise<unknown>;
}

export interface McpServer {
  name: string;
  instructions: string;
  tools: McpTool[];
}

/** `body` is the request's text, or null when it was too long. */
export async function handleMcp(
  req: Request,
  body: string | null,
  server: McpServer,
): Promise<Response> {
  const json = (value: unknown, status = 200) =>
    new Response(JSON.stringify(value), {
      status,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      },
    });
  const fail = (code: number, message: string, status: number, id: unknown = null) =>
    json({ jsonrpc: "2.0", id, error: { code, message } }, status);

  // A page on another site can make a browser send the owner's sign-in, but not JSON.
  const origin = req.headers.get("origin");
  if (origin !== null && origin !== new URL(req.url).origin) {
    return fail(-32600, "Not from this site", 403);
  }
  if (!/^application\/json\b/i.test(req.headers.get("content-type") ?? "")) {
    return fail(-32600, "Send application/json", 415);
  }
  if (body === null) return fail(-32600, "Too long", 413);

  let message: Record<string, unknown> | null;
  try {
    message = JSON.parse(body);
  } catch {
    return fail(-32700, "Invalid JSON", 400);
  }
  if (typeof message?.method !== "string") {
    return fail(-32600, "Send one JSON-RPC request", 400);
  }
  const { id, method } = message;
  // A notification has no id and gets no answer.
  if (id === undefined) return new Response(null, { status: 202 });

  const reply = (result: unknown) => json({ jsonrpc: "2.0", id, result });
  if (method === "initialize") {
    return reply({
      protocolVersion: "2025-06-18",
      capabilities: { tools: {} },
      serverInfo: { name: server.name, version: "1.0.0" },
      instructions: server.instructions,
    });
  }
  if (method === "ping") return reply({});
  if (method === "tools/list") {
    return reply({ tools: server.tools.map(({ run: _run, ...tool }) => tool) });
  }
  if (method !== "tools/call") return fail(-32601, "Unknown method", 200, id);

  const params = (message.params ?? {}) as { name?: unknown; arguments?: Record<string, unknown> };
  const tool = server.tools.find((t) => t.name === params.name);
  if (!tool) return fail(-32602, "Unknown tool", 200, id);
  try {
    const result = await tool.run(params.arguments ?? {});
    return reply({ content: [{ type: "text", text: JSON.stringify(result, null, 2) }] });
  } catch (error) {
    const text = error instanceof Error ? error.message : "Failed";
    return reply({ isError: true, content: [{ type: "text", text }] });
  }
}
