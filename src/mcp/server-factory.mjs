import http from 'node:http';
import { randomUUID } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      if (chunks.length === 0) return resolve(undefined);
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve(undefined);
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

export function jsonToolResult(payload, isError = false) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    isError,
  };
}

/**
 * Start a Node HTTP server exposing an MCP Streamable HTTP endpoint at `/mcp`
 * and a health probe at `/health`. Supports both stateful (`mcp-session-id`)
 * and stateless MCP clients seamlessly.
 */
export function startMcpHttpServer({ port, name, version = '0.1.0', registerTools }) {
  const sessions = new Map();

  function buildServer() {
    const server = new McpServer({ name, version });
    registerTools(server);
    return server;
  }

  const httpServer = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);

      if (req.method === 'GET' && url.pathname === '/health') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, server: name, port }));
        return;
      }

      if (url.pathname !== '/mcp') {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Not found. MCP endpoint is /mcp' }));
        return;
      }

      const sessionIdHeader = req.headers['mcp-session-id'];
      const sessionId = Array.isArray(sessionIdHeader) ? sessionIdHeader[0] : sessionIdHeader;

      if (req.method === 'POST') {
        let parsedBody;
        try {
          parsedBody = await readJsonBody(req);
        } catch {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON body' }));
          return;
        }

        if (sessionId && sessions.has(sessionId)) {
          const entry = sessions.get(sessionId);
          await entry.transport.handleRequest(req, res, parsedBody);
          return;
        }

        if (!sessionId && isInitializeRequest(parsedBody)) {
          const transport = new StreamableHTTPServerTransport({
            sessionIdGenerator: () => randomUUID(),
            onsessioninitialized: (sid) => {
              sessions.set(sid, { server, transport });
            },
          });
          const server = buildServer();
          transport.onclose = () => {
            if (transport.sessionId) sessions.delete(transport.sessionId);
          };
          await server.connect(transport);
          await transport.handleRequest(req, res, parsedBody);
          return;
        }

        if (!sessionId) {
          // Stateless fallback for clients that do not track mcp-session-id
          const transport = new StreamableHTTPServerTransport({
            sessionIdGenerator: undefined,
            enableJsonResponse: true,
          });
          const server = buildServer();
          res.on('close', () => {
            transport.close().catch(() => {});
            server.close().catch(() => {});
          });
          await server.connect(transport);
          await transport.handleRequest(req, res, parsedBody);
          return;
        }

        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            error: { code: -32001, message: 'Unknown MCP session ID' },
            id: null,
          })
        );
        return;
      }

      if (req.method === 'GET' || req.method === 'DELETE') {
        if (!sessionId || !sessions.has(sessionId)) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid or missing mcp-session-id header' }));
          return;
        }
        const entry = sessions.get(sessionId);
        await entry.transport.handleRequest(req, res);
        return;
      }

      res.writeHead(405, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Method not allowed' }));
    } catch (err) {
      console.error(`[${name}] HTTP error:`, err);
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: err?.message ?? 'Internal server error' }));
      }
    }
  });

  return new Promise((resolve) => {
    httpServer.listen(port, '127.0.0.1', () => {
      console.log(`[MCP] ${name} listening on http://127.0.0.1:${port}/mcp`);
      resolve(httpServer);
    });
  });
}
