/**
 * Stateless Streamable-HTTP MCP Server (JSON-RPC 2.0, MCP-Protocol-Version: 2025-11-25)
 * with runtime JSON Schema argument validation, protocol-version checking,
 * strict JSON-RPC ID validation, and RFC 9728 OAuth challenge metadata.
 */

import { checkMcpAuth, type AuthEnv } from "./auth";
import {
  applySecurityHeaders,
  getCanonicalOrigin,
  jsonResponse,
  readBoundedBytes,
} from "./security";

export const MCP_PROTOCOL_VERSION = "2025-11-25";
const SUPPORTED_PROTOCOL_VERSIONS = new Set(["2025-11-25", "2025-06-18", "2025-03-26"]);

export interface JsonSchemaProperty {
  type?: "string" | "integer" | "number" | "boolean" | "array" | "object";
  description?: string;
  enum?: readonly (string | number | boolean)[];
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  items?: { type?: "string" | "number" | "integer" | "boolean" };
}

export interface JsonObjectSchema {
  type: "object";
  additionalProperties?: boolean;
  properties?: Record<string, JsonSchemaProperty>;
  required?: readonly string[];
}

export interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: JsonObjectSchema;
  readonly annotations?: {
    readonly readOnlyHint?: boolean;
    readonly destructiveHint?: boolean;
    readonly idempotentHint?: boolean;
  };
  readonly handler: (
    args: Record<string, unknown>,
    ctx: { origin: string },
  ) => Promise<unknown>;
}

export interface McpServerConfig {
  readonly serverName: string;
  readonly serverVersion: string;
  readonly maxBodyBytes?: number;
  readonly tools: readonly McpToolDefinition[];
}

interface JsonRpcRequest {
  jsonrpc?: unknown;
  id?: unknown;
  method?: unknown;
  params?: unknown;
}

const textDecoder = new TextDecoder();

function mcpJson(body: unknown, status = 200): Response {
  return jsonResponse(body, status, {
    "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
  });
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  status = 200,
): Response {
  return mcpJson(
    {
      jsonrpc: "2.0",
      id,
      error: { code, message },
    },
    status,
  );
}

/**
 * Runtime JSON Schema validator enforcing advertised tool schemas before execution.
 */
export function validateToolArguments(
  args: Record<string, unknown>,
  schema: JsonObjectSchema,
): string | null {
  const props = schema.properties ?? {};

  if (schema.required) {
    for (const key of schema.required) {
      if (!(key in args) || args[key] === undefined) {
        return `Missing required argument "${key}"`;
      }
    }
  }

  if (schema.additionalProperties === false) {
    for (const key of Object.keys(args)) {
      if (!(key in props)) {
        return `Unexpected argument "${key}"`;
      }
    }
  }

  for (const [key, value] of Object.entries(args)) {
    if (value === undefined) continue;
    const prop = props[key];
    if (!prop) continue;

    if (prop.type === "string") {
      if (typeof value !== "string") return `Argument "${key}" must be a string`;
      if (prop.minLength !== undefined && value.length < prop.minLength) {
        return `Argument "${key}" must have length >= ${prop.minLength}`;
      }
      if (prop.maxLength !== undefined && value.length > prop.maxLength) {
        return `Argument "${key}" must have length <= ${prop.maxLength}`;
      }
    } else if (prop.type === "boolean") {
      if (typeof value !== "boolean") return `Argument "${key}" must be a boolean`;
    } else if (prop.type === "integer") {
      if (typeof value !== "number" || !Number.isInteger(value)) {
        return `Argument "${key}" must be an integer`;
      }
      if (prop.minimum !== undefined && value < prop.minimum) {
        return `Argument "${key}" must be >= ${prop.minimum}`;
      }
      if (prop.maximum !== undefined && value > prop.maximum) {
        return `Argument "${key}" must be <= ${prop.maximum}`;
      }
    } else if (prop.type === "number") {
      if (typeof value !== "number" || !Number.isFinite(value)) {
        return `Argument "${key}" must be a finite number`;
      }
      if (prop.minimum !== undefined && value < prop.minimum) {
        return `Argument "${key}" must be >= ${prop.minimum}`;
      }
      if (prop.maximum !== undefined && value > prop.maximum) {
        return `Argument "${key}" must be <= ${prop.maximum}`;
      }
    } else if (prop.type === "array") {
      if (!Array.isArray(value)) return `Argument "${key}" must be an array`;
      if (prop.items?.type) {
        for (const item of value) {
          if (prop.items.type === "string" && typeof item !== "string") {
            return `Argument "${key}" items must be strings`;
          }
          if (prop.items.type === "integer" && (typeof item !== "number" || !Number.isInteger(item))) {
            return `Argument "${key}" items must be integers`;
          }
          if (prop.items.type === "number" && (typeof item !== "number" || !Number.isFinite(item))) {
            return `Argument "${key}" items must be numbers`;
          }
          if (prop.items.type === "boolean" && typeof item !== "boolean") {
            return `Argument "${key}" items must be booleans`;
          }
        }
      }
    } else if (prop.type === "object") {
      if (value === null || typeof value !== "object" || Array.isArray(value)) {
        return `Argument "${key}" must be an object`;
      }
    }

    if (prop.enum && !prop.enum.includes(value as string | number | boolean)) {
      return `Argument "${key}" must be one of: ${prop.enum.join(", ")}`;
    }
  }

  return null;
}

function isValidRpcId(id: unknown): id is string | number {
  return typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
}

export async function handleMcpRequest(
  request: Request,
  env: AuthEnv,
  config: McpServerConfig,
): Promise<Response> {
  const originHeader = request.headers.get("Origin");
  const canonicalOrigin = getCanonicalOrigin(request, env.APP_URL);
  if (originHeader) {
    const reqOrigin = new URL(request.url).origin;
    if (originHeader !== reqOrigin && originHeader !== canonicalOrigin) {
      return jsonResponse({ error: "Cross-origin MCP request rejected" }, 403);
    }
  }

  const authorized = await checkMcpAuth(request, env);
  if (!authorized) {
    const challenge = env.OIDC_ISSUER_URL?.trim()
      ? `Bearer realm="mcp", resource_metadata="${canonicalOrigin}/.well-known/oauth-protected-resource"`
      : 'Bearer realm="mcp"';
    return jsonResponse(
      { error: "Unauthorized: valid Bearer token required for /mcp" },
      401,
      {
        "WWW-Authenticate": challenge,
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
      },
    );
  }

  // Validate supplied MCP-Protocol-Version header (if present) per MCP 2025-11-25 transport spec
  const suppliedVersion = request.headers.get("MCP-Protocol-Version")?.trim();
  if (suppliedVersion && !SUPPORTED_PROTOCOL_VERSIONS.has(suppliedVersion)) {
    return jsonResponse(
      {
        error: `Unsupported MCP-Protocol-Version "${suppliedVersion}". Supported: ${Array.from(SUPPORTED_PROTOCOL_VERSIONS).join(", ")}`,
      },
      400,
      { "MCP-Protocol-Version": MCP_PROTOCOL_VERSION },
    );
  }

  if (request.method === "DELETE") {
    return applySecurityHeaders(
      new Response(null, {
        status: 204,
        headers: {
          "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
          "Cache-Control": "no-store",
        },
      }),
    );
  }

  if (request.method !== "POST") {
    return jsonResponse(
      { error: "Method Not Allowed: use POST for Streamable-HTTP MCP JSON-RPC" },
      405,
      {
        Allow: "POST, DELETE",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
      },
    );
  }

  const contentType = request.headers.get("Content-Type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return jsonRpcError(null, -32600, "Content-Type must be application/json", 415);
  }

  const maxBodyBytes = config.maxBodyBytes ?? 1024 * 1024;
  const bounded = await readBoundedBytes(request, maxBodyBytes);
  if (!bounded.ok) {
    return jsonRpcError(null, -32600, bounded.error, bounded.status);
  }

  let rpc: JsonRpcRequest;
  try {
    const parsed = JSON.parse(textDecoder.decode(bounded.bytes));
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonRpcError(null, -32600, "Invalid JSON-RPC request object", 400);
    }
    rpc = parsed as JsonRpcRequest;
  } catch {
    return jsonRpcError(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string" || rpc.method.trim() === "") {
    return jsonRpcError(null, -32600, "Invalid Request: expected jsonrpc 2.0 with method", 400);
  }

  const hasId = "id" in rpc && rpc.id !== undefined;
  if (hasId && !isValidRpcId(rpc.id)) {
    return jsonRpcError(null, -32600, "Invalid Request: id must be a string or finite number (not null)", 400);
  }

  const isNotificationMethod = rpc.method.startsWith("notifications/");
  if (isNotificationMethod && hasId) {
    return jsonRpcError(
      rpc.id as string | number,
      -32600,
      "Invalid Request: notification methods must not include an id",
      400,
    );
  }

  if (!hasId) {
    return applySecurityHeaders(
      new Response(null, {
        status: 202,
        headers: {
          "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
          "Cache-Control": "no-store",
        },
      }),
    );
  }

  const id = rpc.id as string | number;

  if (rpc.method === "initialize") {
    if (
      rpc.params !== undefined &&
      (rpc.params === null || typeof rpc.params !== "object" || Array.isArray(rpc.params))
    ) {
      return jsonRpcError(id, -32602, "Invalid params: expected object for initialize");
    }
    const initParams = (rpc.params ?? {}) as { protocolVersion?: unknown };
    if (
      initParams.protocolVersion !== undefined &&
      typeof initParams.protocolVersion !== "string"
    ) {
      return jsonRpcError(id, -32602, "Invalid params: protocolVersion must be a string");
    }
    return mcpJson({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: config.serverName,
          version: config.serverVersion,
        },
      },
    });
  }

  if (rpc.method === "ping") {
    return mcpJson({ jsonrpc: "2.0", id, result: {} });
  }

  if (rpc.method === "tools/list") {
    return mcpJson({
      jsonrpc: "2.0",
      id,
      result: {
        tools: config.tools.map((t) => ({
          name: t.name,
          description: t.description,
          inputSchema: t.inputSchema,
          ...(t.annotations ? { annotations: t.annotations } : {}),
        })),
      },
    });
  }

  if (rpc.method === "tools/call") {
    const params =
      rpc.params && typeof rpc.params === "object" && !Array.isArray(rpc.params)
        ? (rpc.params as { name?: unknown; arguments?: unknown })
        : null;
    if (!params || typeof params.name !== "string") {
      return jsonRpcError(id, -32602, "Invalid params: expected { name, arguments }");
    }
    const tool = config.tools.find((t) => t.name === params.name);
    if (!tool) {
      return jsonRpcError(id, -32602, `Unknown tool: ${params.name}`);
    }
    if (
      params.arguments !== undefined &&
      (params.arguments === null ||
        typeof params.arguments !== "object" ||
        Array.isArray(params.arguments))
    ) {
      return jsonRpcError(id, -32602, "Invalid params: tool arguments must be an object");
    }
    const args = (params.arguments ?? {}) as Record<string, unknown>;
    const validationError = validateToolArguments(args, tool.inputSchema);
    if (validationError) {
      return jsonRpcError(id, -32602, `Invalid tool arguments: ${validationError}`);
    }
    try {
      const output = await tool.handler(args, { origin: canonicalOrigin });
      return mcpJson({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output,
        },
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Tool execution failed";
      return mcpJson({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify({ error: msg }) }],
          isError: true,
        },
      });
    }
  }

  return jsonRpcError(id, -32601, `Method not found: ${rpc.method}`);
}
