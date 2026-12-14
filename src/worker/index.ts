/**
 * Takos Links — Pure Web-Standard Edge Worker entrypoint.
 */

import {
  getCanonicalOrigin,
  jsonResponse,
  safeDecodePathParam,
  withSecurityHeaders,
} from "@takos-inc/edge-kit/http";
import { createMcpHandler, toolJson, type McpToolDefinition } from "@takos-inc/edge-kit/mcp";
import {
  exportBookmarksAsNetscapeHtml,
  normalizeStatus,
  parseNetscapeHtmlBookmarks,
  validateHttpUrl,
  type BookmarkStatus,
  type ImportedBookmarkItem,
  type ImportedShortLinkItem,
} from "../shared/url";
import {
  authorizeMcpRequest,
  checkAppAuth,
  handleAuthRoute,
  handleProtectedResourceMetadata,
} from "./auth";
import {
  createShortLink,
  deleteBookmark,
  deleteShortLink,
  exportAllRecords,
  getBookmarkById,
  getShortLink,
  importBookmarksBatch,
  listBookmarks,
  listShortLinks,
  listTags,
  recordShortLinkClick,
  saveBookmark,
  searchBookmarks,
} from "./db";
import { readBoundedJsonObject, verifySameOriginCsrf } from "./security";
import type { ExecutionContextLike, LinksEnv } from "./types";

const APP_VERSION = "0.2.0";

const SPA_SHELL_HTML = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Takos Links — Bookmarks &amp; Branded Short URLs</title>
    <link rel="icon" type="image/svg+xml" href="/icon.svg" />
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <div id="app" class="app-root"></div>
    <script type="module" src="/app.js"></script>
  </body>
</html>
`;

function buildMcpTools(env: LinksEnv): McpToolDefinition[] {
  return [
    {
      name: "save_bookmark",
      description:
        "Save a bookmark (http:// or https:// URL only) with title, notes, tags, read/archived status, and optional branded short_slug.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          url: { type: "string", minLength: 1, description: "Target http:// or https:// URL." },
          title: { type: "string", description: "Bookmark title (derived from URL if omitted)." },
          notes: { type: "string", description: "Optional notes or summary." },
          tags: { type: "array", items: { type: "string" }, description: "Optional tags." },
          status: {
            type: "string",
            enum: ["unread", "read", "archived"],
            description: "Read-later status (default unread).",
          },
          short_slug: {
            type: "string",
            description:
              "Optional branded short URL slug to create atomically alongside the bookmark.",
          },
        },
        required: ["url"],
      },
      handler: async (args, { origin }) => {
        const res = await saveBookmark(env.DB, {
          url: args.url as string,
          title: args.title as string | undefined,
          notes: args.notes as string | undefined,
          tags: args.tags as string[] | undefined,
          status: args.status ? normalizeStatus(args.status) : undefined,
          short_slug: args.short_slug as string | undefined,
        });
        return toolJson({
          bookmark: res.bookmark,
          short_link: res.short_link
            ? { ...res.short_link, short_url: `${origin}/s/${res.short_link.slug}` }
            : null,
        });
      },
    },
    {
      name: "search_bookmarks",
      description: "Full-text SQLite FTS5 search over bookmarks by title, URL, notes, and tags.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          query: { type: "string", description: "Search query text." },
          tag: { type: "string", description: "Optional tag filter." },
          status: {
            type: "string",
            enum: ["unread", "read", "archived"],
            description: "Optional status filter.",
          },
          limit: { type: "integer", minimum: 1, maximum: 90, description: "Max results." },
          offset: { type: "integer", minimum: 0, description: "Pagination offset." },
        },
        required: ["query"],
      },
      handler: async (args) => {
        return toolJson(
          await searchBookmarks(env.DB, {
            query: args.query as string,
            tag: args.tag as string | undefined,
            status: args.status as BookmarkStatus | undefined,
            limit: args.limit as number | undefined,
            offset: args.offset as number | undefined,
          }),
        );
      },
    },
    {
      name: "list_bookmarks",
      description: "List saved bookmarks with pagination and optional tag or status filter.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          tag: { type: "string", description: "Optional tag filter." },
          status: {
            type: "string",
            enum: ["unread", "read", "archived"],
            description: "Optional status filter.",
          },
          limit: { type: "integer", minimum: 1, maximum: 90 },
          offset: { type: "integer", minimum: 0 },
        },
      },
      handler: async (args) => {
        return toolJson(
          await listBookmarks(env.DB, {
            tag: args.tag as string | undefined,
            status: args.status as BookmarkStatus | undefined,
            limit: args.limit as number | undefined,
            offset: args.offset as number | undefined,
          }),
        );
      },
    },
    {
      name: "create_short_link",
      description:
        "Create a branded short URL (/s/:slug) pointing to an http:// or https:// target URL.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          target_url: {
            type: "string",
            minLength: 1,
            description: "Destination http:// or https:// URL.",
          },
          slug: { type: "string", description: "Optional custom slug (auto-generated if omitted)." },
          title: { type: "string", description: "Optional label/title." },
          bookmark_id: { type: "string", description: "Optional associated bookmark ID." },
        },
        required: ["target_url"],
      },
      handler: async (args, { origin }) => {
        const link = await createShortLink(env.DB, {
          target_url: args.target_url as string,
          slug: args.slug as string | undefined,
          title: args.title as string | undefined,
          bookmark_id: args.bookmark_id as string | undefined,
        });
        return toolJson({ ...link, short_url: `${origin}/s/${link.slug}` });
      },
    },
    {
      name: "get_link_stats",
      description: "Get click count, last_clicked_at, and target metadata for a branded short link.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          slug: { type: "string", minLength: 1, description: "Short link slug." },
        },
        required: ["slug"],
      },
      handler: async (args, { origin }) => {
        const slug = args.slug as string;
        const link = await getShortLink(env.DB, slug);
        if (!link) throw new Error(`Short link not found: ${slug}`);
        return toolJson({ ...link, short_url: `${origin}/s/${link.slug}` });
      },
    },
    {
      name: "delete_bookmark",
      description: "Permanently delete a bookmark by ID.",
      annotations: { destructiveHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          id: { type: "string", minLength: 1, description: "Bookmark ID." },
        },
        required: ["id"],
      },
      handler: async (args) => {
        const id = args.id as string;
        const deleted = await deleteBookmark(env.DB, id);
        if (!deleted) throw new Error(`Bookmark not found: ${id}`);
        return toolJson({ deleted: true, id: deleted.id });
      },
    },
  ];
}

export async function handleFetch(
  request: Request,
  env: LinksEnv,
  _ctx?: ExecutionContextLike,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/healthz" && request.method === "GET") {
    return jsonResponse({ ok: true, service: "takos-links", version: APP_VERSION });
  }

  const prm = handleProtectedResourceMetadata(request, url, env);
  if (prm) return prm;

  // Public branded short URL redirect (/s/:slug)
  const shortMatch = /^\/s\/([^/]+)$/u.exec(path);
  if (shortMatch && (request.method === "GET" || request.method === "HEAD")) {
    const decoded = safeDecodePathParam(shortMatch[1]!);
    if (!decoded.ok) return jsonResponse({ error: "Malformed slug encoding" }, 400);
    const slug = decoded.value;
    const link =
      request.method === "GET"
        ? await recordShortLinkClick(env.DB, slug)
        : await getShortLink(env.DB, slug);
    if (!link) {
      return jsonResponse({ error: "Short link not found" }, 404);
    }
    const safeTarget = validateHttpUrl(link.target_url);
    if (!safeTarget) {
      return jsonResponse({ error: "Stored redirect target rejected by security policy" }, 400);
    }
    return withSecurityHeaders(
      new Response(null, {
        status: 302,
        headers: {
          Location: safeTarget,
          "Cache-Control": "no-store",
        },
      }),
    );
  }

  // Streamable-HTTP MCP endpoint (2025-11-25 via @takos-inc/edge-kit/mcp)
  if (path === "/mcp") {
    const handleMcp = createMcpHandler({
      serverInfo: { name: "takos-links", version: APP_VERSION },
      ...(env.APP_URL ? { canonicalAppUrl: env.APP_URL } : {}),
      validationErrorMode: "tool-error",
      authorize: (req) => authorizeMcpRequest(req, env),
      tools: buildMcpTools(env),
    });
    return handleMcp(request);
  }

  // Auth routes
  if (path.startsWith("/api/auth/")) {
    const authRes = await handleAuthRoute(request, url, env);
    if (authRes) return authRes;
    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Protected REST API routes
  if (path.startsWith("/api/")) {
    const auth = await checkAppAuth(request, env);
    if (!auth.authenticated) {
      return jsonResponse({ error: "Unauthorized", authMode: auth.authMode }, 401);
    }

    const isMutation =
      request.method === "POST" ||
      request.method === "PUT" ||
      request.method === "PATCH" ||
      request.method === "DELETE";
    if (isMutation && auth.viaCookie && !verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin mutation rejected" }, 403);
    }

    const origin = getCanonicalOrigin(request, env.APP_URL);

    if (path === "/api/tags" && request.method === "GET") {
      return jsonResponse({ tags: await listTags(env.DB) });
    }

    if (path === "/api/bookmarks" && request.method === "GET") {
      const q = url.searchParams.get("q")?.trim() ?? "";
      const tag = url.searchParams.get("tag")?.trim() || undefined;
      const statusRaw = url.searchParams.get("status")?.trim();
      const status: BookmarkStatus | undefined =
        statusRaw === "unread" || statusRaw === "read" || statusRaw === "archived"
          ? statusRaw
          : undefined;
      const limit = url.searchParams.get("limit")
        ? Number(url.searchParams.get("limit"))
        : undefined;
      const offset = url.searchParams.get("offset")
        ? Number(url.searchParams.get("offset"))
        : undefined;

      if (q) {
        return jsonResponse(await searchBookmarks(env.DB, { query: q, tag, status, limit, offset }));
      }
      return jsonResponse(await listBookmarks(env.DB, { tag, status, limit, offset }));
    }

    if (path === "/api/bookmarks" && request.method === "POST") {
      const parsed = await readBoundedJsonObject<{
        url?: unknown;
        title?: unknown;
        notes?: unknown;
        tags?: unknown;
        status?: unknown;
        short_slug?: unknown;
      }>(request);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
      try {
        const result = await saveBookmark(env.DB, {
          url: typeof parsed.data.url === "string" ? parsed.data.url : "",
          title: typeof parsed.data.title === "string" ? parsed.data.title : undefined,
          notes: typeof parsed.data.notes === "string" ? parsed.data.notes : undefined,
          tags: Array.isArray(parsed.data.tags)
            ? parsed.data.tags.filter((t): t is string => typeof t === "string")
            : undefined,
          status:
            typeof parsed.data.status === "string" ? normalizeStatus(parsed.data.status) : undefined,
          short_slug:
            typeof parsed.data.short_slug === "string" ? parsed.data.short_slug : undefined,
        });
        return jsonResponse(
          {
            bookmark: result.bookmark,
            short_link: result.short_link
              ? { ...result.short_link, short_url: `${origin}/s/${result.short_link.slug}` }
              : null,
          },
          201,
        );
      } catch (err) {
        return jsonResponse(
          { error: err instanceof Error ? err.message : "Failed to save bookmark" },
          400,
        );
      }
    }

    const bmMatch = /^\/api\/bookmarks\/([^/]+)$/u.exec(path);
    if (bmMatch) {
      const decoded = safeDecodePathParam(bmMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: "Malformed bookmark ID" }, 400);
      const id = decoded.value;

      if (request.method === "GET") {
        const bm = await getBookmarkById(env.DB, id);
        if (!bm) return jsonResponse({ error: "Bookmark not found" }, 404);
        return jsonResponse({ bookmark: bm });
      }

      if (request.method === "PUT" || request.method === "PATCH") {
        const existing = await getBookmarkById(env.DB, id);
        if (!existing) return jsonResponse({ error: "Bookmark not found" }, 404);
        const parsed = await readBoundedJsonObject<{
          url?: unknown;
          title?: unknown;
          notes?: unknown;
          tags?: unknown;
          status?: unknown;
        }>(request);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        try {
          const result = await saveBookmark(env.DB, {
            id: existing.id,
            url: typeof parsed.data.url === "string" ? parsed.data.url : existing.url,
            title: typeof parsed.data.title === "string" ? parsed.data.title : existing.title,
            notes: typeof parsed.data.notes === "string" ? parsed.data.notes : existing.notes,
            tags: Array.isArray(parsed.data.tags)
              ? parsed.data.tags.filter((t): t is string => typeof t === "string")
              : existing.tags,
            status:
              typeof parsed.data.status === "string"
                ? normalizeStatus(parsed.data.status)
                : existing.status,
          });
          return jsonResponse({ bookmark: result.bookmark });
        } catch (err) {
          return jsonResponse(
            { error: err instanceof Error ? err.message : "Failed to update bookmark" },
            400,
          );
        }
      }

      if (request.method === "DELETE") {
        const deleted = await deleteBookmark(env.DB, id);
        if (!deleted) return jsonResponse({ error: "Bookmark not found" }, 404);
        return jsonResponse({ deleted: true, id: deleted.id });
      }
    }

    if (path === "/api/short-links" && request.method === "GET") {
      const limit = url.searchParams.get("limit")
        ? Number(url.searchParams.get("limit"))
        : undefined;
      const offset = url.searchParams.get("offset")
        ? Number(url.searchParams.get("offset"))
        : undefined;
      const listed = await listShortLinks(env.DB, { limit, offset });
      return jsonResponse({
        ...listed,
        short_links: listed.short_links.map((s) => ({ ...s, short_url: `${origin}/s/${s.slug}` })),
      });
    }

    if (path === "/api/short-links" && request.method === "POST") {
      const parsed = await readBoundedJsonObject<{
        target_url?: unknown;
        slug?: unknown;
        title?: unknown;
        bookmark_id?: unknown;
      }>(request);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
      try {
        const link = await createShortLink(env.DB, {
          target_url: typeof parsed.data.target_url === "string" ? parsed.data.target_url : "",
          slug: typeof parsed.data.slug === "string" ? parsed.data.slug : undefined,
          title: typeof parsed.data.title === "string" ? parsed.data.title : undefined,
          bookmark_id:
            typeof parsed.data.bookmark_id === "string" ? parsed.data.bookmark_id : undefined,
        });
        return jsonResponse({ short_link: { ...link, short_url: `${origin}/s/${link.slug}` } }, 201);
      } catch (err) {
        return jsonResponse(
          { error: err instanceof Error ? err.message : "Failed to create short link" },
          400,
        );
      }
    }

    const statsMatch = /^\/api\/short-links\/([^/]+)\/stats$/u.exec(path);
    if (statsMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(statsMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: "Malformed slug" }, 400);
      const link = await getShortLink(env.DB, decoded.value);
      if (!link) return jsonResponse({ error: "Short link not found" }, 404);
      return jsonResponse({ ...link, short_url: `${origin}/s/${link.slug}` });
    }

    const linkMatch = /^\/api\/short-links\/([^/]+)$/u.exec(path);
    if (linkMatch && request.method === "DELETE") {
      const decoded = safeDecodePathParam(linkMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: "Malformed slug" }, 400);
      const deleted = await deleteShortLink(env.DB, decoded.value);
      if (!deleted) return jsonResponse({ error: "Short link not found" }, 404);
      return jsonResponse({ deleted: true, slug: deleted.slug });
    }

    if (path === "/api/export" && request.method === "GET") {
      const format = (url.searchParams.get("format") ?? "json").toLowerCase();
      const exported = await exportAllRecords(env.DB);

      if (format === "netscape" || format === "html") {
        const html = exportBookmarksAsNetscapeHtml(exported.bookmarks);
        return withSecurityHeaders(
          new Response(html, {
            status: 200,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "Content-Disposition": 'attachment; filename="takos-links-bookmarks.html"',
              "X-Export-Truncated": exported.truncated ? "1" : "0",
              "Cache-Control": "no-store",
            },
          }),
        );
      }

      return jsonResponse(
        {
          version: 1,
          exported_at: new Date().toISOString(),
          truncated: exported.truncated,
          bookmarks: exported.bookmarks,
          short_links: exported.short_links,
        },
        200,
        { "Content-Disposition": 'attachment; filename="takos-links-export.json"' },
      );
    }

    if (path === "/api/import" && request.method === "POST") {
      const parsed = await readBoundedJsonObject<{
        format?: unknown;
        html?: unknown;
        bookmarks?: unknown;
        short_links?: unknown;
        offset?: unknown;
        batch_size?: unknown;
      }>(request, 2 * 1024 * 1024);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);

      let candidates: ImportedBookmarkItem[] = [];
      let shortCandidates: ImportedShortLinkItem[] = [];

      if (parsed.data.format === "netscape" || typeof parsed.data.html === "string") {
        const html = typeof parsed.data.html === "string" ? parsed.data.html : "";
        candidates = parseNetscapeHtmlBookmarks(html);
      } else if (Array.isArray(parsed.data.bookmarks)) {
        candidates = parsed.data.bookmarks
          .filter((x): x is Record<string, unknown> => x !== null && typeof x === "object")
          .map((x) => ({
            id: typeof x.id === "string" ? x.id : undefined,
            url: typeof x.url === "string" ? x.url : "",
            title: typeof x.title === "string" ? x.title : undefined,
            notes: typeof x.notes === "string" ? x.notes : undefined,
            tags: Array.isArray(x.tags)
              ? x.tags.filter((t): t is string => typeof t === "string")
              : undefined,
            status: typeof x.status === "string" ? normalizeStatus(x.status) : "unread",
          }));

        if (Array.isArray(parsed.data.short_links)) {
          shortCandidates = parsed.data.short_links
            .filter((x): x is Record<string, unknown> => x !== null && typeof x === "object")
            .map((x) => ({
              slug: typeof x.slug === "string" ? x.slug : "",
              target_url: typeof x.target_url === "string" ? x.target_url : "",
              title: typeof x.title === "string" ? x.title : undefined,
              bookmark_id: typeof x.bookmark_id === "string" ? x.bookmark_id : null,
            }));
        }
      } else {
        return jsonResponse(
          { error: "Provide { format: 'netscape', html } or { bookmarks: [...] }" },
          400,
        );
      }

      const result = await importBookmarksBatch(env.DB, candidates, shortCandidates, {
        offset: typeof parsed.data.offset === "number" ? parsed.data.offset : undefined,
        batchSize: typeof parsed.data.batch_size === "number" ? parsed.data.batch_size : undefined,
      });
      return jsonResponse(result);
    }

    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Serve UI shell directly with guaranteed strict CSP headers
  if (
    (path === "/" || path === "/index.html") &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    return withSecurityHeaders(
      new Response(request.method === "HEAD" ? null : SPA_SHELL_HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
        },
      }),
    );
  }

  // Exact static assets (app.js, styles.css, icon.svg)
  if (env.ASSETS) {
    const assetRes = await env.ASSETS.fetch(request);
    return withSecurityHeaders(assetRes);
  }

  return withSecurityHeaders(new Response("Not Found", { status: 404 }));
}

export default {
  fetch: handleFetch,
};
