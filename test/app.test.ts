import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createInterfaceTokenCache } from "@takos-inc/edge-kit/auth";
import {
  createMockD1Database,
  createMockEdgeSqlite,
  createMockInterfaceOAuthFetch,
} from "@takos-inc/edge-kit/testing";
import {
  exportBookmarksAsNetscapeHtml,
  parseNetscapeHtmlBookmarks,
  validateHttpUrl,
  validateShortSlug,
} from "../src/shared/url";
import { exportAllRecords } from "../src/worker/db";
import { handleFetch } from "../src/worker/index";
import type { LinksEnv } from "../src/worker/types";

const root = resolve(import.meta.dir, "..");
const schemaSql = readFileSync(join(root, "migrations", "0001_init.sql"), "utf8");

let cleanups: (() => void)[] = [];

afterEach(() => {
  for (const fn of cleanups) fn();
  cleanups = [];
});

async function createEnv(
  overrides: Partial<LinksEnv> = {},
  runtime: "edge-v1" | "d1" = "edge-v1",
): Promise<LinksEnv> {
  const factory =
    runtime === "edge-v1"
      ? await createMockEdgeSqlite({ schemaSql })
      : await createMockD1Database({ schemaSql });
  cleanups.push(factory.close);
  return {
    DB: factory.db,
    ALLOW_UNAUTHENTICATED_ACCESS: "1",
    MCP_AUTH_TOKEN: "links-mcp-secret-token-987654321",
    ...overrides,
  };
}

async function req(env: LinksEnv, path: string, init?: RequestInit): Promise<Response> {
  return handleFetch(new Request(`https://links.example.com${path}`, init), env);
}

describe("URL security validation & Netscape HTML import/export", () => {
  test("blocks javascript:, data:, file:, vbscript:, CRLF, credentials, and post-encoded >4096 URLs", () => {
    expect(validateHttpUrl("javascript:alert(1)")).toBeNull();
    expect(validateHttpUrl("data:text/html,<script>alert(1)</script>")).toBeNull();
    expect(validateHttpUrl("file:///etc/passwd")).toBeNull();
    expect(validateHttpUrl("vbscript:msgbox(1)")).toBeNull();
    expect(validateHttpUrl("https://user:pass@example.com/secret")).toBeNull();
    expect(validateHttpUrl("https://example.com/\r\nSet-Cookie: evil=1")).toBeNull();
    // Unicode URL whose percent-encoded form exceeds 4096 bytes MUST be rejected at validation time
    expect(validateHttpUrl(`https://example.com/${"あ".repeat(600)}`)).toBeNull();
    expect(validateHttpUrl("http://example.com/ok")).toBe("http://example.com/ok");
    expect(validateHttpUrl("https://takos.jp/docs?a=1#top")).toBe("https://takos.jp/docs?a=1#top");
  });

  test("validates short slugs cleanly", () => {
    expect(validateShortSlug("launch-2026")).toBe("launch-2026");
    expect(validateShortSlug("../etc")).toBeNull();
    expect(validateShortSlug("-leading")).toBeNull();
    expect(validateShortSlug("a/b")).toBeNull();
  });

  test("round-trips multiline Netscape HTML notes while escaping XSS payloads", () => {
    const html = exportBookmarksAsNetscapeHtml([
      {
        url: "https://takos.jp/docs",
        title: "Takos <script>alert(1)</script> & Docs",
        notes: "Line 1 <soon>\nLine 2 details",
        tags: ["docs", "edge"],
        created_at: "2026-01-15T12:00:00.000Z",
      },
    ]);
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");

    const parsed = parseNetscapeHtmlBookmarks(html);
    expect(parsed).toHaveLength(1);
    expect(parsed[0]).toEqual(
      expect.objectContaining({
        url: "https://takos.jp/docs",
        title: "Takos <script>alert(1)</script> & Docs",
        notes: "Line 1 <soon>\nLine 2 details",
        tags: ["docs", "edge"],
      }),
    );
  });
});

for (const runtime of ["edge-v1", "d1"] as const) {
  describe(`Bookmarks REST API, Transactional Short URLs & Import/Export (${runtime})`, () => {
    test("atomic rollback on duplicate short_slug (P1-3), click tracking, dotted FTS5, and full JSON+short_links round-trip (P1-8)", async () => {
      const env = await createEnv({}, runtime);

      // Healthz + SPA shell + malformed path 400 + missing /s/ JSON 404
      const health = await req(env, "/healthz");
      expect(health.status).toBe(200);
      expect(await health.json()).toEqual({ ok: true, service: "takos-links", version: "0.2.0" });
      expect(health.headers.get("Content-Security-Policy")).toContain("img-src 'self' data:");

      expect((await req(env, "/")).status).toBe(200);
      expect((await req(env, "/s/%E0%A4%A")).status).toBe(400);
      const missingShort = await req(env, "/s/nonexistent");
      expect(missingShort.status).toBe(404);
      expect(missingShort.headers.get("Content-Type")).toContain("application/json");

      // Non-object JSON body rejected with 400
      expect(
        (
          await req(env, "/api/bookmarks", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify("not-an-object"),
          })
        ).status,
      ).toBe(400);

      // Reject unsafe URLs
      expect(
        (
          await req(env, "/api/bookmarks", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: "javascript:alert(1)", title: "XSS" }),
          })
        ).status,
      ).toBe(400);

      // Create bookmark + branded short URL
      const createRes = await req(env, "/api/bookmarks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: "https://takos.jp/edge",
          title: "Takoform Edge Guide",
          notes: "Zero idle cost on example.org",
          tags: ["edge", "Specs"],
          short_slug: "edge-guide",
        }),
      });
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as {
        bookmark: { id: string; short_slug: string };
      };

      // Duplicate short_slug MUST fail AND roll back bookmark insert atomically (P1-3)!
      const dupShortRes = await req(env, "/api/bookmarks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: "https://takos.jp/other",
          title: "Should Roll Back",
          short_slug: "edge-guide",
        }),
      });
      expect(dupShortRes.status).toBe(400);
      const afterRollback = (await (await req(env, "/api/bookmarks")).json()) as { total: number };
      expect(afterRollback.total).toBe(1);

      // Public redirect increments clicks atomically via execute()
      const redirect1 = await req(env, "/s/edge-guide");
      expect(redirect1.status).toBe(302);
      expect(redirect1.headers.get("Location")).toBe("https://takos.jp/edge");
      expect((await req(env, "/s/edge-guide")).status).toBe(302);

      const stats = (await (await req(env, "/api/short-links/edge-guide/stats")).json()) as {
        click_count: number;
        last_clicked_at: string | null;
      };
      expect(stats.click_count).toBe(2);
      expect(stats.last_clicked_at).not.toBeNull();

      // Dotted FTS5 domain search works (example.org)
      const ftsRes = (await (await req(env, "/api/bookmarks?q=example.org")).json()) as {
        bookmarks: { id: string }[];
        total: number;
      };
      expect(ftsRes.bookmarks.map((b) => b.id)).toEqual([created.bookmark.id]);
      expect(ftsRes.total).toBe(1);

      // Export JSON and restore into a brand-new database preserving bookmarks AND short_links (P1-8)!
      const exported = (await (await req(env, "/api/export?format=json")).json()) as {
        bookmarks: unknown[];
        short_links: unknown[];
        truncated: boolean;
      };
      expect(exported.truncated).toBe(false);
      expect(exported.bookmarks).toHaveLength(1);
      expect(exported.short_links).toHaveLength(1);

      const env2 = await createEnv({}, runtime);
      const importRes = (await (
        await req(env2, "/api/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(exported),
        })
      ).json()) as { imported: number; short_links_imported: number; truncated: boolean };
      expect(importRes.imported).toBe(1);
      expect(importRes.short_links_imported).toBe(1);
      expect(importRes.truncated).toBe(false);

      // Restored short link resolves immediately on env2!
      const restoredRedir = await req(env2, "/s/edge-guide");
      expect(restoredRedir.status).toBe(302);
      expect(restoredRedir.headers.get("Location")).toBe("https://takos.jp/edge");

      // Unicode surrogate-pair truncation boundary (title, notes, tags) succeeds cleanly
      const unicodeSave = await req(env, "/api/bookmarks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: "https://takos.jp/unicode",
          title: `${"a".repeat(239)}📝`,
          notes: `${"n".repeat(65535)}📝`,
          tags: [`${"t".repeat(47)}𠮷`],
        }),
      });
      expect(unicodeSave.status).toBe(201);

      // Paginated import (batch_size: 1) preserves bookmark-to-short-link association (P2-6)
      const env3 = await createEnv({}, runtime);
      const paginatedPayload = {
        bookmarks: [
          { id: "old-bm-1", url: "https://takos.jp/one", title: "One" },
          { id: "old-bm-2", url: "https://takos.jp/two", title: "Two" },
        ],
        short_links: [
          { slug: "one-link", target_url: "https://takos.jp/one", bookmark_id: "old-bm-1" },
          { slug: "standalone-link", target_url: "https://takos.jp/free", bookmark_id: null },
        ],
      };
      const slice1 = (await (
        await req(env3, "/api/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...paginatedPayload, offset: 0, batch_size: 1 }),
        })
      ).json()) as { imported: number; short_links_imported: number; truncated: boolean };
      expect(slice1.imported).toBe(1);
      expect(slice1.short_links_imported).toBe(1);
      expect(slice1.truncated).toBe(true);

      const slice2 = (await (
        await req(env3, "/api/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...paginatedPayload, offset: 1, batch_size: 1 }),
        })
      ).json()) as { imported: number; short_links_imported: number; truncated: boolean };
      expect(slice2.imported).toBe(1);
      expect(slice2.short_links_imported).toBe(1);
      expect(slice2.truncated).toBe(false);

      const statsOne = (await (await req(env3, "/api/short-links/one-link/stats")).json()) as {
        bookmark_id: string | null;
      };
      expect(statsOne.bookmark_id).not.toBeNull();

      // exportAllRecords accurately reports truncated: true when total > cap (P2-7)
      const cappedExport = await exportAllRecords(env3.DB, { maxRecords: 1 });
      expect(cappedExport.bookmarks).toHaveLength(1);
      expect(cappedExport.short_links).toHaveLength(1);
      expect(cappedExport.truncated).toBe(true);
    });
  });
}

describe("MCP /mcp Streamable-HTTP (2025-11-25), Takosumi Interface OAuth & Schema Enforcement", () => {
  test("verifies Takosumi Interface OAuth (taksrv_*) + RFC 9728 metadata + positive cache", async () => {
    const oauthMock = createMockInterfaceOAuthFetch({
      issuerUrl: "https://accounts.takosumi.test",
      tokens: {
        taksrv_links_ok: {
          sub: "owner-links",
          aud: "https://links.example.com/mcp",
          scope: "mcp.invoke",
          takosumi: {
            workspace_id: "ws_links",
            capsule_id: "cap_links",
            interface_id: "if_mcp",
            interface_binding_id: "bind_links",
            interface_resolved_revision: 2,
          },
        },
      },
    });
    const env = await createEnv({
      MCP_AUTH_TOKEN: undefined,
      APP_WORKSPACE_ID: "ws_links",
      APP_CAPSULE_ID: "cap_links",
      OIDC_ISSUER_URL: "https://accounts.takosumi.test",
      __OIDC_FETCH__: oauthMock.fetch,
      __INTERFACE_TOKEN_CACHE__: createInterfaceTokenCache({ ttlMs: 30_000 }),
    });

    const prm = await req(env, "/.well-known/oauth-protected-resource");
    expect(prm.status).toBe(200);
    const prmJson = (await prm.json()) as { resource: string; authorization_servers: string[] };
    expect(prmJson.resource).toBe("https://links.example.com/mcp");
    expect(prmJson.authorization_servers).toEqual(["https://accounts.takosumi.test"]);

    for (let i = 0; i < 2; i++) {
      const ok = await req(env, "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer taksrv_links_ok",
          "MCP-Protocol-Version": "2025-11-25",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: i + 1, method: "ping" }),
      });
      expect(ok.status).toBe(200);
    }
    expect(oauthMock.calls).toHaveLength(1);

    const bad = await req(env, "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer taksrv_invalid",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }),
    });
    expect(bad.status).toBe(401);
    expect(bad.headers.get("WWW-Authenticate")).toContain("resource_metadata=");
  });

  for (const runtime of ["edge-v1", "d1"] as const) {
    test(`enforces Bearer auth, Origin guard, SEP-1303 schema validation, and runs all 6 MCP tools (${runtime})`, async () => {
      const env = await createEnv({}, runtime);

      expect(
        (
          await req(env, "/mcp", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
          })
        ).status,
      ).toBe(401);

      expect(
        (
          await req(env, "/mcp", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Origin: "https://evil.example",
              Authorization: `Bearer ${env.MCP_AUTH_TOKEN}`,
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
          })
        ).status,
      ).toBe(403);

      const mcp = (body: unknown) =>
        req(env, "/mcp", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${env.MCP_AUTH_TOKEN}`,
            "MCP-Protocol-Version": "2025-11-25",
          },
          body: JSON.stringify(body),
        });

      // Unknown tool -> JSON-RPC -32602
      const unknownTool = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: { name: "does_not_exist", arguments: {} },
        })
      ).json()) as { error: { code: number } };
      expect(unknownTool.error.code).toBe(-32602);

      // Missing required `url` -> MCP 2025-11-25 SEP-1303 CallToolResult isError: true
      const badArgs = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "save_bookmark", arguments: { title: "Missing URL" } },
        })
      ).json()) as { result: { isError: boolean; content: { text: string }[] } };
      expect(badArgs.result.isError).toBe(true);
      expect(badArgs.result.content[0]!.text).toContain("url");

      const init = (await (
        await mcp({ jsonrpc: "2.0", id: 9, method: "initialize", params: {} })
      ).json()) as {
        result: { serverInfo: { name: string; version: string } };
      };
      expect(init.result.serverInfo).toEqual({ name: "takos-links", version: "0.2.0" });

      const listTools = (await (
        await mcp({ jsonrpc: "2.0", id: 2, method: "tools/list" })
      ).json()) as {
        result: { tools: { name: string }[] };
      };
      expect(listTools.result.tools.map((t) => t.name).sort()).toEqual([
        "create_short_link",
        "delete_bookmark",
        "get_link_stats",
        "list_bookmarks",
        "save_bookmark",
        "search_bookmarks",
      ]);

      const saveRes = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "save_bookmark",
            arguments: {
              url: "https://takosumi.com/docs",
              title: "Takosumi Docs",
              notes: "Capsule installation guide",
              tags: ["takosumi", "docs"],
              short_slug: "docs",
            },
          },
        })
      ).json()) as {
        result: {
          structuredContent: { bookmark: { id: string }; short_link: { short_url: string } };
        };
      };
      const bmId = saveRes.result.structuredContent.bookmark.id;
      expect(saveRes.result.structuredContent.short_link.short_url).toBe(
        "https://links.example.com/s/docs",
      );

      const searchRes = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 31,
          method: "tools/call",
          params: { name: "search_bookmarks", arguments: { query: "Capsule" } },
        })
      ).json()) as { result: { structuredContent: { bookmarks: { id: string }[] } } };
      expect(searchRes.result.structuredContent.bookmarks.map((b) => b.id)).toEqual([bmId]);

      const listBmRes = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 32,
          method: "tools/call",
          params: { name: "list_bookmarks", arguments: { tag: "docs" } },
        })
      ).json()) as { result: { structuredContent: { total: number } } };
      expect(listBmRes.result.structuredContent.total).toBe(1);

      const createShortRes = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 33,
          method: "tools/call",
          params: {
            name: "create_short_link",
            arguments: { target_url: "https://takos.jp", slug: "home" },
          },
        })
      ).json()) as { result: { structuredContent: { short_url: string } } };
      expect(createShortRes.result.structuredContent.short_url).toBe(
        "https://links.example.com/s/home",
      );

      expect((await req(env, "/s/docs")).status).toBe(302);
      const statsRes = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "get_link_stats", arguments: { slug: "docs" } },
        })
      ).json()) as { result: { structuredContent: { click_count: number } } };
      expect(statsRes.result.structuredContent.click_count).toBe(1);

      const delRes = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: { name: "delete_bookmark", arguments: { id: bmId } },
        })
      ).json()) as { result: { structuredContent: { deleted: boolean } } };
      expect(delRes.result.structuredContent.deleted).toBe(true);
    });
  }
});
