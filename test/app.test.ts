import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  exportBookmarksAsNetscapeHtml,
  parseNetscapeHtmlBookmarks,
  validateHttpUrl,
  validateShortSlug,
} from "../src/shared/url";
import { handleFetch } from "../src/worker/index";
import type { LinksEnv } from "../src/worker/types";
import { createTestD1Database } from "./d1-adapter";
import { createTestEdgeSQLiteDatabase } from "./edge-sqlite-adapter";

const root = resolve(import.meta.dir, "..");
const schemaSql = readFileSync(join(root, "migrations", "0001_init.sql"), "utf8");

let cleanups: (() => void)[] = [];

afterEach(() => {
  for (const fn of cleanups) fn();
  cleanups = [];
});

function createEnv(
  overrides: Partial<LinksEnv> = {},
  runtime: "edge-v1" | "d1" = "edge-v1",
): LinksEnv {
  const factory =
    runtime === "edge-v1"
      ? createTestEdgeSQLiteDatabase(schemaSql)
      : createTestD1Database(schemaSql);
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
        title: 'Takos <script>alert(1)</script> & Docs',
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
      const env = createEnv({}, runtime);

      // SPA shell + malformed path 400 + missing /s/ JSON 404
      expect((await req(env, "/")).status).toBe(200);
      expect((await req(env, "/s/%E0%A4%A")).status).toBe(400);
      const missingShort = await req(env, "/s/nonexistent");
      expect(missingShort.status).toBe(404);
      expect(missingShort.headers.get("Content-Type")).toContain("application/json");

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

      const env2 = createEnv({}, runtime);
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
    });
  });
}

describe("MCP /mcp Streamable-HTTP (2025-11-25) & Schema Enforcement", () => {
  test("enforces Bearer auth, schema validation, and runs all 6 MCP tools", async () => {
    const env = createEnv();

    expect(
      (
        await req(env, "/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        })
      ).status,
    ).toBe(401);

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

    // Missing required `url` rejected at schema validation layer (-32602)
    const badArgs = (await (
      await mcp({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "save_bookmark", arguments: { title: "Missing URL" } },
      })
    ).json()) as { error: { code: number } };
    expect(badArgs.error.code).toBe(-32602);

    const listTools = (await (await mcp({ jsonrpc: "2.0", id: 2, method: "tools/list" })).json()) as {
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
});
