/**
 * Transactional SQLite repository layer for Takos Links (bookmarks + branded short URLs).
 * Supports BOTH Takoform Edge SQLiteDatabase/1.0.0 and Cloudflare D1 via wrapSqlDb().
 */

import {
  deriveTitleFromUrl,
  generateRandomSlug,
  normalizeStatus,
  normalizeTags,
  validateHttpUrl,
  validateShortSlug,
  type BookmarkStatus,
  type ImportedBookmarkItem,
  type ImportedShortLinkItem,
} from "../shared/url";
import { wrapSqlDb, type AnySQLiteBinding, type EdgeSqlValue, type SqlStatement } from "./sqlite";

export interface ShortLinkRecord {
  slug: string;
  target_url: string;
  title: string;
  bookmark_id: string | null;
  click_count: number;
  last_clicked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface BookmarkRecord {
  id: string;
  url: string;
  title: string;
  notes: string;
  tags: string[];
  status: BookmarkStatus;
  short_slug: string | null;
  click_count: number;
  created_at: string;
  updated_at: string;
}

interface RawBookmarkRow {
  id: string;
  url: string;
  title: string;
  notes: string;
  tags_json: string;
  status: string;
  short_slug: string | null;
  click_count: number | null;
  created_at: string;
  updated_at: string;
}

interface RawShortLinkRow {
  slug: string;
  target_url: string;
  title: string;
  bookmark_id: string | null;
  click_count: number;
  last_clicked_at: string | null;
  created_at: string;
  updated_at: string;
}

function parseTagsJson(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((t): t is string => typeof t === "string") : [];
  } catch {
    return [];
  }
}

function rowToBookmark(row: RawBookmarkRow): BookmarkRecord {
  return {
    id: row.id,
    url: row.url,
    title: row.title,
    notes: row.notes,
    tags: parseTagsJson(row.tags_json),
    status: normalizeStatus(row.status),
    short_slug: row.short_slug ?? null,
    click_count: Number(row.click_count ?? 0),
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function rowToShortLink(row: RawShortLinkRow): ShortLinkRecord {
  return {
    slug: row.slug,
    target_url: row.target_url,
    title: row.title,
    bookmark_id: row.bookmark_id,
    click_count: Number(row.click_count ?? 0),
    last_clicked_at: row.last_clicked_at ?? null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

export function buildSafeFtsQuery(raw: string): string | null {
  const tokens = raw
    .normalize("NFKC")
    .trim()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((tok) => tok.length > 0)
    .slice(0, 12);
  if (tokens.length === 0) return null;
  return tokens.map((tok) => `"${tok}"*`).join(" ");
}

export function clampLimit(raw: unknown, fallback = 50, max = 90): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.max(1, Math.min(max, Math.floor(n)));
}

export function clampOffset(raw: unknown): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(100_000, Math.floor(n));
}

function buildBookmarkIndexStatements(bm: {
  id: string;
  url: string;
  title: string;
  notes: string;
  tags: string[];
}): SqlStatement[] {
  const stmts: SqlStatement[] = [
    { sql: "DELETE FROM bookmark_tags WHERE bookmark_id = ?", params: [bm.id] },
  ];
  for (let i = 0; i < bm.tags.length; i += 35) {
    const chunk = bm.tags.slice(i, i + 35);
    const placeholders = chunk.map(() => "(?, ?)").join(", ");
    const params: EdgeSqlValue[] = [];
    for (const tag of chunk) params.push(bm.id, tag);
    stmts.push({
      sql: `INSERT OR IGNORE INTO bookmark_tags (bookmark_id, tag) VALUES ${placeholders}`,
      params,
    });
  }
  stmts.push({ sql: "DELETE FROM bookmarks_fts WHERE bookmark_id = ?", params: [bm.id] });
  stmts.push({
    sql: "INSERT INTO bookmarks_fts (bookmark_id, title, url, notes, tags) VALUES (?, ?, ?, ?, ?)",
    params: [bm.id, bm.title, bm.url, bm.notes, bm.tags.join(" ")],
  });
  return stmts;
}

const BOOKMARK_SELECT_SQL = `
  SELECT b.id, b.url, b.title, b.notes, b.tags_json, b.status, b.created_at, b.updated_at,
         (SELECT s.slug FROM short_links s WHERE s.bookmark_id = b.id ORDER BY s.created_at DESC LIMIT 1) AS short_slug,
         (SELECT COALESCE(SUM(s.click_count), 0) FROM short_links s WHERE s.bookmark_id = b.id) AS click_count
  FROM bookmarks b
`;

export async function getBookmarkById(
  binding: AnySQLiteBinding,
  id: string,
): Promise<BookmarkRecord | null> {
  const db = wrapSqlDb(binding);
  const row = await db.queryFirst<RawBookmarkRow>(
    `${BOOKMARK_SELECT_SQL} WHERE b.id = ? LIMIT 1`,
    [id.trim()],
  );
  return row ? rowToBookmark(row) : null;
}

/**
 * Atomically saves a bookmark, its tags, FTS5 row, and optional branded short link
 * inside a single SQLite transaction so a duplicate short_slug never leaves a partial bookmark.
 */
export async function saveBookmark(
  binding: AnySQLiteBinding,
  input: {
    id?: string;
    url: string;
    title?: string;
    notes?: string;
    tags?: string[];
    status?: BookmarkStatus;
    short_slug?: string;
  },
): Promise<{ bookmark: BookmarkRecord; short_link: ShortLinkRecord | null; created: boolean }> {
  const db = wrapSqlDb(binding);
  const validUrl = validateHttpUrl(input.url);
  if (!validUrl) {
    throw new Error("Invalid URL: only http:// and https:// URLs without credentials are allowed");
  }

  let validatedShortSlug: string | null = null;
  if (input.short_slug && input.short_slug.trim()) {
    validatedShortSlug = validateShortSlug(input.short_slug);
    if (!validatedShortSlug) {
      throw new Error(
        "Invalid short_slug: use 1-64 alphanumeric characters, hyphens, or underscores starting with an alphanumeric character",
      );
    }
  }

  const title = (input.title?.trim() || deriveTitleFromUrl(validUrl)).slice(0, 240);
  const notes = (input.notes ?? "").slice(0, 64 * 1024);
  const tags = normalizeTags(input.tags ?? []);
  const status = normalizeStatus(input.status);
  const now = new Date().toISOString();

  let bookmarkId = input.id?.trim() || "";
  let created = true;
  const stmts: SqlStatement[] = [];

  if (bookmarkId) {
    const existing = await getBookmarkById(binding, bookmarkId);
    if (!existing) throw new Error(`Bookmark not found: ${bookmarkId}`);
    created = false;
    stmts.push({
      sql: `UPDATE bookmarks
            SET url = ?, title = ?, notes = ?, tags_json = ?, status = ?, updated_at = ?
            WHERE id = ?`,
      params: [validUrl, title, notes, JSON.stringify(tags), status, now, bookmarkId],
    });
  } else {
    bookmarkId = crypto.randomUUID();
    stmts.push({
      sql: `INSERT INTO bookmarks (id, url, title, notes, tags_json, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      params: [bookmarkId, validUrl, title, notes, JSON.stringify(tags), status, now, now],
    });
  }

  stmts.push(...buildBookmarkIndexStatements({ id: bookmarkId, url: validUrl, title, notes, tags }));

  let shortLink: ShortLinkRecord | null = null;
  if (validatedShortSlug) {
    stmts.push({
      sql: `INSERT INTO short_links (slug, target_url, title, bookmark_id, click_count, last_clicked_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, 0, NULL, ?, ?)`,
      params: [validatedShortSlug, validUrl, title, bookmarkId, now, now],
    });
    shortLink = {
      slug: validatedShortSlug,
      target_url: validUrl,
      title,
      bookmark_id: bookmarkId,
      click_count: 0,
      last_clicked_at: null,
      created_at: now,
      updated_at: now,
    };
  }

  try {
    await db.transaction(stmts);
  } catch (err) {
    if (validatedShortSlug && err instanceof Error && /UNIQUE/iu.test(err.message)) {
      throw new Error(`Short link slug "${validatedShortSlug}" already exists`);
    }
    throw err;
  }

  const bookmark = (await getBookmarkById(binding, bookmarkId))!;
  return { bookmark, short_link: shortLink, created };
}

/**
 * Batched transactional import of bookmarks and optional short links.
 * Respects Edge's 100-statement transaction cap and D1 invocation query budgets,
 * supports resumable pagination via offset/batchSize, and preserves bookmark-to-short-link links.
 */
export async function importBookmarksBatch(
  binding: AnySQLiteBinding,
  bookmarks: readonly ImportedBookmarkItem[],
  shortLinks: readonly ImportedShortLinkItem[] = [],
  options: { offset?: number; batchSize?: number } = {},
): Promise<{
  imported: number;
  short_links_imported: number;
  skipped: number;
  truncated: boolean;
  next_offset: number | null;
  errors: string[];
}> {
  const db = wrapSqlDb(binding);
  const startOffset = clampOffset(options.offset);
  const maxPerInvocation = Math.max(1, Math.min(300, Math.floor(options.batchSize ?? 200)));
  const slice = bookmarks.slice(startOffset, startOffset + maxPerInvocation);
  const truncated = startOffset + slice.length < bookmarks.length;
  const nextOffset = truncated ? startOffset + slice.length : null;

  let imported = 0;
  let skipped = 0;
  const errors: string[] = [];
  const idMap = new Map<string, string>();
  const now = new Date().toISOString();

  // Validate and group valid bookmarks into chunks of 15 per transaction (~60 statements max)
  interface PreparedBm {
    id: string;
    oldId?: string;
    url: string;
    title: string;
    notes: string;
    tags: string[];
    status: BookmarkStatus;
  }
  const validBms: PreparedBm[] = [];
  for (const item of slice) {
    const validUrl = validateHttpUrl(item.url);
    if (!validUrl) {
      skipped += 1;
      if (errors.length < 15) errors.push(`Invalid URL skipped: ${item.url.slice(0, 80)}`);
      continue;
    }
    const id = crypto.randomUUID();
    if (item.id) idMap.set(item.id, id);
    validBms.push({
      id,
      oldId: item.id,
      url: validUrl,
      title: (item.title?.trim() || deriveTitleFromUrl(validUrl)).slice(0, 240),
      notes: (item.notes ?? "").slice(0, 64 * 1024),
      tags: normalizeTags(item.tags ?? []),
      status: normalizeStatus(item.status),
    });
  }

  for (let i = 0; i < validBms.length; i += 15) {
    const chunk = validBms.slice(i, i + 15);
    const stmts: SqlStatement[] = [];
    for (const bm of chunk) {
      stmts.push({
        sql: `INSERT INTO bookmarks (id, url, title, notes, tags_json, status, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        params: [bm.id, bm.url, bm.title, bm.notes, JSON.stringify(bm.tags), bm.status, now, now],
      });
      if (bm.tags.length > 0) {
        const placeholders = bm.tags.map(() => "(?, ?)").join(", ");
        const params: EdgeSqlValue[] = [];
        for (const tag of bm.tags) params.push(bm.id, tag);
        stmts.push({
          sql: `INSERT OR IGNORE INTO bookmark_tags (bookmark_id, tag) VALUES ${placeholders}`,
          params,
        });
      }
      stmts.push({
        sql: "INSERT INTO bookmarks_fts (bookmark_id, title, url, notes, tags) VALUES (?, ?, ?, ?, ?)",
        params: [bm.id, bm.title, bm.url, bm.notes, bm.tags.join(" ")],
      });
    }
    await db.transaction(stmts);
    imported += chunk.length;
  }

  // Import short links (only when on the final/single slice or explicitly provided)
  let shortLinksImported = 0;
  if (shortLinks.length > 0 && !truncated) {
    const validShorts: { slug: string; targetUrl: string; title: string; bookmarkId: string | null }[] =
      [];
    for (const sl of shortLinks) {
      const slug = validateShortSlug(sl.slug);
      const targetUrl = validateHttpUrl(sl.target_url);
      if (!slug || !targetUrl) {
        skipped += 1;
        if (errors.length < 15) errors.push(`Invalid short link skipped: ${sl.slug}`);
        continue;
      }
      const mappedBmId = sl.bookmark_id ? (idMap.get(sl.bookmark_id) ?? null) : null;
      validShorts.push({
        slug,
        targetUrl,
        title: (sl.title?.trim() || deriveTitleFromUrl(targetUrl)).slice(0, 240),
        bookmarkId: mappedBmId,
      });
    }

    for (let i = 0; i < validShorts.length; i += 25) {
      const chunk = validShorts.slice(i, i + 25);
      const stmts: SqlStatement[] = chunk.map((sl) => ({
        sql: `INSERT OR IGNORE INTO short_links (slug, target_url, title, bookmark_id, click_count, last_clicked_at, created_at, updated_at)
              VALUES (?, ?, ?, ?, 0, NULL, ?, ?)`,
        params: [sl.slug, sl.targetUrl, sl.title, sl.bookmarkId, now, now],
      }));
      const results = await db.transaction(stmts);
      for (const r of results) {
        if (r.rowsWritten > 0) shortLinksImported += 1;
        else skipped += 1;
      }
    }
  }

  return {
    imported,
    short_links_imported: shortLinksImported,
    skipped,
    truncated,
    next_offset: nextOffset,
    errors,
  };
}

export async function listBookmarks(
  binding: AnySQLiteBinding,
  options: { tag?: string; status?: BookmarkStatus; limit?: number; offset?: number } = {},
): Promise<{ bookmarks: BookmarkRecord[]; total: number; limit: number; offset: number }> {
  const db = wrapSqlDb(binding);
  const limit = clampLimit(options.limit, 50, 90);
  const offset = clampOffset(options.offset);
  const tag = options.tag ? normalizeTags([options.tag])[0] : undefined;

  const whereParts: string[] = [];
  const params: EdgeSqlValue[] = [];

  if (tag) {
    whereParts.push(
      "EXISTS (SELECT 1 FROM bookmark_tags t WHERE t.bookmark_id = b.id AND t.tag = ?)",
    );
    params.push(tag);
  }
  if (options.status) {
    whereParts.push("b.status = ?");
    params.push(options.status);
  }

  const whereSql = whereParts.length > 0 ? `WHERE ${whereParts.join(" AND ")}` : "";
  const countRow = await db.queryFirst<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt FROM bookmarks b ${whereSql}`,
    params,
  );

  const rows = await db.query<RawBookmarkRow>(
    `${BOOKMARK_SELECT_SQL}
     ${whereSql}
     ORDER BY b.updated_at DESC
     LIMIT ? OFFSET ?`,
    [...params, limit, offset],
  );

  return {
    bookmarks: rows.map(rowToBookmark),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export async function searchBookmarks(
  binding: AnySQLiteBinding,
  options: { query: string; tag?: string; status?: BookmarkStatus; limit?: number; offset?: number },
): Promise<{
  bookmarks: BookmarkRecord[];
  total: number;
  limit: number;
  offset: number;
  query: string;
}> {
  const db = wrapSqlDb(binding);
  const limit = clampLimit(options.limit, 25, 90);
  const offset = clampOffset(options.offset);
  const ftsQuery = buildSafeFtsQuery(options.query);
  const tag = options.tag ? normalizeTags([options.tag])[0] : undefined;

  if (!ftsQuery) {
    const listed = await listBookmarks(binding, { tag, status: options.status, limit, offset });
    return { ...listed, query: options.query };
  }

  const extraWhere: string[] = [];
  const baseParams: EdgeSqlValue[] = [ftsQuery];
  if (tag) {
    extraWhere.push(
      "EXISTS (SELECT 1 FROM bookmark_tags t WHERE t.bookmark_id = b.id AND t.tag = ?)",
    );
    baseParams.push(tag);
  }
  if (options.status) {
    extraWhere.push("b.status = ?");
    baseParams.push(options.status);
  }
  const extraSql = extraWhere.length > 0 ? `AND ${extraWhere.join(" AND ")}` : "";

  const countRow = await db.queryFirst<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt
     FROM bookmarks_fts f
     JOIN bookmarks b ON b.id = f.bookmark_id
     WHERE bookmarks_fts MATCH ?
     ${extraSql}`,
    baseParams,
  );

  const rows = await db.query<RawBookmarkRow>(
    `SELECT b.id, b.url, b.title, b.notes, b.tags_json, b.status, b.created_at, b.updated_at,
            (SELECT s.slug FROM short_links s WHERE s.bookmark_id = b.id ORDER BY s.created_at DESC LIMIT 1) AS short_slug,
            (SELECT COALESCE(SUM(s.click_count), 0) FROM short_links s WHERE s.bookmark_id = b.id) AS click_count
     FROM bookmarks_fts f
     JOIN bookmarks b ON b.id = f.bookmark_id
     WHERE bookmarks_fts MATCH ?
     ${extraSql}
     ORDER BY bm25(bookmarks_fts), b.updated_at DESC
     LIMIT ? OFFSET ?`,
    [...baseParams, limit, offset],
  );

  return {
    query: options.query,
    bookmarks: rows.map(rowToBookmark),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export async function deleteBookmark(
  binding: AnySQLiteBinding,
  id: string,
): Promise<BookmarkRecord | null> {
  const existing = await getBookmarkById(binding, id);
  if (!existing) return null;
  const db = wrapSqlDb(binding);
  await db.transaction([
    { sql: "DELETE FROM bookmarks_fts WHERE bookmark_id = ?", params: [existing.id] },
    { sql: "DELETE FROM bookmark_tags WHERE bookmark_id = ?", params: [existing.id] },
    { sql: "DELETE FROM bookmarks WHERE id = ?", params: [existing.id] },
  ]);
  return existing;
}

export async function listTags(
  binding: AnySQLiteBinding,
): Promise<{ tag: string; count: number }[]> {
  const db = wrapSqlDb(binding);
  const rows = await db.query<{ tag: string; count: number }>(
    `SELECT tag, COUNT(*) AS count
     FROM bookmark_tags
     GROUP BY tag
     ORDER BY count DESC, tag ASC
     LIMIT 200`,
  );
  return rows.map((r) => ({ tag: r.tag, count: Number(r.count) }));
}

export async function createShortLink(
  binding: AnySQLiteBinding,
  input: {
    target_url: string;
    slug?: string;
    title?: string;
    bookmark_id?: string | null;
  },
): Promise<ShortLinkRecord> {
  const db = wrapSqlDb(binding);
  const validUrl = validateHttpUrl(input.target_url);
  if (!validUrl) {
    throw new Error(
      "Invalid target_url: only http:// and https:// URLs without credentials are allowed",
    );
  }

  let slug: string;
  if (input.slug && input.slug.trim()) {
    const validated = validateShortSlug(input.slug);
    if (!validated) {
      throw new Error(
        "Invalid slug: use 1-64 alphanumeric characters, hyphens, or underscores starting with an alphanumeric character",
      );
    }
    slug = validated;
  } else {
    let candidate = generateRandomSlug(7);
    for (let attempt = 0; attempt < 8; attempt++) {
      const exists = await db.queryFirst<{ slug: string }>(
        "SELECT slug FROM short_links WHERE slug = ? LIMIT 1",
        [candidate],
      );
      if (!exists) break;
      candidate = generateRandomSlug(8);
    }
    slug = candidate;
  }

  const bookmarkId = input.bookmark_id?.trim() || null;
  if (bookmarkId) {
    const bm = await db.queryFirst<{ id: string }>(
      "SELECT id FROM bookmarks WHERE id = ? LIMIT 1",
      [bookmarkId],
    );
    if (!bm) throw new Error(`Bookmark not found: ${bookmarkId}`);
  }

  const now = new Date().toISOString();
  const title = (input.title?.trim() || deriveTitleFromUrl(validUrl)).slice(0, 240);

  try {
    await db.execute(
      `INSERT INTO short_links (slug, target_url, title, bookmark_id, click_count, last_clicked_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, 0, NULL, ?, ?)`,
      [slug, validUrl, title, bookmarkId, now, now],
    );
  } catch (err) {
    if (err instanceof Error && /UNIQUE/iu.test(err.message)) {
      throw new Error(`Short link slug "${slug}" already exists`);
    }
    throw err;
  }

  return {
    slug,
    target_url: validUrl,
    title,
    bookmark_id: bookmarkId,
    click_count: 0,
    last_clicked_at: null,
    created_at: now,
    updated_at: now,
  };
}

export async function getShortLink(
  binding: AnySQLiteBinding,
  slug: string,
): Promise<ShortLinkRecord | null> {
  const valid = validateShortSlug(slug);
  if (!valid) return null;
  const db = wrapSqlDb(binding);
  const row = await db.queryFirst<RawShortLinkRow>(
    `SELECT slug, target_url, title, bookmark_id, click_count, last_clicked_at, created_at, updated_at
     FROM short_links
     WHERE slug = ?
     LIMIT 1`,
    [valid],
  );
  return row ? rowToShortLink(row) : null;
}

export async function recordShortLinkClick(
  binding: AnySQLiteBinding,
  slug: string,
): Promise<ShortLinkRecord | null> {
  const valid = validateShortSlug(slug);
  if (!valid) return null;
  const db = wrapSqlDb(binding);
  const now = new Date().toISOString();
  // Route UPDATE ... RETURNING through execute() so Edge SQLite commits (query() is rollback-only!)
  const res = await db.execute<RawShortLinkRow>(
    `UPDATE short_links
     SET click_count = click_count + 1, last_clicked_at = ?, updated_at = ?
     WHERE slug = ?
     RETURNING slug, target_url, title, bookmark_id, click_count, last_clicked_at, created_at, updated_at`,
    [now, now, valid],
  );
  const row = res.rows[0];
  return row ? rowToShortLink(row) : null;
}

export async function listShortLinks(
  binding: AnySQLiteBinding,
  options: { limit?: number; offset?: number } = {},
): Promise<{ short_links: ShortLinkRecord[]; total: number; limit: number; offset: number }> {
  const db = wrapSqlDb(binding);
  const limit = clampLimit(options.limit, 50, 90);
  const offset = clampOffset(options.offset);
  const countRow = await db.queryFirst<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM short_links");
  const rows = await db.query<RawShortLinkRow>(
    `SELECT slug, target_url, title, bookmark_id, click_count, last_clicked_at, created_at, updated_at
     FROM short_links
     ORDER BY created_at DESC
     LIMIT ? OFFSET ?`,
    [limit, offset],
  );
  return {
    short_links: rows.map(rowToShortLink),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export async function deleteShortLink(
  binding: AnySQLiteBinding,
  slug: string,
): Promise<ShortLinkRecord | null> {
  const existing = await getShortLink(binding, slug);
  if (!existing) return null;
  const db = wrapSqlDb(binding);
  await db.execute("DELETE FROM short_links WHERE slug = ?", [existing.slug]);
  return existing;
}

export async function exportAllRecords(
  binding: AnySQLiteBinding,
  options: { maxRecords?: number } = {},
): Promise<{
  bookmarks: BookmarkRecord[];
  short_links: ShortLinkRecord[];
  truncated: boolean;
}> {
  const cap = Math.max(100, Math.min(10_000, options.maxRecords ?? 5000));
  const bookmarks: BookmarkRecord[] = [];
  const shortLinks: ShortLinkRecord[] = [];
  let truncated = false;

  let offset = 0;
  while (bookmarks.length < cap) {
    const page = await listBookmarks(binding, { limit: 90, offset });
    bookmarks.push(...page.bookmarks);
    offset += page.bookmarks.length;
    if (offset >= page.total || page.bookmarks.length === 0) break;
    if (bookmarks.length >= cap && offset < page.total) {
      truncated = true;
      break;
    }
  }

  let sOffset = 0;
  while (shortLinks.length < cap) {
    const page = await listShortLinks(binding, { limit: 90, offset: sOffset });
    shortLinks.push(...page.short_links);
    sOffset += page.short_links.length;
    if (sOffset >= page.total || page.short_links.length === 0) break;
    if (shortLinks.length >= cap && sOffset < page.total) {
      truncated = true;
      break;
    }
  }

  return {
    bookmarks: bookmarks.slice(0, cap),
    short_links: shortLinks.slice(0, cap),
    truncated,
  };
}
