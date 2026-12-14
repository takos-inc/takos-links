/**
 * Strict URL validation (http:// and https:// ONLY), slug validation,
 * and Netscape Bookmark HTML / JSON import-export helpers.
 */

export type BookmarkStatus = "unread" | "read" | "archived";

export interface ImportedBookmarkItem {
  id?: string;
  url: string;
  title?: string;
  notes?: string;
  tags?: string[];
  status?: BookmarkStatus;
}

export interface ImportedShortLinkItem {
  slug: string;
  target_url: string;
  title?: string;
  bookmark_id?: string | null;
}

/**
 * Strictly validates that a URL uses http:// or https:// with no control characters,
 * no credentials, and canonical serialized length <= 4096 bytes.
 */
export function validateHttpUrl(raw: string): string | null {
  if (typeof raw !== "string") return null;
  if (/[\u0000-\u001f\u007f]/u.test(raw)) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 4096) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== "http:" && proto !== "https:") return null;
  if (!parsed.hostname) return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  // Validate length AFTER URL canonicalization / percent-encoding so creation and redirect always agree
  if (parsed.href.length > 4096) return null;
  return parsed.href;
}

export function validateShortSlug(raw: string): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/u.test(trimmed)) return null;
  return trimmed;
}

export function generateRandomSlug(length = 7): string {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  let out = "";
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i]! % alphabet.length]!;
  }
  return out;
}

export function truncateUtf16(value: string, maxUnits: number): string {
  if (value.length <= maxUnits) return value;
  const sliced = value.slice(0, maxUnits);
  const last = sliced.charCodeAt(sliced.length - 1);
  return last >= 0xd800 && last <= 0xdbff ? sliced.slice(0, -1) : sliced;
}

export function normalizeTags(tags: unknown): string[] {
  if (!Array.isArray(tags)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of tags) {
    if (typeof item !== "string") continue;
    const tag = truncateUtf16(
      item
        .normalize("NFKC")
        .trim()
        .toLowerCase()
        .replace(/^#+/u, "")
        .replace(/[^\p{L}\p{N}_-]+/gu, "-")
        .replace(/^-+|-+$/gu, ""),
      48,
    );
    if (!tag || seen.has(tag)) continue;
    seen.add(tag);
    out.push(tag);
    if (out.length >= 32) break;
  }
  return out;
}

export function normalizeStatus(raw: unknown): BookmarkStatus {
  if (raw === "read" || raw === "archived" || raw === "unread") return raw;
  return "unread";
}

export function deriveTitleFromUrl(href: string): string {
  try {
    const parsed = new URL(href);
    const pathPart = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "";
    return truncateUtf16(`${parsed.hostname}${pathPart}`, 180);
  } catch {
    return truncateUtf16(href, 180);
  }
}

export function escapeHtmlAttr(input: string): string {
  return input
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&#39;");
}

function unescapeHtmlEntities(input: string): string {
  return input
    .replace(/&quot;/gu, '"')
    .replace(/&#39;|&apos;/gu, "'")
    .replace(/&lt;/gu, "<")
    .replace(/&gt;/gu, ">")
    .replace(/&amp;/gu, "&");
}

export function exportBookmarksAsNetscapeHtml(
  bookmarks: readonly {
    url: string;
    title: string;
    notes: string;
    tags: readonly string[];
    created_at: string;
  }[],
): string {
  const lines = [
    "<!DOCTYPE NETSCAPE-Bookmark-file-1>",
    "<!-- Exported from Takos Links -->",
    '<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">',
    "<TITLE>Bookmarks</TITLE>",
    "<H1>Bookmarks</H1>",
    "<DL><p>",
  ];

  for (const bm of bookmarks) {
    const ts = Math.floor(Date.parse(bm.created_at) / 1000) || Math.floor(Date.now() / 1000);
    const tagsAttr = bm.tags.length > 0 ? ` TAGS="${escapeHtmlAttr(bm.tags.join(","))}"` : "";
    lines.push(
      `    <DT><A HREF="${escapeHtmlAttr(bm.url)}" ADD_DATE="${ts}"${tagsAttr}>${escapeHtmlAttr(bm.title)}</A>`,
    );
    if (bm.notes.trim()) {
      lines.push(`    <DD>${escapeHtmlAttr(bm.notes.trim())}`);
    }
  }

  lines.push("</DL><p>", "");
  return lines.join("\n");
}

/**
 * Parses Netscape Bookmark HTML format into bookmark items, preserving multiline <DD> notes.
 */
export function parseNetscapeHtmlBookmarks(html: string): ImportedBookmarkItem[] {
  const items: ImportedBookmarkItem[] = [];
  const linkRe =
    /<DT>\s*<A\b([^>]*)>([\s\S]*?)<\/A>(?:\s*<DD>([\s\S]*?)(?=(?:\r?\n\s*)?(?:<DT>|<\/DL>|<DL>|<p>|$)))?/giu;
  let match: RegExpExecArray | null;
  while ((match = linkRe.exec(html)) !== null) {
    const attrs = match[1] ?? "";
    const rawTitle = unescapeHtmlEntities((match[2] ?? "").replace(/<[^>]*>/gu, "").trim());
    const rawNotes = unescapeHtmlEntities((match[3] ?? "").trim());

    const hrefMatch = /\bHREF\s*=\s*(?:"([^"]*)"|'([^']*)')/iu.exec(attrs);
    const rawHref = unescapeHtmlEntities((hrefMatch?.[1] ?? hrefMatch?.[2] ?? "").trim());
    if (!rawHref) continue;

    const tagsMatch = /\bTAGS\s*=\s*(?:"([^"]*)"|'([^']*)')/iu.exec(attrs);
    const rawTags = unescapeHtmlEntities((tagsMatch?.[1] ?? tagsMatch?.[2] ?? "").trim());
    const tags = rawTags
      ? rawTags
          .split(/[,;\s]+/u)
          .map((t) => t.trim())
          .filter(Boolean)
      : [];

    items.push({
      url: rawHref,
      title: rawTitle || undefined,
      notes: rawNotes || undefined,
      tags,
      status: "unread",
    });
  }
  return items;
}
