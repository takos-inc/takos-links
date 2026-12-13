-- Takos Links initial schema (SQLite / Cloudflare D1 / Edge SQLite)
CREATE TABLE IF NOT EXISTS bookmarks (
  id TEXT PRIMARY KEY,
  url TEXT NOT NULL,
  title TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  tags_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'unread' CHECK (status IN ('unread', 'read', 'archived')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bookmarks_status_updated ON bookmarks (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_bookmarks_updated ON bookmarks (updated_at DESC);

CREATE TABLE IF NOT EXISTS bookmark_tags (
  bookmark_id TEXT NOT NULL REFERENCES bookmarks(id) ON DELETE CASCADE,
  tag TEXT NOT NULL,
  PRIMARY KEY (bookmark_id, tag)
);

CREATE INDEX IF NOT EXISTS idx_bookmark_tags_tag ON bookmark_tags (tag);

CREATE VIRTUAL TABLE IF NOT EXISTS bookmarks_fts USING fts5(
  bookmark_id UNINDEXED,
  title,
  url,
  notes,
  tags,
  tokenize = 'unicode61'
);

CREATE TABLE IF NOT EXISTS short_links (
  slug TEXT PRIMARY KEY,
  target_url TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  bookmark_id TEXT REFERENCES bookmarks(id) ON DELETE SET NULL,
  click_count INTEGER NOT NULL DEFAULT 0,
  last_clicked_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_short_links_bookmark_id ON short_links (bookmark_id);
CREATE INDEX IF NOT EXISTS idx_short_links_created ON short_links (created_at DESC);
