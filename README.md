# Takos Links

Self-hostable, pure-edge bookmarks, read-later queue, and branded short URL service (`/s/:slug`) with SQLite FTS5 full-text search, Netscape HTML / JSON import-export, and a Streamable-HTTP MCP server (`2025-11-25`).

## Features

- **Bookmarks & Read-Later**: Save links with title, notes, tags, and `unread` / `read` / `archived` workflow states.
- **SQLite FTS5 search**: Fast full-text search across titles, URLs, notes, and tags.
- **Branded short URLs (`/s/:slug`)**: Public `302` redirects with atomic `click_count` and `last_clicked_at` tracking.
- **Strict redirect safety**: Only `http://` and `https://` destinations without credentials or control characters are accepted — `javascript:`, `data:`, `file:`, and `vbscript:` targets are rejected at creation, import, and redirect time.
- **Portable import & export**: Import and export standard Netscape Bookmark HTML files and JSON bundles.
- **Zero-idle pure-edge runtime**: Runs on Takoform Edge v1 (`edge_module_worker`, `edge_sqlite_database`, `edge_static_asset_bundle`) with zero `node:*` or `bun:*` imports.

## MCP Tools (`/mcp`)

Authenticate with `Authorization: Bearer <MCP_AUTH_TOKEN>` (auto-generated via write-only `private_inputs_wo` unless `mcp_allow_unauthenticated = true`), a Takosumi Interface OAuth opaque token (`taksrv_*` verified via `/oauth/userinfo`), or an OIDC Bearer JWT. Supports MCP protocol revisions `2025-11-25` and `2025-06-18`.

| Tool | Description |
| --- | --- |
| `save_bookmark` | Save a bookmark (`url`, optional `title`, `notes`, `tags`, `status`, `short_slug`). |
| `search_bookmarks` | Full-text FTS5 search with optional `tag` and `status` filters. |
| `list_bookmarks` | Paginated bookmark listing with `tag` and `status` filters. |
| `create_short_link` | Create a branded `/s/:slug` short link (auto-generates slug if omitted). |
| `get_link_stats` | Inspect `click_count`, `last_clicked_at`, and target URL for a slug. |
| `delete_bookmark` | Permanently delete a bookmark by ID. |

## Authentication Model

- Public `/s/:slug` redirects remain publicly accessible so shared short links always resolve.
- UI and `/api/*` support Takosumi Accounts OIDC PKCE, standalone `app_access_token`, or `allow_unauthenticated_access = true` (default only when neither OIDC nor `app_access_token` is configured).
- `/mcp` is always authenticated by default via an auto-generated 32-byte `MCP_AUTH_TOKEN` (or Takosumi Interface OAuth / OIDC) unless `mcp_allow_unauthenticated = true` (standalone mode only; cannot be combined with `takosumi_accounts_issuer_url`).

## Deploy with OpenTofu (Takoform Edge v1)

```bash
cd deploy/takoform-edge-v1
tofu init
tofu apply
```

Outputs: `launch_url`, `app_url`, `mcp_url`, `worker_name`, `worker_version_name`, `edge_resource_ids`.

## Local Development & Verification

```bash
env -u NODE_ENV bun install
env -u NODE_ENV bun run check
```

## License

MIT — see [LICENSE](LICENSE).
