interface BookmarkRecord {
  id: string;
  url: string;
  title: string;
  notes: string;
  tags: string[];
  status: "unread" | "read" | "archived";
  short_slug: string | null;
  click_count: number;
  created_at: string;
  updated_at: string;
}

interface ShortLinkRecord {
  slug: string;
  target_url: string;
  short_url: string;
  title: string;
  bookmark_id: string | null;
  click_count: number;
  last_clicked_at: string | null;
  created_at: string;
}

interface AuthStatus {
  authenticated: boolean;
  authMode: "oidc" | "token" | "open" | "locked";
  user: { sub: string; name?: string; email?: string } | null;
}

const PAGE_SIZE = 50;

const savedTheme =
  (typeof localStorage !== "undefined" && localStorage.getItem("takos-links-theme")) ||
  (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light");

const state = {
  auth: null as AuthStatus | null,
  view: "all" as "all" | "unread" | "read" | "archived" | "short-links",
  activeTag: null as string | null,
  searchQuery: "",
  bookmarks: [] as BookmarkRecord[],
  bookmarksTotal: 0,
  bookmarksOffset: 0,
  shortLinks: [] as ShortLinkRecord[],
  shortLinksTotal: 0,
  shortLinksOffset: 0,
  tags: [] as { tag: string; count: number }[],
  theme: savedTheme === "dark" ? ("dark" as const) : ("light" as const),
  toast: "",
  modal: null as null | "import" | "mcp",
  draftUrl: "",
  draftTitle: "",
  draftTags: "",
  draftNotes: "",
  draftSlug: "",
  shortTargetUrl: "",
  shortSlug: "",
  shortTitle: "",
};

let toastTimer: number | null = null;
let searchTimer: number | null = null;
let loadSeq = 0;

function notify(message: string): void {
  state.toast = message;
  render();
  if (toastTimer !== null) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    state.toast = "";
    render();
  }, 2400);
}

function applyTheme(): void {
  document.documentElement.dataset.theme = state.theme;
  try {
    localStorage.setItem("takos-links-theme", state.theme);
  } catch {
    // ignore
  }
}

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const err = (await res.json()) as { error?: string };
      if (err.error) msg = err.error;
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}

async function loadData(appendBookmarks = false, appendShort = false): Promise<void> {
  const seq = ++loadSeq;
  const bmOffset = appendBookmarks ? state.bookmarksOffset + PAGE_SIZE : 0;
  const slOffset = appendShort ? state.shortLinksOffset + PAGE_SIZE : 0;

  const params = new URLSearchParams();
  if (state.searchQuery.trim()) params.set("q", state.searchQuery.trim());
  if (state.activeTag) params.set("tag", state.activeTag);
  if (state.view === "unread" || state.view === "read" || state.view === "archived") {
    params.set("status", state.view);
  }
  params.set("limit", String(PAGE_SIZE));
  params.set("offset", String(bmOffset));

  const [bmRes, tagsRes, shortRes] = await Promise.all([
    api<{ bookmarks: BookmarkRecord[]; total: number }>(`/api/bookmarks?${params.toString()}`),
    api<{ tags: { tag: string; count: number }[] }>("/api/tags"),
    api<{ short_links: ShortLinkRecord[]; total: number }>(
      `/api/short-links?limit=${PAGE_SIZE}&offset=${slOffset}`,
    ),
  ]);
  if (seq !== loadSeq) return; // Discard stale out-of-order response
  state.bookmarks = appendBookmarks ? [...state.bookmarks, ...bmRes.bookmarks] : bmRes.bookmarks;
  state.bookmarksTotal = bmRes.total;
  state.bookmarksOffset = bmOffset;
  state.tags = tagsRes.tags;
  state.shortLinks = appendShort ? [...state.shortLinks, ...shortRes.short_links] : shortRes.short_links;
  state.shortLinksTotal = shortRes.total;
  state.shortLinksOffset = slOffset;
}

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string | boolean | (() => void) | ((e: Event) => void)>,
  ...children: (Node | string | null | undefined)[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k.startsWith("on") && typeof v === "function") {
        el.addEventListener(k.slice(2).toLowerCase(), v as EventListener);
      } else if (typeof v === "boolean") {
        if (v) el.setAttribute(k, "");
      } else if (typeof v === "string") {
        el.setAttribute(k, v);
      }
    }
  }
  for (const child of children) {
    if (child == null) continue;
    el.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return el;
}

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    notify(`Copied: ${text}`);
  } catch {
    notify(text);
  }
}

function renderAuthGate(root: HTMLElement): void {
  const mode = state.auth?.authMode ?? "locked";
  let tokenVal = "";
  const errEl = h("div", { class: "text-danger" });
  root.replaceChildren(
    h(
      "div",
      { class: "auth-gate" },
      h(
        "div",
        { class: "brand-id" },
        h("img", { src: "/icon.svg", alt: "Takos Links" }),
        h("span", {}, "Takos Links"),
      ),
      h(
        "p",
        { class: "muted" },
        mode === "oidc"
          ? "Sign in with Takosumi Accounts to manage your bookmarks and short links."
          : mode === "token"
            ? "Enter your workspace access token to unlock Takos Links."
            : "Authentication is required on this instance.",
      ),
      mode === "oidc"
        ? h("a", { class: "btn btn-primary no-underline", href: "/api/auth/login" }, "Sign in with Takosumi Accounts")
        : mode === "token"
          ? h(
              "form",
              {
                class: "stack-sm",
                onSubmit: (e: Event) => {
                  e.preventDefault();
                  void api("/api/auth/token-login", {
                    method: "POST",
                    body: JSON.stringify({ token: tokenVal }),
                  })
                    .then(() => boot())
                    .catch((err) => {
                      errEl.textContent = err instanceof Error ? err.message : "Failed";
                    });
                },
              },
              (() => {
                const inp = h("input", {
                  class: "input",
                  type: "password",
                  placeholder: "Access token",
                });
                inp.addEventListener("input", () => {
                  tokenVal = inp.value;
                });
                return inp;
              })(),
              h("button", { class: "btn btn-primary", type: "submit" }, "Unlock"),
              errEl,
            )
          : null,
    ),
  );
}

function renderImportModal(): HTMLElement {
  let rawText = "";
  let format: "netscape" | "json" = "netscape";
  const statusEl = h("div", { class: "muted" });

  const fileInput = h("input", { type: "file", accept: ".html,.htm,.json" });
  const textarea = h("textarea", {
    class: "textarea",
    rows: "6",
    placeholder: "Paste Netscape bookmarks HTML or Takos Links JSON export...",
  });
  textarea.addEventListener("input", () => {
    rawText = textarea.value;
    format = rawText.trim().startsWith("{") || rawText.trim().startsWith("[") ? "json" : "netscape";
  });
  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    void file.text().then((content) => {
      rawText = content;
      textarea.value = content;
      format = file.name.endsWith(".json") || content.trim().startsWith("{") ? "json" : "netscape";
    });
  });

  return h(
    "div",
    {
      class: "modal-backdrop",
      onClick: (e: Event) => {
        if (e.target === e.currentTarget) {
          state.modal = null;
          render();
        }
      },
    },
    h(
      "div",
      { class: "modal" },
      h(
        "div",
        { class: "modal-header" },
        h("span", {}, "Import & Export Bookmarks"),
        h(
          "button",
          {
            class: "btn btn-sm",
            type: "button",
            onClick: () => {
              state.modal = null;
              render();
            },
          },
          "Close",
        ),
      ),
      h(
        "div",
        { class: "modal-body" },
        h(
          "div",
          { class: "form-row" },
          h(
            "a",
            {
              class: "btn no-underline",
              href: "/api/export?format=json",
              download: "takos-links-export.json",
            },
            "Export JSON",
          ),
          h(
            "a",
            {
              class: "btn no-underline",
              href: "/api/export?format=netscape",
              download: "takos-links-bookmarks.html",
            },
            "Export Netscape HTML",
          ),
        ),
        h("hr", { class: "divider" }),
        h("div", { class: "section-label" }, "Import Netscape HTML or JSON"),
        fileInput,
        textarea,
        h(
          "button",
          {
            class: "btn btn-primary",
            type: "button",
            onClick: () => {
              void (async () => {
                try {
                  let basePayload: Record<string, unknown>;
                  if (format === "json") {
                    const parsed = JSON.parse(rawText);
                    basePayload = Array.isArray(parsed) ? { bookmarks: parsed } : parsed;
                  } else {
                    basePayload = { format: "netscape", html: rawText };
                  }
                  let offset = 0;
                  let totalImported = 0;
                  let totalShorts = 0;
                  let totalSkipped = 0;
                  for (;;) {
                    const res = await api<{
                      imported: number;
                      short_links_imported: number;
                      skipped: number;
                      truncated: boolean;
                      next_offset: number | null;
                    }>("/api/import", {
                      method: "POST",
                      body: JSON.stringify({ ...basePayload, offset }),
                    });
                    totalImported += res.imported;
                    totalShorts += res.short_links_imported;
                    totalSkipped += res.skipped;
                    if (!res.truncated || res.next_offset === null) break;
                    offset = res.next_offset;
                  }
                  statusEl.textContent = `Imported ${totalImported} bookmarks, ${totalShorts} short links (${totalSkipped} skipped).`;
                  await loadData();
                  render();
                } catch (err) {
                  statusEl.textContent = err instanceof Error ? err.message : "Import failed";
                }
              })();
            },
          },
          "Import Bookmarks",
        ),
        statusEl,
      ),
    ),
  );
}

function renderMcpModal(): HTMLElement {
  const mcpUrl = `${window.location.origin}/mcp`;
  return h(
    "div",
    {
      class: "modal-backdrop",
      onClick: (e: Event) => {
        if (e.target === e.currentTarget) {
          state.modal = null;
          render();
        }
      },
    },
    h(
      "div",
      { class: "modal" },
      h(
        "div",
        { class: "modal-header" },
        h("span", {}, "MCP Server (Streamable HTTP 2025-11-25)"),
        h(
          "button",
          {
            class: "btn btn-sm",
            type: "button",
            onClick: () => {
              state.modal = null;
              render();
            },
          },
          "Close",
        ),
      ),
      h(
        "div",
        { class: "modal-body" },
        h("div", { class: "muted" }, "Endpoint URL:"),
        h("div", { class: "code-block" }, mcpUrl),
        h(
          "div",
          { class: "muted" },
          "Tools: save_bookmark, search_bookmarks, list_bookmarks, create_short_link, get_link_stats, delete_bookmark.",
        ),
      ),
    ),
  );
}

function render(): void {
  applyTheme();
  const root = document.getElementById("app");
  if (!root) return;

  if (!state.auth) {
    root.replaceChildren(h("div", { class: "muted center-auto" }, "Loading..."));
    return;
  }
  if (!state.auth.authenticated) {
    renderAuthGate(root);
    return;
  }

  const navItems: [typeof state.view, string][] = [
    ["all", `All Bookmarks (${state.bookmarksTotal})`],
    ["unread", "Read Later"],
    ["read", "Read"],
    ["archived", "Archived"],
    ["short-links", `Short URLs (${state.shortLinksTotal})`],
  ];

  const sidebar = h(
    "aside",
    { class: "sidebar" },
    h(
      "div",
      { class: "brand-bar" },
      h(
        "div",
        { class: "brand-id" },
        h("img", { src: "/icon.svg", alt: "Takos Links" }),
        h("span", {}, "Takos Links"),
      ),
    ),
    h(
      "div",
      { class: "nav-section" },
      ...navItems.map(([viewId, label]) =>
        h(
          "button",
          {
            class: `nav-btn${state.view === viewId ? " active" : ""}`,
            type: "button",
            onClick: () => {
              state.view = viewId;
              void loadData().then(render);
            },
          },
          label,
        ),
      ),
    ),
    h(
      "div",
      { class: "tags-section" },
      h("div", { class: "section-label" }, "Tags"),
      h(
        "div",
        { class: "tag-cloud" },
        ...(state.tags.length > 0
          ? state.tags.map((t) =>
              h(
                "button",
                {
                  class: `pill${state.activeTag === t.tag ? " active" : ""}`,
                  type: "button",
                  onClick: () => {
                    state.activeTag = state.activeTag === t.tag ? null : t.tag;
                    if (state.view === "short-links") state.view = "all";
                    void loadData().then(render);
                  },
                },
                `#${t.tag} (${t.count})`,
              ),
            )
          : [h("span", { class: "muted" }, "No tags yet")]),
      ),
    ),
    h(
      "div",
      { class: "sidebar-footer" },
      h(
        "button",
        {
          class: "btn btn-sm",
          type: "button",
          onClick: () => {
            state.modal = "import";
            render();
          },
        },
        "Import/Export",
      ),
      h(
        "button",
        {
          class: "btn btn-sm",
          type: "button",
          onClick: () => {
            state.modal = "mcp";
            render();
          },
        },
        "MCP",
      ),
      h(
        "button",
        {
          class: "btn btn-sm",
          type: "button",
          onClick: () => {
            state.theme = state.theme === "dark" ? "light" : "dark";
            render();
          },
        },
        state.theme === "dark" ? "☀ Light" : "☾ Dark",
      ),
      state.auth.authMode !== "open"
        ? h(
            "button",
            {
              class: "btn btn-sm",
              type: "button",
              onClick: () => {
                void api("/api/auth/logout", { method: "POST" }).then(() => boot());
              },
            },
            "Sign out",
          )
        : null,
    ),
  );

  const searchInput = h("input", {
    class: "input search-grow",
    type: "search",
    placeholder: "Search bookmarks by title, URL, notes, or tags (FTS5)...",
    value: state.searchQuery,
  });
  searchInput.addEventListener("input", () => {
    state.searchQuery = searchInput.value;
    if (searchTimer !== null) window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
      void loadData().then(render);
    }, 180);
  });

  const mainChildren: HTMLElement[] = [];

  if (state.view === "short-links") {
    const targetInput = h("input", {
      class: "input",
      placeholder: "Target URL (https://...)",
      value: state.shortTargetUrl,
    });
    targetInput.addEventListener("input", () => {
      state.shortTargetUrl = targetInput.value;
    });
    const slugInput = h("input", {
      class: "input mono",
      placeholder: "Custom slug (optional)",
      value: state.shortSlug,
    });
    slugInput.addEventListener("input", () => {
      state.shortSlug = slugInput.value;
    });
    const titleInput = h("input", {
      class: "input",
      placeholder: "Label (optional)",
      value: state.shortTitle,
    });
    titleInput.addEventListener("input", () => {
      state.shortTitle = titleInput.value;
    });

    mainChildren.push(
      h(
        "form",
        {
          class: "quick-add",
          onSubmit: (e: Event) => {
            e.preventDefault();
            void api<{ short_link: ShortLinkRecord }>("/api/short-links", {
              method: "POST",
              body: JSON.stringify({
                target_url: state.shortTargetUrl.trim(),
                slug: state.shortSlug.trim() || undefined,
                title: state.shortTitle.trim() || undefined,
              }),
            })
              .then(async (res) => {
                state.shortTargetUrl = "";
                state.shortSlug = "";
                state.shortTitle = "";
                await loadData();
                notify(`Created ${res.short_link.short_url}`);
              })
              .catch((err) => notify(err instanceof Error ? err.message : "Failed"));
          },
        },
        h("div", { class: "fw-600" }, "Create Branded Short URL (/s/:slug)"),
        h("div", { class: "form-grid" }, targetInput, slugInput, titleInput),
        h(
          "div",
          { class: "form-row" },
          h("button", { class: "btn btn-primary", type: "submit" }, "Create Short Link"),
        ),
      ),
      state.shortLinks.length === 0
        ? h("div", { class: "muted" }, "No branded short links yet.")
        : h(
            "table",
            { class: "short-table" },
            h(
              "thead",
              {},
              h(
                "tr",
                {},
                h("th", {}, "Short URL"),
                h("th", {}, "Destination"),
                h("th", {}, "Clicks"),
                h("th", {}, "Last Clicked"),
                h("th", {}, "Actions"),
              ),
            ),
            h(
              "tbody",
              {},
              ...state.shortLinks.map((link) =>
                h(
                  "tr",
                  {},
                  h("td", { class: "mono" }, `/s/${link.slug}`),
                  h(
                    "td",
                    {},
                    h("div", { class: "fw-500" }, link.title),
                    h("div", { class: "bm-url" }, link.target_url),
                  ),
                  h("td", {}, String(link.click_count)),
                  h(
                    "td",
                    { class: "muted" },
                    link.last_clicked_at ? new Date(link.last_clicked_at).toLocaleString() : "Never",
                  ),
                  h(
                    "td",
                    {},
                    h(
                      "div",
                      { class: "form-row" },
                      h(
                        "button",
                        {
                          class: "btn btn-sm",
                          type: "button",
                          onClick: () => void copyText(link.short_url),
                        },
                        "Copy",
                      ),
                      h(
                        "button",
                        {
                          class: "btn btn-sm btn-danger",
                          type: "button",
                          onClick: () => {
                            void api(`/api/short-links/${encodeURIComponent(link.slug)}`, {
                              method: "DELETE",
                            }).then(async () => {
                              await loadData();
                              notify(`Deleted /s/${link.slug}`);
                            });
                          },
                        },
                        "Delete",
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
    );

    if (state.shortLinks.length < state.shortLinksTotal) {
      mainChildren.push(
        h(
          "div",
          { class: "load-more-row" },
          h(
            "button",
            {
              class: "btn btn-sm",
              type: "button",
              onClick: () => void loadData(false, true).then(render),
            },
            `Load more (${state.shortLinks.length} / ${state.shortLinksTotal})`,
          ),
        ),
      );
    }
  } else {
    const urlInput = h("input", {
      class: "input",
      placeholder: "https://example.com/article",
      value: state.draftUrl,
    });
    urlInput.addEventListener("input", () => {
      state.draftUrl = urlInput.value;
    });
    const titleInput = h("input", {
      class: "input",
      placeholder: "Title (optional)",
      value: state.draftTitle,
    });
    titleInput.addEventListener("input", () => {
      state.draftTitle = titleInput.value;
    });
    const slugInput = h("input", {
      class: "input mono",
      placeholder: "Short slug (optional)",
      value: state.draftSlug,
    });
    slugInput.addEventListener("input", () => {
      state.draftSlug = slugInput.value;
    });
    const tagsInput = h("input", {
      class: "input flex-1",
      placeholder: "Tags (comma-separated)",
      value: state.draftTags,
    });
    tagsInput.addEventListener("input", () => {
      state.draftTags = tagsInput.value;
    });
    const notesInput = h("input", {
      class: "input flex-2",
      placeholder: "Notes (optional)",
      value: state.draftNotes,
    });
    notesInput.addEventListener("input", () => {
      state.draftNotes = notesInput.value;
    });

    mainChildren.push(
      h("div", { class: "topbar" }, searchInput),
      h(
        "form",
        {
          class: "quick-add",
          onSubmit: (e: Event) => {
            e.preventDefault();
            const tags = state.draftTags
              .split(",")
              .map((t) => t.trim())
              .filter(Boolean);
            void api("/api/bookmarks", {
              method: "POST",
              body: JSON.stringify({
                url: state.draftUrl.trim(),
                title: state.draftTitle.trim() || undefined,
                notes: state.draftNotes.trim() || undefined,
                tags,
                short_slug: state.draftSlug.trim() || undefined,
              }),
            })
              .then(async () => {
                state.draftUrl = "";
                state.draftTitle = "";
                state.draftTags = "";
                state.draftNotes = "";
                state.draftSlug = "";
                await loadData();
                notify("Bookmark saved");
              })
              .catch((err) => notify(err instanceof Error ? err.message : "Failed to save"));
          },
        },
        h("div", { class: "form-grid" }, urlInput, titleInput, slugInput),
        h(
          "div",
          { class: "form-row" },
          tagsInput,
          notesInput,
          h("button", { class: "btn btn-primary", type: "submit" }, "Save Bookmark"),
        ),
      ),
      h(
        "div",
        { class: "card-list" },
        ...(state.bookmarks.length > 0
          ? state.bookmarks.map((bm) =>
              h(
                "article",
                { class: "bm-card" },
                h(
                  "div",
                  { class: "bm-head" },
                  h(
                    "div",
                    {},
                    h(
                      "a",
                      {
                        class: "bm-title",
                        href: bm.url,
                        target: "_blank",
                        rel: "noopener noreferrer",
                      },
                      bm.title,
                    ),
                    h("div", { class: "bm-url" }, bm.url),
                  ),
                  h("span", { class: "badge" }, bm.status),
                ),
                bm.notes ? h("p", { class: "bm-notes" }, bm.notes) : null,
                h(
                  "div",
                  { class: "bm-footer" },
                  h(
                    "div",
                    { class: "form-row" },
                    ...bm.tags.map((t) => h("span", { class: "badge" }, `#${t}`)),
                    bm.short_slug
                      ? h(
                          "button",
                          {
                            class: "badge badge-short btn-badge-short",
                            type: "button",
                            onClick: () =>
                              void copyText(`${window.location.origin}/s/${bm.short_slug}`),
                          },
                          `/s/${bm.short_slug} · ${bm.click_count} clicks`,
                        )
                      : null,
                  ),
                  h(
                    "div",
                    { class: "form-row" },
                    !bm.short_slug
                      ? h(
                          "button",
                          {
                            class: "btn btn-sm",
                            type: "button",
                            onClick: () => {
                              void api<{ short_link: ShortLinkRecord }>("/api/short-links", {
                                method: "POST",
                                body: JSON.stringify({
                                  target_url: bm.url,
                                  title: bm.title,
                                  bookmark_id: bm.id,
                                }),
                              }).then(async (res) => {
                                await loadData();
                                void copyText(res.short_link.short_url);
                              });
                            },
                          },
                          "Shorten",
                        )
                      : null,
                    h(
                      "button",
                      {
                        class: "btn btn-sm",
                        type: "button",
                        onClick: () => {
                          const nextStatus = bm.status === "unread" ? "read" : "unread";
                          void api(`/api/bookmarks/${encodeURIComponent(bm.id)}`, {
                            method: "PATCH",
                            body: JSON.stringify({ status: nextStatus }),
                          }).then(async () => {
                            await loadData();
                            render();
                          });
                        },
                      },
                      bm.status === "unread" ? "Mark Read" : "Mark Unread",
                    ),
                    bm.status !== "archived"
                      ? h(
                          "button",
                          {
                            class: "btn btn-sm",
                            type: "button",
                            onClick: () => {
                              void api(`/api/bookmarks/${encodeURIComponent(bm.id)}`, {
                                method: "PATCH",
                                body: JSON.stringify({ status: "archived" }),
                              }).then(async () => {
                                await loadData();
                                render();
                              });
                            },
                          },
                          "Archive",
                        )
                      : null,
                    h(
                      "button",
                      {
                        class: "btn btn-sm btn-danger",
                        type: "button",
                        onClick: () => {
                          void api(`/api/bookmarks/${encodeURIComponent(bm.id)}`, {
                            method: "DELETE",
                          }).then(async () => {
                            await loadData();
                            notify("Deleted bookmark");
                          });
                        },
                      },
                      "Delete",
                    ),
                  ),
                ),
              ),
            )
          : [h("div", { class: "muted" }, "No bookmarks found. Add one above to get started.")]),
      ),
    );

    if (state.bookmarks.length < state.bookmarksTotal) {
      mainChildren.push(
        h(
          "div",
          { class: "load-more-row" },
          h(
            "button",
            {
              class: "btn btn-sm",
              type: "button",
              onClick: () => void loadData(true, false).then(render),
            },
            `Load more (${state.bookmarks.length} / ${state.bookmarksTotal})`,
          ),
        ),
      );
    }
  }

  const nodes: HTMLElement[] = [
    h("div", { class: "shell" }, sidebar, h("main", { class: "main-pane" }, ...mainChildren)),
  ];
  if (state.modal === "import") nodes.push(renderImportModal());
  if (state.modal === "mcp") nodes.push(renderMcpModal());
  if (state.toast) nodes.push(h("div", { class: "toast" }, state.toast));
  root.replaceChildren(...nodes);
}

async function boot(): Promise<void> {
  applyTheme();
  state.auth = await api<AuthStatus>("/api/auth/status");
  if (state.auth.authenticated) {
    await loadData();
  }
  render();
}

void boot();
