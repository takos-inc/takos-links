import type { InterfaceTokenCache } from "@takos-inc/edge-kit/auth";
import type { AnySqliteBinding } from "@takos-inc/edge-kit/sqlite";

export interface EdgeFetcher {
  fetch(request: Request): Promise<Response>;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException?(): void;
}

export interface LinksEnv {
  DB: AnySqliteBinding;
  ASSETS?: EdgeFetcher;
  APP_URL?: string;
  APP_WORKSPACE_ID?: string;
  APP_CAPSULE_ID?: string;
  OIDC_ISSUER_URL?: string;
  OIDC_CLIENT_ID?: string;
  OIDC_CLIENT_SECRET?: string;
  OIDC_REDIRECT_URI?: string;
  OIDC_OWNER_SUB?: string;
  APP_SESSION_SECRET?: string;
  APP_ACCESS_TOKEN?: string;
  MCP_AUTH_TOKEN?: string;
  ALLOW_UNAUTHENTICATED_ACCESS?: string;
  MCP_ALLOW_UNAUTHENTICATED?: string;
  __OIDC_FETCH__?: typeof fetch;
  __INTERFACE_TOKEN_CACHE__?: InterfaceTokenCache;
}
