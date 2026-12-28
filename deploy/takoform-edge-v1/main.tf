terraform {
  required_version = ">= 1.11.0"

  required_providers {
    edge = {
      source  = "registry.opentofu.org/takos-inc/edge"
      version = "~> 1.0"
    }
    random = {
      source  = "registry.opentofu.org/hashicorp/random"
      version = "= 3.9.0"
    }
  }
}

locals {
  worker_artifact = {
    url    = var.worker_manifest_url
    sha256 = var.worker_manifest_sha256
  }
  assets_artifact = {
    url    = var.assets_manifest_url
    sha256 = var.assets_manifest_sha256
  }
  schema_artifact = {
    url    = var.schema_manifest_url
    sha256 = var.schema_manifest_sha256
  }

  accounts_issuer_url = trimsuffix(trimspace(var.takosumi_accounts_issuer_url), "/")
  accounts_client_id  = trimspace(var.takosumi_accounts_client_id)
  accounts_owner_sub  = trimspace(var.takosumi_accounts_owner_sub)
  redirect_uri        = trimspace(var.takosumi_accounts_redirect_uri)
  workspace_id        = trimspace(var.takosumi_workspace_id)
  capsule_id          = trimspace(var.app_capsule_id)

  has_oidc               = local.accounts_issuer_url != "" && local.accounts_client_id != ""
  has_session_secret_var = nonsensitive(trimspace(var.app_session_secret) != "")
  has_client_secret_var  = nonsensitive(trimspace(var.takosumi_accounts_client_secret) != "")
  has_app_access_token   = nonsensitive(trimspace(var.app_access_token) != "")
  has_mcp_auth_token     = nonsensitive(trimspace(var.mcp_auth_token) != "")

  needs_session_secret    = local.has_oidc || local.has_app_access_token
  allocate_session_secret = local.needs_session_secret && !local.has_session_secret_var
  session_secret          = local.has_session_secret_var ? trimspace(var.app_session_secret) : (local.allocate_session_secret ? random_bytes.app_session_secret[0].hex : "")

  allocate_mcp_auth_token = !local.has_mcp_auth_token && !var.mcp_allow_unauthenticated
  effective_mcp_token     = local.has_mcp_auth_token ? trimspace(var.mcp_auth_token) : (local.allocate_mcp_auth_token ? random_bytes.mcp_auth_token[0].hex : "")
  deliver_mcp_auth_token  = local.has_mcp_auth_token || local.allocate_mcp_auth_token

  effective_allow_unauth_ui = var.allow_unauthenticated_access && !local.has_oidc && !local.has_app_access_token

  worker_handlers = ["fetch"]

  worker_vars = merge(
    var.app_url != "" ? { APP_URL = var.app_url } : {},
    local.workspace_id != "" ? { APP_WORKSPACE_ID = local.workspace_id } : {},
    local.capsule_id != "" ? { APP_CAPSULE_ID = local.capsule_id } : {},
    local.accounts_issuer_url != "" ? { OIDC_ISSUER_URL = local.accounts_issuer_url } : {},
    local.has_oidc ? { OIDC_CLIENT_ID = local.accounts_client_id } : {},
    local.has_oidc && local.redirect_uri != "" ? { OIDC_REDIRECT_URI = local.redirect_uri } : {},
    local.accounts_issuer_url != "" && local.accounts_owner_sub != "" ? { OIDC_OWNER_SUB = local.accounts_owner_sub } : {},
    local.effective_allow_unauth_ui ? { ALLOW_UNAUTHENTICATED_ACCESS = "1" } : {},
    var.mcp_allow_unauthenticated ? { MCP_ALLOW_UNAUTHENTICATED = "1" } : {},
  )

  worker_private_names = sort(concat(
    local.needs_session_secret ? ["APP_SESSION_SECRET"] : [],
    local.has_oidc && local.has_client_secret_var ? ["OIDC_CLIENT_SECRET"] : [],
    local.has_app_access_token ? ["APP_ACCESS_TOKEN"] : [],
    local.deliver_mcp_auth_token ? ["MCP_AUTH_TOKEN"] : [],
  ))

  worker_private_inputs = merge(
    local.needs_session_secret ? { APP_SESSION_SECRET = local.session_secret } : {},
    local.has_oidc && local.has_client_secret_var ? { OIDC_CLIENT_SECRET = trimspace(var.takosumi_accounts_client_secret) } : {},
    local.has_app_access_token ? { APP_ACCESS_TOKEN = trimspace(var.app_access_token) } : {},
    local.deliver_mcp_auth_token ? { MCP_AUTH_TOKEN = local.effective_mcp_token } : {},
  )

  bindings = {
    sqlite = {
      DB = "${var.project_name}-db"
    }
  }

  worker_bundle_revision = substr(sha256(jsonencode(local.worker_artifact)), 0, 16)
  assets_revision        = substr(sha256(jsonencode(local.assets_artifact)), 0, 16)
  schema_revision        = substr(sha256(jsonencode(local.schema_artifact)), 0, 16)

  worker_version_name = "${var.project_name}-ver-${substr(sha256(jsonencode({
    bundle                 = local.worker_bundle_revision
    assets                 = local.assets_revision
    schema                 = local.schema_revision
    handlers               = local.worker_handlers
    vars                   = local.worker_vars
    private_names          = local.worker_private_names
    private_inputs_version = var.private_inputs_version
    bindings               = local.bindings
  })), 0, 16)}"
}

resource "random_bytes" "app_session_secret" {
  count  = local.allocate_session_secret ? 1 : 0
  length = 32
}

resource "random_bytes" "mcp_auth_token" {
  count  = local.allocate_mcp_auth_token ? 1 : 0
  length = 32
}

resource "edge_module_worker" "app" {
  name = var.project_name
}

resource "edge_sqlite_database" "db" {
  name = local.bindings.sqlite.DB
}

resource "edge_sqlite_migration_set" "schema" {
  name = "${var.project_name}-schema-${local.schema_revision}"
  spec = {
    artifact = local.schema_artifact
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "edge_sqlite_migration_application" "schema" {
  name = "${var.project_name}-apply-${local.schema_revision}"
  spec = {
    database = {
      resource_uid = edge_sqlite_database.db.id
    }
    migration_set = {
      resource_uid = edge_sqlite_migration_set.schema.id
    }
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "edge_worker_bundle" "worker" {
  name = "${var.project_name}-bundle-${local.worker_bundle_revision}"
  spec = {
    artifact = local.worker_artifact
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "edge_static_asset_bundle" "assets" {
  name = "${var.project_name}-assets-${local.assets_revision}"
  spec = {
    artifact = local.assets_artifact
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "edge_worker_version" "app" {
  name                      = local.worker_version_name
  private_inputs_wo         = length(local.worker_private_names) > 0 ? local.worker_private_inputs : null
  private_inputs_wo_version = length(local.worker_private_names) > 0 ? var.private_inputs_version : null

  spec = {
    worker = {
      resource_uid = edge_module_worker.app.id
    }
    bundle = {
      resource_uid = edge_worker_bundle.worker.id
    }
    handlers                = local.worker_handlers
    vars_json               = jsonencode(local.worker_vars)
    required_sensitive_vars = local.worker_private_names
    assets = {
      bundle = {
        resource_uid = edge_static_asset_bundle.assets.id
      }
      run_worker_first   = true
      not_found_handling = "none"
    }
    sqlite_bindings = [{
      name     = "DB"
      resource = { resource_uid = edge_sqlite_database.db.id }
    }]
  }

  depends_on = [edge_sqlite_migration_application.schema]

  lifecycle {
    create_before_destroy = true

    precondition {
      condition     = local.effective_allow_unauth_ui || local.has_oidc || local.has_app_access_token
      error_message = "Takos Links UI requires OIDC, app_access_token, or allow_unauthenticated_access = true."
    }

    precondition {
      condition     = local.deliver_mcp_auth_token || var.mcp_allow_unauthenticated
      error_message = "Streamable-HTTP /mcp requires mcp_auth_token (auto-generated when omitted) or explicit mcp_allow_unauthenticated = true."
    }

    precondition {
      condition     = !(var.mcp_allow_unauthenticated && local.accounts_issuer_url != "")
      error_message = "mcp_allow_unauthenticated = true cannot be combined with takosumi_accounts_issuer_url."
    }

    precondition {
      condition     = local.redirect_uri == "" || var.app_url == "" || local.redirect_uri == "${var.app_url}/api/auth/callback"
      error_message = "takosumi_accounts_redirect_uri must equal <app_url>/api/auth/callback when app_url is set."
    }
  }
}

resource "edge_worker_deployment" "app" {
  name = "${var.project_name}-deployment"
  spec = {
    worker = {
      resource_uid = edge_module_worker.app.id
    }
    versions = [{
      worker_version = {
        resource_uid = edge_worker_version.app.id
      }
      weight = 10000
    }]
  }
}

resource "edge_worker_endpoint" "app" {
  name = "${var.project_name}-endpoint"
  spec = {
    worker = {
      resource_uid = edge_module_worker.app.id
    }
  }

  depends_on = [edge_worker_deployment.app]
}
