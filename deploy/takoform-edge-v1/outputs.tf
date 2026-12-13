output "worker_name" {
  description = "Portable Edge ModuleWorker name."
  value       = edge_module_worker.app.name
}

output "worker_version_name" {
  description = "Content-addressed Edge WorkerVersion resource name."
  value       = local.worker_version_name
}

output "launch_url" {
  description = "Canonical HTTPS address for Takos Links (explicit var.app_url when set, otherwise assigned WorkerEndpoint)."
  value       = var.app_url != "" ? var.app_url : trimsuffix(edge_worker_endpoint.app.url, "/")
}

output "app_url" {
  description = "Canonical Takos Links origin (explicit var.app_url when set, otherwise WorkerEndpoint origin without trailing slash)."
  value       = var.app_url != "" ? var.app_url : trimsuffix(edge_worker_endpoint.app.url, "/")
}

output "mcp_url" {
  description = "Streamable-HTTP MCP endpoint (/mcp)."
  value       = "${var.app_url != "" ? var.app_url : trimsuffix(edge_worker_endpoint.app.url, "/")}/mcp"
}

output "edge_resource_ids" {
  description = "Host-assigned Edge 1.0.0 resource UIDs created for this Takos Links installation."
  value = {
    worker                = edge_module_worker.app.id
    worker_bundle         = edge_worker_bundle.worker.id
    static_assets         = edge_static_asset_bundle.assets.id
    worker_version        = edge_worker_version.app.id
    worker_deployment     = edge_worker_deployment.app.id
    worker_endpoint       = edge_worker_endpoint.app.id
    database              = edge_sqlite_database.db.id
    migration_set         = edge_sqlite_migration_set.schema.id
    migration_application = edge_sqlite_migration_application.schema.id
  }
}
