# Credential Gateway on Cloud Run -- the CCP API, and the MCP reverse proxy when asked.
#
# Cloud Run serves HTTP on one port and has no raw-TCP ingress, so the gateway's injecting
# proxy (3128) cannot be exposed here. This module therefore deploys the CCP front end,
# plus a second service for the reverse proxy (the MCP Gateway, 26.2.0 or later) when
# mcp_enabled: the reverse proxy is plain HTTP, so unlike the forward proxy it fits. The
# dashboard refuses the proxy-pattern integrations (Terraform Cloud, GitHub API) on this
# cloud rather than deploy something that cannot work.
#
# Config delivery. The gateway reads ccgateway.conf, one conn-*.yaml per connector and the
# token files from ONE directory (connectors_dir), but Cloud Run cannot mount two secrets
# into the same directory. So every file is a VERSION of a single Secret Manager secret,
# and one volume maps each version to its own file name. Changing a file creates a new
# version, which rolls a new revision.
#
# Cloud Run pulls only from Artifact Registry and Docker Hub, and the gateway image is on
# ghcr.io, so the module creates an Artifact Registry REMOTE repository that proxies ghcr
# and points the service at that.

terraform {
  required_providers {
    google = {
      source = "hashicorp/google"
      # Same 7.x leg the cloud_function module uses, so the image's provider pre-cache
      # already has it and `terraform init` at run time has something to resolve against.
      version = "~> 7.21"
    }
  }
  required_version = ">= 1.3.0"
}

provider "google" {
  project = var.project
  region  = var.region
}

variable "project" {
  type        = string
  description = "GCP project id"
}

variable "region" {
  type        = string
  description = "Cloud Run region"
}

variable "name" {
  type        = string
  description = "Service name; the service is <name>-ccp"
}

variable "image" {
  type        = string
  description = "Upstream image reference on ghcr.io, pinned by version (never :latest)"
  validation {
    condition     = !endswith(var.image, ":latest") && startswith(var.image, "ghcr.io/") && can(regex(":", var.image))
    error_message = "Use a version-pinned ghcr.io image; :latest would change under a redeploy."
  }
}

variable "registry_username" {
  type        = string
  default     = ""
  description = "ghcr pull credential. Empty means the image is public."
}

variable "registry_password" {
  type      = string
  default   = ""
  sensitive = true
}

variable "ccp_config" {
  type        = string
  sensitive   = true
  description = "Rendered ccgateway.conf"
}

variable "mcp_enabled" {
  type        = bool
  default     = false
  description = "Create the second service that serves the gateway's reverse proxy (gateway 26.2.0 or later)"
}

variable "mcp_config" {
  type        = string
  sensitive   = true
  default     = ""
  description = "Rendered ccgateway.conf for the MCP service"
}

variable "common_files" {
  type        = map(string)
  sensitive   = true
  default     = {}
  description = "File name -> content: connector YAML and secret files (tokens, API keys)"
}

variable "secret_env" {
  type        = map(string)
  default     = {}
  description = "ENV_NAME -> name of a common_files entry to expose as that variable"
}

# Cloud Run autoscales between these on request load and CPU on its own; there is no policy
# to configure beyond the bounds. The floor is 1 (not 0) because the gateway watches its
# config and writes its audit trail outside any request, and a cold start would drop both.
variable "min_instances" {
  type    = number
  default = 1
  validation {
    condition     = var.min_instances >= 1
    error_message = "min_instances must be at least 1; scale-to-zero would stop the gateway's audit and config watch."
  }
}

variable "max_instances" {
  type        = number
  default     = 2
  description = "Also written to the gateway's fleet_size by the dashboard"
}

variable "concurrency" {
  type        = number
  default     = 80
  description = "Requests one instance serves at once before Cloud Run adds another. Lower scales out sooner."
}

variable "allow_unauthenticated" {
  type        = bool
  default     = true
  description = "Let callers reach the service without a Google identity. The gateway authenticates every caller itself (token or JWT); IAM-only access would need a Google ID token in the Authorization header the gateway wants for its own."
}

variable "enable_apis" {
  type        = bool
  default     = true
  description = "Enable the Cloud Run, Secret Manager and Artifact Registry APIs"
}

variable "labels" {
  type    = map(string)
  default = {}
}

locals {
  use_reg = var.registry_username != ""
  # ghcr.io/org/name:tag -> <region>-docker.pkg.dev/<project>/<name>-ghcr/org/name:tag
  upstream_path = trimprefix(var.image, "ghcr.io/")
  pull_image    = "${var.region}-docker.pkg.dev/${var.project}/${var.name}-ghcr/${local.upstream_path}"
  files         = merge(var.common_files, { "ccgateway.conf" = var.ccp_config })

  # The CCP service answers GET /healthz on its own listener. The reverse listener serves
  # nothing but exposed connector paths (anything else is a 403), so the MCP service can
  # only be checked by connecting. Streams may run as long as the platform allows (an hour).
  services = merge(
    { ccp = { http = true, timeout = 300 } },
    var.mcp_enabled ? { mcp = { http = false, timeout = 3600 } } : {},
  )
  apis = var.enable_apis ? toset([
    "run.googleapis.com", "secretmanager.googleapis.com", "artifactregistry.googleapis.com",
  ]) : toset([])
}

resource "google_project_service" "api" {
  for_each           = local.apis
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "run" {
  account_id   = "${var.name}-ccp"
  display_name = "Credential Gateway (Cloud Run)"
}

# ── Config: one secret, one version per file ────────────────────────────────

resource "google_secret_manager_secret" "files" {
  secret_id = "${var.name}-files"
  labels    = var.labels
  replication {
    auto {}
  }
  depends_on = [google_project_service.api]
}

resource "google_secret_manager_secret_version" "file" {
  for_each    = nonsensitive(toset(keys(local.files)))
  secret      = google_secret_manager_secret.files.id
  secret_data = local.files[each.value]
}

# The MCP service reads the same files, but its ccgateway.conf is a different document.
resource "google_secret_manager_secret_version" "mcp_config" {
  count       = var.mcp_enabled ? 1 : 0
  secret      = google_secret_manager_secret.files.id
  secret_data = var.mcp_config
}

resource "google_secret_manager_secret_iam_member" "read" {
  secret_id = google_secret_manager_secret.files.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.run.email}"
}

# ── Image: a remote repository that proxies ghcr.io ─────────────────────────

resource "google_secret_manager_secret" "registry" {
  count     = local.use_reg ? 1 : 0
  secret_id = "${var.name}-ghcr-pull"
  labels    = var.labels
  replication {
    auto {}
  }
  depends_on = [google_project_service.api]
}

resource "google_secret_manager_secret_version" "registry" {
  count       = local.use_reg ? 1 : 0
  secret      = google_secret_manager_secret.registry[0].id
  secret_data = var.registry_password
}

resource "google_artifact_registry_repository" "ghcr" {
  repository_id = "${var.name}-ghcr"
  location      = var.region
  format        = "DOCKER"
  mode          = "REMOTE_REPOSITORY"
  description   = "Pull-through cache for the Credential Gateway image"
  labels        = var.labels

  remote_repository_config {
    docker_repository {
      custom_repository {
        uri = "https://ghcr.io"
      }
    }
    dynamic "upstream_credentials" {
      for_each = local.use_reg ? [1] : []
      content {
        username_password_credentials {
          username                = var.registry_username
          password_secret_version = google_secret_manager_secret_version.registry[0].name
        }
      }
    }
  }
  depends_on = [google_project_service.api]
}

# ── The service ─────────────────────────────────────────────────────────────

resource "google_cloud_run_v2_service" "svc" {
  for_each            = local.services
  name                = "${var.name}-${each.key}"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false
  labels              = var.labels

  template {
    service_account = google_service_account.run.email
    timeout         = "${each.value.timeout}s"

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    max_instance_request_concurrency = var.concurrency

    volumes {
      name = "cfg"
      secret {
        secret       = google_secret_manager_secret.files.secret_id
        default_mode = 292 # 0444
        dynamic "items" {
          for_each = { for k, v in google_secret_manager_secret_version.file : k => v if k != "ccgateway.conf" }
          content {
            path    = items.key
            version = items.value.version
          }
        }
        # ccgateway.conf is the one file that differs between the two services.
        items {
          path    = "ccgateway.conf"
          version = each.key == "ccp" ? google_secret_manager_secret_version.file["ccgateway.conf"].version : try(google_secret_manager_secret_version.mcp_config[0].version, "")
        }
      }
    }

    containers {
      image   = local.pull_image
      command = ["/ccgateway"]
      args    = ["-config", "/etc/ccgateway/ccgateway.conf"]

      ports {
        container_port = 8443
      }

      resources {
        # Instance-based billing: the gateway watches its config and writes its audit
        # trail outside any request, which request-based CPU would throttle.
        cpu_idle = false
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
      }

      volume_mounts {
        name       = "cfg"
        mount_path = "/etc/ccgateway"
      }

      # Providers that only take a variable NAME (Password Safe api_key_env) get one
      # from the matching secret version; the value never appears in the service spec.
      dynamic "env" {
        for_each = var.secret_env
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.files.secret_id
              version = google_secret_manager_secret_version.file[env.value].version
            }
          }
        }
      }

      # Cloud Run can only probe the serving port, not the ops listener on 8081. The
      # gateway answers GET /healthz on the CCP port, which is its documented liveness check.
      dynamic "startup_probe" {
        for_each = each.value.http ? [1] : []
        content {
          http_get {
            path = "/healthz"
            port = 8443
          }
          period_seconds    = 3
          failure_threshold = 20
        }
      }
      dynamic "liveness_probe" {
        for_each = each.value.http ? [1] : []
        content {
          http_get {
            path = "/healthz"
            port = 8443
          }
          period_seconds = 30
        }
      }
      dynamic "startup_probe" {
        for_each = each.value.http ? [] : [1]
        content {
          tcp_socket {
            port = 8443
          }
          period_seconds    = 3
          failure_threshold = 20
        }
      }
    }
  }

  depends_on = [
    google_secret_manager_secret_iam_member.read,
    google_artifact_registry_repository.ghcr,
  ]
}

resource "google_cloud_run_v2_service_iam_member" "public" {
  for_each = var.allow_unauthenticated ? local.services : {}
  name     = google_cloud_run_v2_service.svc[each.key].name
  location = var.region
  role     = "roles/run.invoker"
  member   = "allUsers"
}

output "resource_id" {
  value = google_cloud_run_v2_service.svc["ccp"].id
}

output "ccp_url" {
  value = google_cloud_run_v2_service.svc["ccp"].uri
}

output "mcp_url" {
  value = var.mcp_enabled ? google_cloud_run_v2_service.svc["mcp"].uri : ""
}

# No proxy on Cloud Run; empty so the dashboard's row shows none.
output "proxy_host" {
  value = ""
}

output "proxy_port" {
  value = ""
}
