# Credential Gateway on Azure Container Apps.
#
# TWO apps from one image (THREE once an MCP server is exposed), because Container Apps
# gives an app ONE primary ingress and the gateway has front ends with different transports:
#   * ccp   -- HTTP ingress -> 8443 (the CCP-compatible API; TLS is terminated by the
#              platform, so the gateway runs ccp.insecure_http behind it)
#   * proxy -- TCP ingress  -> 3128 (the injecting forward proxy; raw TCP, NEVER
#              internet-facing by default: external_enabled is false)
#   * mcp   -- HTTP ingress -> 8443 (the reverse proxy for MCP clients that can only be
#              given a URL and a header; only created when mcp_enabled). The platform
#              ends a request after about four minutes, so a long stream reconnects.
# Each app mounts its own rendered config (ccgateway.conf) plus the shared connector
# files and secret files. Every file is a Container Apps secret mounted as a file, which
# is what the gateway wants: it refuses literal secrets and reads *_file references.
# connectors_dir loads only *.yaml/*.yml, so the config and secret files beside the
# connectors are ignored by that scan -- keep their names off those extensions.

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }
  required_version = ">= 1.3.0"
}

provider "azurerm" {
  features {}
}

variable "resource_group_name" {
  type        = string
  description = "Existing resource group for the environment and both apps"
}

variable "location" {
  type        = string
  description = "Azure region"
}

variable "name" {
  type        = string
  description = "Base name; the apps are <name>-ccp and <name>-proxy"
}

variable "image" {
  type        = string
  description = "Full image reference, pinned by version (never :latest)"
  validation {
    condition     = !endswith(var.image, ":latest") && can(regex(":", var.image))
    error_message = "Pin the image to a version tag; :latest would change under a redeploy."
  }
}

variable "registry_server" {
  type    = string
  default = "ghcr.io"
}

variable "registry_username" {
  type        = string
  default     = ""
  description = "Pull credential. Empty means the image is public."
}

variable "registry_password" {
  type      = string
  default   = ""
  sensitive = true
}

variable "ccp_config" {
  type        = string
  sensitive   = true
  description = "Rendered ccgateway.conf for the CCP app"
}

variable "proxy_config" {
  type        = string
  sensitive   = true
  description = "Rendered ccgateway.conf for the proxy app"
}

variable "mcp_enabled" {
  type        = bool
  default     = false
  description = "Create the third app that serves the gateway's reverse proxy (gateway 26.2.0 or later)"
}

variable "mcp_config" {
  type        = string
  sensitive   = true
  default     = ""
  description = "Rendered ccgateway.conf for the MCP app"
}

variable "common_files" {
  type        = map(string)
  sensitive   = true
  default     = {}
  description = "File name -> content, mounted in BOTH apps: connector YAML and secret files (tokens, API keys)"
}

variable "secret_env" {
  type        = map(string)
  default     = {}
  description = "ENV_NAME -> name of a common_files secret to expose as that variable"
}

variable "min_replicas" {
  type    = number
  default = 1
}

variable "max_replicas" {
  type    = number
  default = 2
}

variable "ccp_allowed_cidrs" {
  type        = list(string)
  default     = []
  description = "Ingress allow-list for the CCP app. Empty = open to anywhere that can reach the environment; the dashboard fills this from its own egress addresses."
}

variable "proxy_external" {
  type        = bool
  default     = false
  description = "Expose the proxy outside the environment. Needs a VNet-integrated environment, and the proxy must never be internet-facing."
}

variable "environment_id" {
  type        = string
  default     = ""
  description = "Existing Container Apps environment. Empty creates one."
}

variable "infrastructure_subnet_id" {
  type    = string
  default = ""
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  create_env = var.environment_id == ""
  env_id     = local.create_env ? azurerm_container_app_environment.env[0].id : var.environment_id
  use_reg    = var.registry_username != ""

  apps = merge(
    {
      ccp   = { config = var.ccp_config, port = 8443, transport = "http", external = true, allow = true }
      proxy = { config = var.proxy_config, port = 3128, transport = "tcp", external = var.proxy_external, allow = false }
    },
    var.mcp_enabled ? {
      mcp = { config = var.mcp_config, port = 8443, transport = "http", external = true, allow = true }
    } : {},
  )
}

resource "azurerm_log_analytics_workspace" "logs" {
  count               = local.create_env ? 1 : 0
  name                = "${var.name}-logs"
  location            = var.location
  resource_group_name = var.resource_group_name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = var.tags
}

resource "azurerm_container_app_environment" "env" {
  count                      = local.create_env ? 1 : 0
  name                       = "${var.name}-env"
  location                   = var.location
  resource_group_name        = var.resource_group_name
  log_analytics_workspace_id = azurerm_log_analytics_workspace.logs[0].id
  infrastructure_subnet_id   = var.infrastructure_subnet_id == "" ? null : var.infrastructure_subnet_id
  tags                       = var.tags
}

resource "azurerm_container_app" "app" {
  for_each                     = local.apps
  name                         = "${var.name}-${each.key}"
  container_app_environment_id = local.env_id
  resource_group_name          = var.resource_group_name
  revision_mode                = "Single"
  tags                         = var.tags

  dynamic "registry" {
    for_each = local.use_reg ? [1] : []
    content {
      server               = var.registry_server
      username             = var.registry_username
      password_secret_name = "registry-password"
    }
  }

  dynamic "secret" {
    for_each = local.use_reg ? [1] : []
    content {
      name  = "registry-password"
      value = var.registry_password
    }
  }

  # One Container Apps secret per file, mounted as a file of the same name.
  dynamic "secret" {
    for_each = nonsensitive(toset(keys(var.common_files)))
    content {
      name  = secret.value
      value = var.common_files[secret.value]
    }
  }

  secret {
    name  = "ccgateway.conf"
    value = each.value.config
  }

  template {
    min_replicas = var.min_replicas
    max_replicas = var.max_replicas

    volume {
      name         = "cfg"
      storage_type = "Secret"
    }

    container {
      name    = "ccgateway"
      image   = var.image
      cpu     = 0.5
      memory  = "1Gi"
      command = ["/ccgateway"]
      args    = ["-config", "/etc/ccgateway/ccgateway.conf"]

      volume_mounts {
        name = "cfg"
        path = "/etc/ccgateway"
      }

      # Providers that only take a variable NAME (Password Safe api_key_env) get one
      # from the secret of the same file; the value never appears in the app spec.
      dynamic "env" {
        for_each = var.secret_env
        content {
          name        = env.key
          secret_name = env.value
        }
      }

      # The ops listener is unauthenticated and stays off ingress; probes reach it
      # in-pod. /readyz is 503 until every listener is bound and again while draining.
      liveness_probe {
        transport = "HTTP"
        port      = 8081
        path      = "/healthz"
      }
      readiness_probe {
        transport = "HTTP"
        port      = 8081
        path      = "/readyz"
      }
    }
  }

  ingress {
    target_port                = each.value.port
    transport                  = each.value.transport
    exposed_port               = each.value.transport == "tcp" ? each.value.port : null
    external_enabled           = each.value.external
    allow_insecure_connections = false

    dynamic "ip_security_restriction" {
      for_each = each.value.allow ? var.ccp_allowed_cidrs : []
      content {
        name             = "allow-${replace(replace(ip_security_restriction.value, "/", "-"), ".", "-")}"
        action           = "Allow"
        ip_address_range = ip_security_restriction.value
      }
    }

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }
}

output "resource_id" {
  value = azurerm_container_app.app["ccp"].id
}

output "mcp_url" {
  value = var.mcp_enabled ? "https://${azurerm_container_app.app["mcp"].ingress[0].fqdn}" : ""
}

output "proxy_resource_id" {
  value = azurerm_container_app.app["proxy"].id
}

output "ccp_url" {
  value = "https://${azurerm_container_app.app["ccp"].ingress[0].fqdn}"
}

output "proxy_host" {
  value = azurerm_container_app.app["proxy"].ingress[0].fqdn
}

output "proxy_port" {
  value = 3128
}

output "environment_id" {
  value = local.env_id
}
