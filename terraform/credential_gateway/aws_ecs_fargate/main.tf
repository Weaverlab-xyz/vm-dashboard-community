# Credential Gateway on ECS Fargate.
#
# TWO services from one image (THREE once an MCP server is exposed), as on Azure, because
# the front ends are different load balancers or listeners:
#   * ccp   -- an Application Load Balancer, HTTPS 443 -> 8443 (the CCP-compatible API;
#              TLS ends at the ALB, so the gateway runs ccp.insecure_http behind it)
#   * proxy -- a Network Load Balancer, TCP 3128 -> 3128 (the injecting forward proxy;
#              INTERNAL unless proxy_external is set, and it must never be internet-facing)
#   * mcp   -- the SAME Application Load Balancer, HTTPS 8443 -> 8443 (the reverse proxy for
#              MCP clients that can only be given a URL and a header; only created when
#              mcp_enabled). The load balancer's idle timeout is raised so a stream survives.
#
# Config delivery. ECS cannot mount a secret as a file, but the gateway reads files and
# refuses literal secrets. So every file is a key of one Secrets Manager secret, injected
# as an environment variable into a short-lived init container that writes them into a
# volume shared with the gateway container, which starts only after the init exits 0.
# The values never appear in the task definition, only the secret's ARN and key names.
# A changed file changes the secret version and the service is redeployed with it.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
  required_version = ">= 1.3.0"
}

provider "aws" {
  region = var.region
}

variable "region" {
  type        = string
  description = "AWS region"
}

variable "name" {
  type        = string
  description = "Base name; the services are <name>-ccp and <name>-proxy"
}

variable "image" {
  type        = string
  description = "Full image reference, pinned by version (never :latest)"
  validation {
    condition     = !endswith(var.image, ":latest") && can(regex(":", var.image))
    error_message = "Pin the image to a version tag; :latest would change under a redeploy."
  }
}

variable "init_image" {
  type        = string
  default     = "public.ecr.aws/docker/library/busybox:1.36"
  description = "Image of the init container that writes the config files (needs sh and printf)"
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
  description = "Rendered ccgateway.conf for the CCP service"
}

variable "proxy_config" {
  type        = string
  sensitive   = true
  description = "Rendered ccgateway.conf for the proxy service"
}

variable "mcp_enabled" {
  type        = bool
  default     = false
  description = "Create the third service that serves the gateway's reverse proxy (gateway 26.2.0 or later)"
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
  description = "File name -> content, written into BOTH services: connector YAML and secret files"
}

variable "secret_env" {
  type        = map(string)
  default     = {}
  description = "ENV_NAME -> name of a common_files entry to expose as that variable"
}

variable "min_replicas" {
  type        = number
  default     = 1
  description = "Fewest tasks per service. Autoscaling never goes below this."
}

variable "max_replicas" {
  type        = number
  default     = 2
  description = "Most tasks per service. The dashboard also writes this to the gateway's fleet_size."
}

variable "cpu_target" {
  type        = number
  default     = 60
  description = "Average CPU percentage the autoscaler holds each service at"
  validation {
    condition     = var.cpu_target >= 10 && var.cpu_target <= 90
    error_message = "cpu_target must be between 10 and 90."
  }
}

variable "certificate_arn" {
  type        = string
  description = "ACM certificate for the CCP load balancer's HTTPS listener. Required: caller tokens must never cross the network in clear."
}

variable "ccp_allowed_cidrs" {
  type        = list(string)
  default     = []
  description = "Source CIDRs allowed to reach the CCP load balancer. Empty = anywhere."
}

variable "proxy_external" {
  type        = bool
  default     = false
  description = "Make the proxy load balancer internet-facing. It must never be."
}

variable "vpc_id" {
  type        = string
  default     = ""
  description = "Empty uses the region's default VPC"
}

variable "subnet_ids" {
  type        = list(string)
  default     = []
  description = "Subnets for tasks and load balancers (at least two AZs). Empty uses the default VPC's subnets."
}

variable "assign_public_ip" {
  type        = bool
  default     = true
  description = "Tasks need a route to ghcr.io, Secrets Manager and the credential provider. True suits the default VPC; set false behind a NAT."
}

variable "tags" {
  type    = map(string)
  default = {}
}

data "aws_vpc" "this" {
  id      = var.vpc_id == "" ? null : var.vpc_id
  default = var.vpc_id == "" ? true : null
}

data "aws_subnets" "default" {
  count = length(var.subnet_ids) == 0 ? 1 : 0
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.this.id]
  }
}

locals {
  vpc_id     = data.aws_vpc.this.id
  subnet_ids = length(var.subnet_ids) > 0 ? var.subnet_ids : data.aws_subnets.default[0].ids
  use_reg    = var.registry_username != ""

  # Stable index per file: env names cannot carry a file name, but the (non-secret) name
  # list is baked into the init command.
  file_names = sort(nonsensitive(keys(var.common_files)))
  index      = { for i, n in local.file_names : n => "F${i}" }

  apps = merge(
    {
      ccp   = { config = var.ccp_config, port = 8443 }
      proxy = { config = var.proxy_config, port = 3128 }
    },
    var.mcp_enabled ? { mcp = { config = var.mcp_config, port = 8443 } } : {},
  )

  target_groups = merge(
    {
      ccp   = aws_lb_target_group.ccp.arn
      proxy = aws_lb_target_group.proxy.arn
    },
    var.mcp_enabled ? { mcp = aws_lb_target_group.mcp[0].arn } : {},
  )

  init_script = join("; ", concat(
    ["mkdir -p /cfg"],
    [for n in local.file_names : "printf '%s' \"$${${local.index[n]}}\" > /cfg/${n}"],
    ["printf '%s' \"$${CONFIG}\" > /cfg/ccgateway.conf", "chmod 0444 /cfg/*"],
  ))
}

# ── Config and pull credential ──────────────────────────────────────────────

resource "aws_secretsmanager_secret" "files" {
  for_each                = local.apps
  name_prefix             = "${var.name}-${each.key}-files-"
  recovery_window_in_days = 0
  tags                    = var.tags
}

resource "aws_secretsmanager_secret_version" "files" {
  for_each  = local.apps
  secret_id = aws_secretsmanager_secret.files[each.key].id
  secret_string = jsonencode(merge(
    { for n in local.file_names : local.index[n] => var.common_files[n] },
    { CONFIG = each.value.config },
  ))
}

resource "aws_secretsmanager_secret" "registry" {
  count                   = local.use_reg ? 1 : 0
  name_prefix             = "${var.name}-ghcr-pull-"
  recovery_window_in_days = 0
  tags                    = var.tags
}

resource "aws_secretsmanager_secret_version" "registry" {
  count     = local.use_reg ? 1 : 0
  secret_id = aws_secretsmanager_secret.registry[0].id
  secret_string = jsonencode({
    username = var.registry_username
    password = var.registry_password
  })
}

# ── IAM + logs ──────────────────────────────────────────────────────────────

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name_prefix        = "${var.name}-exec-"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "read_secrets" {
  statement {
    actions = ["secretsmanager:GetSecretValue"]
    resources = concat(
      [for s in aws_secretsmanager_secret.files : s.arn],
      [for s in aws_secretsmanager_secret.registry : s.arn],
    )
  }
}

resource "aws_iam_role_policy" "read_secrets" {
  name   = "read-config"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.read_secrets.json
}

resource "aws_cloudwatch_log_group" "logs" {
  name              = "/ecs/${var.name}"
  retention_in_days = 30
  tags              = var.tags
}

# ── Network ─────────────────────────────────────────────────────────────────

resource "aws_security_group" "alb" {
  name_prefix = "${var.name}-alb-"
  description = "Credential Gateway CCP load balancer"
  vpc_id      = local.vpc_id
  tags        = var.tags

  ingress {
    description = "HTTPS from the allowed callers"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = length(var.ccp_allowed_cidrs) > 0 ? var.ccp_allowed_cidrs : ["0.0.0.0/0"]
  }
  dynamic "ingress" {
    for_each = var.mcp_enabled ? [1] : []
    content {
      description = "HTTPS to the MCP listener from the allowed callers"
      from_port   = 8443
      to_port     = 8443
      protocol    = "tcp"
      cidr_blocks = length(var.ccp_allowed_cidrs) > 0 ? var.ccp_allowed_cidrs : ["0.0.0.0/0"]
    }
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "task" {
  name_prefix = "${var.name}-task-"
  description = "Credential Gateway tasks"
  vpc_id      = local.vpc_id
  tags        = var.tags

  ingress {
    description     = "CCP from its load balancer"
    from_port       = 8443
    to_port         = 8443
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }
  # The proxy's load balancer is internal and keeps the client address, and the ops
  # listener (unauthenticated) is reachable only for health checks: both from inside the VPC.
  ingress {
    description = "Proxy and health checks from inside the VPC"
    from_port   = 3128
    to_port     = 3128
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }
  ingress {
    description = "Ops health checks from inside the VPC"
    from_port   = 8081
    to_port     = 8081
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_lb" "ccp" {
  name_prefix        = "gwc-"
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = local.subnet_ids
  tags               = var.tags

  # Server-sent events are idle between notifications. The default 60 seconds would cut a
  # quiet MCP stream; the gateway's own stream_idle_timeout and max_stream_life are the limits.
  idle_timeout = 3600
}

resource "aws_lb" "proxy" {
  name_prefix        = "gwp-"
  load_balancer_type = "network"
  internal           = !var.proxy_external
  subnets            = local.subnet_ids
  tags               = var.tags
}

# The ops listener is unauthenticated and stays off every listener; the load balancers
# only health-check it. /readyz is 503 until every listener is bound and while draining.
resource "aws_lb_target_group" "ccp" {
  name_prefix = "gwc-"
  port        = 8443
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = local.vpc_id
  tags        = var.tags

  health_check {
    port    = "8081"
    path    = "/readyz"
    matcher = "200"
  }
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_target_group" "proxy" {
  name_prefix = "gwp-"
  port        = 3128
  protocol    = "TCP"
  target_type = "ip"
  vpc_id      = local.vpc_id
  tags        = var.tags

  health_check {
    protocol = "HTTP"
    port     = "8081"
    path     = "/readyz"
    matcher  = "200"
  }
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_listener" "ccp" {
  load_balancer_arn = aws_lb.ccp.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.ccp.arn
  }
}

resource "aws_lb_target_group" "mcp" {
  count       = var.mcp_enabled ? 1 : 0
  name_prefix = "gwm-"
  port        = 8443
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = local.vpc_id
  tags        = var.tags

  health_check {
    port    = "8081"
    path    = "/readyz"
    matcher = "200"
  }
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_listener" "mcp" {
  count             = var.mcp_enabled ? 1 : 0
  load_balancer_arn = aws_lb.ccp.arn
  port              = 8443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.mcp[0].arn
  }
}

resource "aws_lb_listener" "proxy" {
  load_balancer_arn = aws_lb.proxy.arn
  port              = 3128
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.proxy.arn
  }
}

# ── Services ────────────────────────────────────────────────────────────────

resource "aws_ecs_cluster" "this" {
  name = var.name
  tags = var.tags
}

resource "aws_ecs_task_definition" "app" {
  for_each                 = local.apps
  family                   = "${var.name}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  tags                     = var.tags

  volume {
    name = "cfg"
  }

  container_definitions = jsonencode([
    {
      name      = "init"
      image     = var.init_image
      essential = false
      command   = ["sh", "-c", local.init_script]
      secrets = concat(
        [for n in local.file_names : {
          name      = local.index[n]
          valueFrom = "${aws_secretsmanager_secret.files[each.key].arn}:${local.index[n]}::"
        }],
        [{ name = "CONFIG", valueFrom = "${aws_secretsmanager_secret.files[each.key].arn}:CONFIG::" }],
      )
      mountPoints = [{ sourceVolume = "cfg", containerPath = "/cfg", readOnly = false }]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.logs.name
          awslogs-region        = var.region
          awslogs-stream-prefix = "${each.key}-init"
        }
      }
    },
    merge({
      name      = "ccgateway"
      image     = var.image
      essential = true
      command   = ["/ccgateway", "-config", "/etc/ccgateway/ccgateway.conf"]
      dependsOn = [{ containerName = "init", condition = "SUCCESS" }]
      portMappings = [
        { containerPort = each.value.port, protocol = "tcp" },
      ]
      # Providers that only take a variable NAME (Password Safe api_key_env) get one from
      # the matching key; the value never appears in the task definition.
      secrets = [for env, file in var.secret_env : {
        name      = env
        valueFrom = "${aws_secretsmanager_secret.files[each.key].arn}:${local.index[file]}::"
      }]
      mountPoints = [{ sourceVolume = "cfg", containerPath = "/etc/ccgateway", readOnly = true }]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.logs.name
          awslogs-region        = var.region
          awslogs-stream-prefix = each.key
        }
      }
      },
      # A private ghcr package needs a pull credential; the key must be ABSENT, not null,
      # for a public one.
      local.use_reg ? { repositoryCredentials = { credentialsParameter = aws_secretsmanager_secret.registry[0].arn } } : {},
    ),
  ])

  depends_on = [aws_secretsmanager_secret_version.files]
}

resource "aws_ecs_service" "app" {
  for_each        = local.apps
  name            = "${var.name}-${each.key}"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.app[each.key].arn
  desired_count   = var.min_replicas
  launch_type     = "FARGATE"
  tags            = var.tags

  # The autoscaler owns the count once the service exists; without this every re-apply
  # (a caller or connector changed) would reset a scaled-out service to its minimum.
  lifecycle {
    ignore_changes = [desired_count]
  }

  network_configuration {
    subnets          = local.subnet_ids
    security_groups  = [aws_security_group.task.id]
    assign_public_ip = var.assign_public_ip
  }

  load_balancer {
    target_group_arn = local.target_groups[each.key]
    container_name   = "ccgateway"
    container_port   = each.value.port
  }

  depends_on = [aws_lb_listener.ccp, aws_lb_listener.proxy, aws_lb_listener.mcp, aws_iam_role_policy.read_secrets]
}

# Target tracking on average CPU, for both services (the proxy sits behind a network load
# balancer, which has no request metric). Scale out fast, scale in slowly: a task that is
# replaced drops its in-flight connections. The first use creates the Application Auto
# Scaling service-linked role, which needs iam:CreateServiceLinkedRole once per account.
resource "aws_appautoscaling_target" "app" {
  for_each           = local.apps
  service_namespace  = "ecs"
  scalable_dimension = "ecs:service:DesiredCount"
  resource_id        = "service/${aws_ecs_cluster.this.name}/${aws_ecs_service.app[each.key].name}"
  min_capacity       = var.min_replicas
  max_capacity       = var.max_replicas
}

resource "aws_appautoscaling_policy" "cpu" {
  for_each           = local.apps
  name               = "${var.name}-${each.key}-cpu"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = aws_appautoscaling_target.app[each.key].service_namespace
  scalable_dimension = aws_appautoscaling_target.app[each.key].scalable_dimension
  resource_id        = aws_appautoscaling_target.app[each.key].resource_id

  target_tracking_scaling_policy_configuration {
    target_value       = var.cpu_target
    scale_out_cooldown = 60
    scale_in_cooldown  = 300
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}

output "resource_id" {
  value = aws_ecs_service.app["ccp"].id
}

output "ccp_url" {
  value = "https://${aws_lb.ccp.dns_name}"
}

output "proxy_host" {
  value = aws_lb.proxy.dns_name
}

output "mcp_url" {
  value = var.mcp_enabled ? "https://${aws_lb.ccp.dns_name}:8443" : ""
}

output "proxy_port" {
  value = 3128
}
