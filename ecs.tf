/*
 * ECS Service
 */

locals {
  # ECS Anywhere can't have "awsvpc" as the network mode.
  #
  # Bridge mode is not just a different value here: every container gets its own network
  # namespace and its own IP, so "localhost" no longer reaches the other containers in the
  # task. Both the Datadog Agent and the FireLens log router have to be wired up differently
  # because of it -- see the comments further down.
  network_mode           = var.launch_type == "EXTERNAL" ? "bridge" : "awsvpc"
  is_bridge_network_mode = local.network_mode == "bridge"

  xray_container = var.xray_daemon == true ? [
    {
      name = "aws-otel-collector",
      # Pinned to an exact version + digest. See the comment on datadog_containers below for why.
      image     = "amazon/aws-otel-collector:v0.51.0@sha256:955e240b27d7fd3c7995fd937db4b963975948eb553f656d8c37a564e5b5e07d",
      command   = ["--config=/etc/ecs/${var.xray_daemon_config_path}"]
      essential = true
    }
  ] : []

  # The account alias includes the name of the environment we are in as a suffix
  split_alias       = split("-", data.aws_iam_account_alias.this.account_alias)
  environment_index = length(local.split_alias) - 1
  environment       = local.split_alias[local.environment_index]

  # Outside of Fargate the Agent talks to the local Docker daemon instead of the task
  # metadata endpoint, so it needs these host paths to run its Docker and container checks.
  # Taken from Datadog's ECS-on-EC2 task definition. Declared as task volumes on
  # aws_ecs_task_definition.task_datadog below.
  datadog_agent_host_volumes = {
    datadog-docker-socket = "/var/run/docker.sock"
    datadog-proc          = "/proc/"
    datadog-cgroup        = "/sys/fs/cgroup/"
  }

  datadog_agent_host_mount_points = [
    {
      sourceVolume  = "datadog-docker-socket"
      containerPath = "/var/run/docker.sock"
      readOnly      = true
    },
    {
      sourceVolume  = "datadog-proc"
      containerPath = "/host/proc/"
      readOnly      = true
    },
    {
      sourceVolume  = "datadog-cgroup"
      containerPath = "/host/sys/fs/cgroup/"
      readOnly      = true
    },
  ]

  datadog_containers = var.enable_datadog == true ? [
    {
      name = "datadog-agent",

      // Pinned to an exact version + digest instead of a floating major tag (e.g. `:7`).
      // A `minor`/`patch` bump from a third party can still break or take down services,
      // so we don't want those pulled in automatically. renovate.json opens a PR for
      // every new version instead.
      image             = "public.ecr.aws/datadog/agent:7.79.0@sha256:725041efaf218ce4c93ebe293c3c9a28f74d8a9c08324e887d91222b74755ad0",
      essential         = true,
      cpu               = 64,
      memory_soft_limit = 256,
      memory_hard_limit = 512,

      environment = merge({
        DD_SITE = "datadoghq.eu"

        DD_SERVICE = var.dd_service_name_override != null ? var.dd_service_name_override : var.service_name
        DD_ENV     = local.environment
        DD_TAGS    = local.team_name_tag

        DD_APM_ENABLED            = local.datadog_options.apm_enabled
        DD_APM_FILTER_TAGS_REJECT = "http.useragent:ELB-HealthChecker/2.0 user_agent:ELB-HealthChecker/2.0"
        # Reject anything ending in /health
        DD_APM_FILTER_TAGS_REGEX_REJECT = "http.url:.*\\/health$"
        DD_ECS_TASK_COLLECTION_ENABLED  = "true"

        # DATADOG Startup
        DD_TRACE_STARTUP_LOGS            = local.datadog_options.trace_startup_logs
        DD_TRACE_PARTIAL_FLUSH_MIN_SPANS = local.datadog_options.trace_partial_flush_min_spans
        },
        # ECS_FARGATE puts the Agent in Fargate mode, where it reads container metadata from
        # the task metadata endpoint and skips its Docker check. That is only correct for
        # Fargate/awsvpc tasks -- an ECS Anywhere task runs on a real Docker host, where the
        # Agent should use the socket and host paths in datadog_agent_host_mount_points.
        local.is_bridge_network_mode ? {} : { ECS_FARGATE = "true" },
        # The Agent binds its APM and DogStatsD listeners to loopback only. In awsvpc the
        # whole task shares one network namespace so that is enough, but in bridge mode the
        # application container's traffic arrives on the Agent's bridge IP and is refused
        # unless non-local traffic is allowed.
        local.is_bridge_network_mode ? {
          DD_APM_NON_LOCAL_TRAFFIC       = "true"
          DD_DOGSTATSD_NON_LOCAL_TRAFFIC = "true"
        } : {},
        var.datadog_environment_variables
      ),
      secrets = {
        DD_API_KEY = local.datadog_api_key_secret
      }
      extra_options = local.is_bridge_network_mode ? {
        mountPoints = local.datadog_agent_host_mount_points
      } : {}
      health_check = {
        command     = ["CMD-SHELL", "agent health"]
        interval    = 10
        timeout     = 5
        retries     = 3
        startPeriod = 15
      }
    },
    # Requires an ECS container agent of at least v1.93.0 on the container instance whenever the
    # task runs in bridge mode (launch_type = "EXTERNAL"). Older agents unconditionally pass the
    # fluentd-async-connect log option, which Docker deprecated in 20.10.0 and removed in 28.0.0,
    # so on a modern Docker every container using the awsfirelens driver fails to create with:
    #   CannotCreateContainerError: unknown log opt 'fluentd-async-connect' for fluentd log driver
    # v1.93.0 picks the option based on the Docker server version instead:
    # https://github.com/aws/amazon-ecs-agent/pull/4558
    #
    # Check an instance with:
    #   aws ecs describe-container-instances --cluster <cluster> --container-instances <arn> \
    #     --query 'containerInstances[].versionInfo'
    {
      name = "log-router",
      # Pinned to an exact version + digest. See the comment on datadog_containers above for why.
      image             = "public.ecr.aws/aws-observability/aws-for-fluent-bit:3.4.14@sha256:98fac55f86c10da436a17b4218888fd949e881e7a2e951e86add486904a9de20",
      essential         = true,
      cpu               = 64,
      memory_soft_limit = 256,
      memory_hard_limit = 512,

      extra_options = {
        firelensConfiguration = {
          type = "fluentbit",
          options = {
            enable-ecs-log-metadata = "true",
            config-file-type        = "file",
            config-file-value       = "/fluent-bit/configs/parse-json.conf"
          }
        }
        # Bug: To avoid recreation of the task definition: https://github.com/hashicorp/terraform-provider-aws/pull/41394
        user = "0"

        # The log router must not route its own logs through itself. Overrides the awsfirelens
        # logConfiguration that aws_ecs_task_definition.task_datadog applies to every container.
        #
        # In awsvpc the ECS agent hardcodes the fluentd address to 127.0.0.1, so the router
        # logging to itself is a silent no-op. In bridge mode the agent instead has to resolve
        # the router's own bridge IP, which does not exist yet when the router is being created
        # -- and it refuses to make the router wait for itself. Creating the container then
        # fails with "DockerClientConfigError: unable to get BridgeIP for task in bridge mode",
        # and because the router is essential the whole task dies.
        # See addFirelensContainerDependency() in aws/amazon-ecs-agent agent/api/task/task.go.
        #
        # CloudWatch is also where you want these logs: if FluentBit is broken, its own
        # diagnostics should not depend on FluentBit.
        logConfiguration = {
          logDriver = "awslogs"
          options = {
            "awslogs-group"         = aws_cloudwatch_log_group.main.name
            "awslogs-region"        = data.aws_region.current.region
            "awslogs-stream-prefix" = "log-router"
          }
        }
      }
    }
  ] : null
}

locals {
  existing_java_tool_options = lookup(var.application_container.environment, "JAVA_TOOL_OPTIONS", "")
  existing_node_options      = lookup(var.application_container.environment, "NODE_OPTIONS", "")
  existing_pythonpath        = lookup(var.application_container.environment, "PYTHONPATH", "")

  # The variable each runtime uses to load its tracer.
  instrumentation_env_key = {
    jvm    = "JAVA_TOOL_OPTIONS"
    node   = "NODE_OPTIONS"
    python = "PYTHONPATH"
  }

  # Filter out the selected runtime's variable to avoid duplication
  # It will be handled by autoinstrumentation module with appended values
  filtered_environment_variables = var.datadog_instrumentation_runtime == null ? var.application_container.environment : {
    for k, v in var.application_container.environment : k => v
    if k != local.instrumentation_env_key[var.datadog_instrumentation_runtime]
  }

  // A bit hacky. We're basically replicating var.datadog_options
  // but ensuring that if the user has only partially specified the properties under var.datadog_options
  // we will use the default values for the non-specified ones.
  //
  // If not, all non-specified values becomes `null`. Which we don't want.
  datadog_options = {
    trace_startup_logs            = coalesce(var.datadog_options.trace_startup_logs, false)           # Datadog default is true.
    trace_partial_flush_min_spans = coalesce(var.datadog_options.trace_partial_flush_min_spans, 2000) # Datadog default is 1000.
    profiling_enabled             = coalesce(var.datadog_options.profiling_enabled, false)
    apm_enabled                   = coalesce(var.datadog_options.apm_enabled, true)

    app_protection_enabled                = coalesce(var.datadog_options.app_protection_enabled, false)
    runtime_code_analysis                 = coalesce(var.datadog_options.runtime_code_analysis, false)
    runtime_software_composition_analysis = coalesce(var.datadog_options.runtime_software_composition_analysis, false)
  }
}

module "autoinstrumentation_setup" {
  source = "./modules/autoinstrumentation_setup"

  count = var.datadog_instrumentation_runtime == null ? 0 : 1

  datadog_instrumentation_runtime = var.datadog_instrumentation_runtime

  dd_service           = var.dd_service_name_override != null ? var.dd_service_name_override : var.service_name
  dd_env               = local.environment
  dd_team_tag          = local.team_name_tag
  dd_profiling_enabled = local.datadog_options.profiling_enabled

  dd_runtime_code_analysis                 = local.datadog_options.runtime_code_analysis
  dd_runtime_software_composition_analysis = local.datadog_options.runtime_software_composition_analysis
  dd_app_protection                        = local.datadog_options.app_protection_enabled

  existing_java_tool_options = local.existing_java_tool_options
  existing_node_options      = local.existing_node_options
  existing_pythonpath        = local.existing_pythonpath
}

module "env_vars_to_ssm_parameters" {
  source = "./modules/env_vars_to_ssm_parameters"

  // Only need to create these resources for the Preview environment
  count = var.is_preview_supported == true ? 1 : 0

  service_name           = var.service_name
  task_execution_role_id = aws_iam_role.execution.id

  # Use filtered environment variables (runtime options excluded when using autoinstrumentation)
  environment_variables = local.filtered_environment_variables
  secrets               = var.application_container.secrets
  secrets_to_override   = var.application_container.secrets_to_override
  secrets_from_ssm      = var.application_container.secrets_from_ssm
}

// TODO(fredrik) Remove this moved block in the next release
moved {
  from = module.env_vars_to_ssm_parameters
  to   = module.env_vars_to_ssm_parameters[0]
}

locals {
  # When var.is_preview_supported = true, then all environment vars are converted to SSM parameters, and handled in secrets. Because only secrets support valueFrom
  environment_variables                  = var.is_preview_supported == true ? {} : local.filtered_environment_variables
  autoinstrumented_environment_variables = var.datadog_instrumentation_runtime == null ? {} : module.autoinstrumentation_setup[0].new_environment

  # Some secrets originate from SecretsManager instead of SSM.
  # We should provide some form of first hand support to those as well
  secrets_from_secretsmanager = {
    for key, value in var.application_container.secrets_from_secretsmanager :
    # Make sure we support the structure specified here:
    # https://docs.aws.amazon.com/AmazonECS/latest/developerguide/secrets-envvar-secrets-manager.html
    key => value.json_path != null ? "${value.id}:${value.json_path}::" : value.id
  }

  ssm_secrets = var.is_preview_supported == true ? module.env_vars_to_ssm_parameters[0].ssm_parameter_arns : merge(
    var.application_container.secrets,
    var.application_container.secrets_to_override,
    var.application_container.secrets_from_ssm,
  )

  # The tracer defaults to sending to localhost:8126. In awsvpc the whole task shares one
  # network namespace so that reaches the Agent, but in bridge mode "localhost" is the
  # application container itself and the traces are dropped silently.
  #
  # A Docker link gives the application a resolvable hostname for the Agent without
  # publishing any host ports -- which matters on ECS Anywhere, where several tasks share an
  # instance and would fight over a fixed host port. ECS converts every link into an implicit
  # dependsOn/START, so the Agent is already running before the application starts.
  # See the "Handle ordering for Links" block in aws/amazon-ecs-agent agent/api/task/task.go.
  is_datadog_bridge_wiring_enabled = var.enable_datadog == true && local.is_bridge_network_mode

  datadog_bridge_app_environment = local.is_datadog_bridge_wiring_enabled ? {
    DD_AGENT_HOST = "datadog-agent"
  } : {}

  datadog_bridge_app_links = local.is_datadog_bridge_wiring_enabled ? distinct(concat(
    try(tolist(var.application_container.extra_options.links), []),
    ["datadog-agent"],
  )) : []

  # Override application container keys
  application_container_with_overrides = merge(var.application_container, {
    image = "${var.application_container.image.ecr_repository_uri}:${var.application_container.image.git_sha}"

    environment = merge(
      local.environment_variables,
      local.autoinstrumented_environment_variables,
      local.datadog_bridge_app_environment,
    )
    secrets = merge(local.ssm_secrets, local.secrets_from_secretsmanager)
    extra_options = merge(
      try(module.autoinstrumentation_setup[0].new_extra_options, {}),
      var.application_container.extra_options,
      # Merged last so a caller-supplied links list is extended rather than replaced.
      length(local.datadog_bridge_app_links) == 0 ? {} : { links = local.datadog_bridge_app_links },
    )
    # Extra ports are needed in cases where the Load Balancer Health Check port is different from the application containers normal ports
    extra_ports = try(var.lb_health_check.port, null) != var.application_container.port ? compact([try(var.lb_health_check.port, null)]) : []
  })
  init_container = var.datadog_instrumentation_runtime == null ? [] : [module.autoinstrumentation_setup[0].init_container_definition]

  containers = [
    for container in flatten([
      [local.application_container_with_overrides],
      var.sidecar_containers,
      local.xray_container,
      # We need to handle the case where datadog_containers is null, the variable expects a tuple of two objects
      local.datadog_containers != null ? local.datadog_containers : [null, null],
      local.init_container
      ]) : {
      name    = container.name
      image   = container.image
      command = try(container.command, null)
      # Only the application container is essential
      # Container names have to be unique, so this is guaranteed to be correct.
      essential         = try(container.essential, container.name == var.application_container.name)
      environment       = try(container.environment, {})
      secrets           = try(container.secrets, {})
      port              = try(container.port, null)
      network_protocol  = try(container.network_protocol, "tcp")
      health_check      = try(container.health_check, null)
      cpu               = try(container.cpu, null)
      memory_hard_limit = try(container.memory_hard_limit, null)
      memory_soft_limit = try(container.memory_soft_limit, null)
      stop_timeout      = try(container.stop_timeout, null)
      extra_options     = try(container.extra_options, {})
    } if container != null
  ]

  capacity_provider_strategy_spot = {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
  }
  capacity_provider_strategy_on_demand = {
    capacity_provider = "FARGATE"
    weight            = 1
  }
}


# == Hack for terraform invisible strong typing
#
# This is a workaround for the fact that a variable can't have a ternary
# that returns two objects where the keys are different.
#
# To work around this we conditionally create a task with an AWS logger
# or a Datadog logger.

resource "aws_ecs_task_definition" "task" {
  count = var.enable_datadog == true ? 0 : 1

  # Let Github Actions handle the versioning of the task definition
  track_latest = true
  family       = var.service_name

  container_definitions = jsonencode([
    for container in local.containers : merge({
      name    = container.name
      image   = container.image
      command = container.command
      # Only the application container is essential
      # Container names have to be unique, so this is guaranteed to be correct.
      essential = container.essential
      environment = container.environment == null ? [] : [
        for key, value in container.environment : {
          name  = key
          value = value
        }
      ]
      secrets = container.secrets == null ? [] : [
        for key, value in container.secrets : {
          name      = key
          valueFrom = value
        }
      ]
      portMappings = container.port == null ? [] : concat(
        [for port in concat([container.port], local.application_container_with_overrides.extra_ports) :
          {
            containerPort = tonumber(port)
            hostPort      = tonumber(port)
            protocol      = container.network_protocol
          }
        ]
      )
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group" : aws_cloudwatch_log_group.main.name,
          "awslogs-region" : data.aws_region.current.region,
          "awslogs-stream-prefix" : container.name
        }
      }
      healthCheck       = container.health_check
      stopTimeout       = container.stop_timeout
      cpu               = container.cpu
      memory            = container.memory_hard_limit
      memoryReservation = container.memory_soft_limit

      # Bug: To avoid recreation of the task definition: https://github.com/hashicorp/terraform-provider-aws/pull/41394
      systemControls = []
      volumesFrom    = []
      mountPoints    = []
    }, container.extra_options)
  ])

  execution_role_arn = aws_iam_role.execution.arn
  task_role_arn      = aws_iam_role.task.arn

  requires_compatibilities = [var.launch_type]
  cpu                      = var.cpu
  memory                   = var.memory
  network_mode             = local.network_mode
}

resource "aws_ecs_task_definition" "task_datadog" {
  count = var.enable_datadog == true ? 1 : 0

  # Let Github Actions handle the versioning of the task definition
  track_latest = true
  family       = var.service_name

  container_definitions = jsonencode([
    for container in local.containers : merge({
      name    = container.name
      image   = container.image
      command = container.command
      # Only the application container is essential
      # Container names have to be unique, so this is guaranteed to be correct.
      essential = container.essential
      environment = [
        for key, value in container.environment : {
          name  = key
          value = tostring(value)
        }
      ]
      secrets = [
        for key, value in container.secrets : {
          name      = key
          valueFrom = value
        }
      ]
      portMappings = container.port == null ? [] : concat(
        [for port in concat([container.port], local.application_container_with_overrides.extra_ports) :
          {
            containerPort = tonumber(port)
            hostPort      = tonumber(port)
            protocol      = container.network_protocol
          }
        ]
      )

      logConfiguration = {
        logDriver = "awsfirelens",
        options = {
          Name       = "datadog",
          Host       = "http-intake.logs.datadoghq.eu",
          compress   = "gzip",
          TLS        = "on"
          provider   = "ecs"
          dd_service = var.dd_service_name_override != null ? var.dd_service_name_override : var.service_name,
          # Version tag should be appended dynamically in GitHub Actions
          dd_tags = join(",", compact([local.team_name_tag, "env:${local.environment}", "version:${var.application_container.image.git_sha}"]))
        }
        secretOptions = [
          {
            name      = "apiKey",
            valueFrom = local.datadog_api_key_secret
          }
        ]
      }

      healthCheck       = container.health_check
      stopTimeout       = container.stop_timeout
      cpu               = container.cpu
      memory            = container.memory_hard_limit
      memoryReservation = container.memory_soft_limit
      dockerLabels = {
        "com.datadoghq.tags.service" = var.dd_service_name_override != null ? var.dd_service_name_override : var.service_name
        "com.datadoghq.tags.env"     = local.environment
        "com.datadoghq.tags.team"    = var.team_name_override != null ? var.team_name_override : local.team_name
      }

      # Bug: To avoid recreation of the task definition: https://github.com/hashicorp/terraform-provider-aws/pull/41394
      systemControls = []
      volumesFrom    = []
      mountPoints    = []
    }, container.extra_options)
  ])

  execution_role_arn = aws_iam_role.execution.arn
  task_role_arn      = aws_iam_role.task.arn

  requires_compatibilities = [var.launch_type]
  cpu                      = var.cpu
  memory                   = var.memory
  network_mode             = local.network_mode

  dynamic "volume" {
    for_each = var.datadog_instrumentation_runtime != null ? [1] : []

    content {
      configure_at_launch = false
      name                = "datadog-instrumentation-init"
    }
  }

  # Host paths the Agent needs when it is not running in Fargate mode.
  dynamic "volume" {
    for_each = local.is_bridge_network_mode ? local.datadog_agent_host_volumes : {}

    content {
      configure_at_launch = false
      name                = volume.key
      host_path           = volume.value
    }
  }
}

locals {
  task_definition = var.enable_datadog == true ? aws_ecs_task_definition.task_datadog[0] : aws_ecs_task_definition.task[0]
}
# == End of hack ==

locals {
  linear_configuration = var.linear_deployment_configuration != null ? var.linear_deployment_configuration : {
    // Mirrors the structure of var.linear_deployment_configuration
    step_bake_time_minutes = null
    step_percent           = null
  }
}

resource "aws_ecs_service" "service" {
  # Always create a count to ease transition where we had multiple services before
  count = var.service_name != "" ? 1 : 0

  depends_on = [terraform_data.no_launch_type_and_spot]

  name            = var.service_name
  cluster         = var.cluster_id
  task_definition = local.task_definition.arn
  # Desired count will be ignored, configure autoscaling instead if needed.
  desired_count = var.desired_count
  # we use capacity_provider_strategy to set the launch type for Fargate, so we set it to null here.
  launch_type                        = var.use_spot || var.launch_type == "FARGATE" ? null : var.launch_type
  deployment_minimum_healthy_percent = var.deployment_minimum_healthy_percent
  deployment_maximum_percent         = var.deployment_maximum_percent
  health_check_grace_period_seconds  = var.launch_type == "EXTERNAL" ? null : var.health_check_grace_period_seconds
  wait_for_steady_state              = var.wait_for_steady_state
  propagate_tags                     = var.propagate_tags
  enable_execute_command             = var.enable_execute_command
  force_new_deployment               = var.force_new_deployment

  availability_zone_rebalancing = var.availability_zone_rebalancing_enabled ? "ENABLED" : "DISABLED"

  deployment_controller {
    type = var.deployment_controller_type
  }

  deployment_circuit_breaker {
    enable   = var.deployment_circuit_breaker.enable
    rollback = var.deployment_circuit_breaker.rollback
  }

  deployment_configuration {
    strategy             = var.deployment_configuration_strategy
    bake_time_in_minutes = var.rollback_window_in_minutes

    dynamic "canary_configuration" {
      for_each = var.deployment_configuration_strategy == "CANARY" ? [var.canary_deployment_configuration] : []
      content {
        canary_bake_time_in_minutes = canary_configuration.value.bake_time_minutes
        canary_percent              = canary_configuration.value.canary_percent
      }
    }

    dynamic "linear_configuration" {
      // linear_configuration is required by AWS when the strategy is LINEAR,
      // but we provide a simple default configuration for those who don't want to specify anything
      for_each = var.deployment_configuration_strategy == "LINEAR" ? [local.linear_configuration] : []
      content {
        step_bake_time_in_minutes = coalesce(linear_configuration.value.step_bake_time_minutes, 5)
        step_percent              = coalesce(linear_configuration.value.step_percent, 20)
      }
    }

    dynamic "lifecycle_hook" {
      for_each = var.deployment_lifecycle_hooks
      content {
        lifecycle_stages = lifecycle_hook.value.stages
        target_type      = lifecycle_hook.value.target_type
        hook_details     = lifecycle_hook.value.details
        hook_target_arn  = lifecycle_hook.value.target_arn

        role_arn = aws_iam_role.lifecycle_hooks[0].arn

        timeout_configuration {
          action = lifecycle_hook.value.timeout_configuration != null ? lifecycle_hook.value.timeout_configuration.action : null
          timeout_in_minutes = coalesce(
            lifecycle_hook.value.timeout_configuration != null ? lifecycle_hook.value.timeout_configuration.timeout_in_minutes : null,
            45
          )
        }
      }
    }

    // Outdated approach. Use var.deployment_lifecycle_hooks
    dynamic "lifecycle_hook" {
      for_each = var.lifecycle_hooks
      content {
        hook_target_arn  = lifecycle_hook.value.hook_target_arn
        role_arn         = lifecycle_hook.value.role_arn
        lifecycle_stages = lifecycle_hook.value.lifecycle_stages
      }
    }
  }

  # ECS Anywhere doesn't support VPC networking or load balancers.
  # Because of this, we need to make these resources dynamic!
  dynamic "network_configuration" {
    for_each = var.launch_type == "EXTERNAL" ? [] : [0]

    content {
      subnets          = var.private_subnet_ids
      security_groups  = [aws_security_group.ecs_service[0].id]
      assign_public_ip = var.assign_public_ip
    }
  }

  dynamic "load_balancer" {
    for_each = var.launch_type == "EXTERNAL" ? [] : var.lb_listeners

    content {
      container_name   = var.application_container.name
      container_port   = var.application_container.port
      target_group_arn = aws_lb_target_group.service[load_balancer.key].arn

      advanced_configuration {
        alternate_target_group_arn = aws_lb_target_group.secondary[load_balancer.key].arn
        production_listener_rule   = aws_lb_listener_rule.service[load_balancer.key].arn
        role_arn                   = aws_iam_role.infrastructure_for_load_balancers.arn
        test_listener_rule         = aws_lb_listener_rule.replacement[load_balancer.key].arn
      }
    }
  }

  # We set the service as a spot service through setting up the capacity_provider_strategy.
  dynamic "capacity_provider_strategy" {
    # Only use for Fargate launch type
    for_each = var.launch_type != "FARGATE" ? [] : (var.use_spot ? [local.capacity_provider_strategy_spot] : [local.capacity_provider_strategy_on_demand])

    content {
      capacity_provider = capacity_provider_strategy.value.capacity_provider
      weight            = capacity_provider_strategy.value.weight
    }
  }

  # Placement constraints for EC2 and EXTERNAL launch types. Can be used to ensure that services are placed on specific instances.
  dynamic "placement_constraints" {
    for_each = var.placement_constraints

    content {
      type       = placement_constraints.value.type
      expression = placement_constraints.value.expression
    }
  }

  timeouts {
    create = var.ecs_service_timeouts.create
    update = var.ecs_service_timeouts.update
    delete = var.ecs_service_timeouts.delete
  }

  lifecycle {
    ignore_changes = [task_definition, desired_count]
    precondition {
      condition     = !(length(var.placement_constraints) > 0 && var.launch_type == "FARGATE")
      error_message = "Placement constraints are not valid for FARGATE launch type"
    }
  }
}
