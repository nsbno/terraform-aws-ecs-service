# Service preconditions to ensure that the user doesn't try combinations we want to avoid.
resource "terraform_data" "no_launch_type_and_spot" {
  lifecycle {
    precondition {
      condition     = !var.use_spot || var.launch_type == "FARGATE"
      error_message = "use_spot and launch_type are mutually exclusive"
    }
  }
}

resource "terraform_data" "datadog_and_instrumentation_runtime" {
  lifecycle {
    precondition {
      condition     = !(var.enable_datadog != (var.datadog_instrumentation_runtime != null))
      error_message = "enable_datadog and datadog_instrumentation_runtime must both be set together"
    }
  }
}

resource "terraform_data" "canary_requires_configuration" {
  lifecycle {
    precondition {
      // Opposed to Linear we don't want to make any assumptions about a service for Canary deployments
      condition     = var.deployment_configuration_strategy != "CANARY" || var.canary_deployment_configuration != null
      error_message = "When CANARY deployment strategy is set, you must configure `canary_deployment_configuration`"
    }
  }
}
