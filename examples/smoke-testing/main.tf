locals {
  name_prefix  = "infrademo"
  service_name = "my-webapp"

  // The test listener routes to the new (green) tasks before production traffic is shifted
  test_base_url = "https://${module.metadata.dns.domain_name}:8443/${local.service_name}"
}

module "metadata" {
  source = "github.com/nsbno/terraform-aws-account-metadata?ref=1.1.0"
}

//
// Smoke test Lambda
//
// See src/smoke_test.mjs for example code.
// Calls the test listener and returns `{ "hookStatus": "SUCCEEDED" | "FAILED" | "IN_PROGRESS" }` to ECS.
//
data "vy_lambda_artifact" "smoke_test" {
  github_repository_name = "infrademo-demo-app"
  path                   = "smoke-test"
}

module "smoke_test" {
  source = "github.com/nsbno/terraform-aws-lambda?ref=2.3.1"

  service_name   = local.service_name
  component_name = "smoke-test"

  artifact_type = "s3"
  artifact      = data.vy_lambda_artifact.smoke_test

  runtime = "python3.12"
  handler = "smoke_test.handler"
  timeout = 60

  // VPC configuration excluded in this example.
  // Make sure to add it if the ALB is running in a private subnet,
  // or if you want to control where the smoke test traffic originates from
}

//
// ECS Configuration
//

data "aws_ecs_cluster" "main" {
  cluster_name = "${local.name_prefix}-cluster"
}

data "vy_ecs_image" "this" {
  github_repository_name = "infrademo-demo-app"
  ecr_repository_name    = "infrademo-demo-repo"
}

module "service" {
  source = "../../"

  service_name = local.service_name

  // Lifecycle works better with BLUE_GREEN, LINEAR or CANARY
  deployment_configuration_strategy = "BLUE_GREEN"

  vpc_id             = module.metadata.network.vpc_id
  private_subnet_ids = module.metadata.network.private_subnet_ids
  cluster_id         = data.aws_ecs_cluster.main.id

  application_container = {
    name     = "main"
    image    = data.vy_ecs_image.this
    port     = 80
    protocol = "HTTP"
  }

  lb_listeners = [{
    listener_arn      = module.metadata.load_balancer.https_listener_arn
    test_listener_arn = module.metadata.load_balancer.https_test_listener_arn
    security_group_id = module.metadata.load_balancer.security_group_id
    conditions = [{
      path_pattern = "/${local.service_name}/*"
    }]
  }]

  deployment_lifecycle_hooks = [{
    // Test traffic now reaches the new tasks, production traffic does not.
    // A failing smoke test rolls back before any user is affected
    stages     = ["POST_TEST_TRAFFIC_SHIFT"]
    target_arn = module.smoke_test.lambda_arn

    // Passed to the Lambda as `executionDetails.hookDetails`
    // see src/smoke_test.mjs for a code example
    details = jsonencode({
      baseUrl = local.test_base_url
      path    = "/health"
    })
  }]
}
