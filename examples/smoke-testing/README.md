# Example: Smoke testing with lifecycle hooks

Runs a smoke test Lambda against the new tasks before production traffic is shifted.

1. ECS starts the new (green) tasks and routes the **test listener** (`:8443`) to them.
2. At `POST_TEST_TRAFFIC_SHIFT`, ECS invokes the smoke test Lambda with `details` as input.
3. The Lambda calls the service through the test listener and returns `SUCCEEDED` or `FAILED`.
4. On `SUCCEEDED`, production traffic shifts. On `FAILED` (or timeout), ECS rolls back.

The module creates the IAM role ECS uses to invoke the Lambda.

See [docs/smoke-tests-using-lifecycle-hooks.md](../../docs/smoke-tests-using-lifecycle-hooks.md).
