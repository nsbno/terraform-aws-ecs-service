Deployment strategies
===

AWS ECS Supports several different [Deployment Strategies (AWS Docs)](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs_service-options.html), giving different stability guarantees and varying complexity.

Here are those we support, and which one is default:

| Strategy   | Description  |
|---|---|
| **[Rolling](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-type-ecs.html)** (default) | Creates new Tasks one by one, and immediately routes traffic to them. Assuming health checks succeed. Great for most applications, and the least complex alternative  |
| **[Blue-green](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-type-blue-green.html)**  | Reduces downtime and risk by running two identical production environments called blue and green. You're able to verify the new revision before any traffic is routed to it, and ability to immediately rollback. Traffic shifts from blue to green immediately, which may overload certain applications |
| **[Linear](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-type-linear.html)**  | Gradually shifts traffic from the current production environment to a new environment in equal percentage increments over a specified time period. Great for gradual validation, or if you have services that could be overloaded if all traffic is instantly shifted.  |
| **[Canary](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/canary-deployment.html)**  | Shifts a small percentage of traffic to the new service revision first, then shifts the remaining traffic all at once after a specified time period. This allows you to test the new version with a subset of users before full deployment. Great to validate traffic in production against a small percentage of users, before everyone receives it. And smaller blast-radius in case an error is introduced  |


## What do we recommend?

Use the *default* ([Rolling](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-type-ecs.html)) if you can. It is simple and robust, and works for nearly all applications. More complicated strategies are useful for extra critical services, with less fault tolerance, but they also increase the complexity.

> 💡The best improvement you can do for your application, is to **ensure your health checks are stable and accurate**, correctly identifying when your application is not healthy.
> 
> It allows ECS and Application Load Balancer to respond more quickly and efficiently when the application is not healthy. Automatically reducing the impact of any downtimes.

Use **[Blue-green](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-type-blue-green.html)** if you want the ability to *immediately roll back*, and your application can handle the initial spike in traffic. Otherwise, consider **Linear** or **Canary**, if you want an even more controlled rollouts.

For Blue-green, Linear and Canary, we recommend having form for *smoke-test* in the pipeline, before production traffic is shifted it or just afterward. You increase the chances of discovering bugs in the application, even though the health checks are good.

To run smoke-tests the easiest option for is through [ECS Lifecycle Hooks](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-lifecycle-hooks.html), see example [examples/smoke-testing](../examples/smoke-testing).

* Triggered through a Lambda Function that you control
* Works for both public resources and within a private subnet
