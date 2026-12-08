/**
 * Simple smoke-test setup by using ECS Deployment Lifecycle Hooks.
 * Just calls `GET /health` against `baseUrl`.
 *
 * If you want to test against the Application Load Balancer's test listener
 * the baseUrl should be something similar to https://<domain>:8443/my-webapp/health,
 * note the port number `8443` (points to the test-listener, uses same TLS certificate)
 *
 * If the function returns FAILED the Deployment is aborted and rolled back.
 * */
export const handler = async (event) => {
  const raw = event.executionDetails?.hookDetails ?? {};
  const { baseUrl, path = "/health" } = typeof raw === "string" ? JSON.parse(raw) : raw;
  const url = `${baseUrl}${path}`;

  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(5000) });
    console.log(`GET ${url} -> ${response.status}`);

    return { hookStatus: response.ok ? "SUCCEEDED" : "FAILED" };
  } catch (error) {
    console.error(`GET ${url} failed`, error);
    return { hookStatus: "FAILED" };
  }
};
