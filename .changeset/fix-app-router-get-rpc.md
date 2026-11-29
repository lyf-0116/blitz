---
"@blitzjs/rpc": patch
---

Fix app router RPC endpoints (rpcAppHandler) returning 500 for GET queries.

- The app router handler now parses the request by HTTP method: POST reads a
  JSON body, while GET reads `params`/`meta` from the URL query string instead
  of calling `req.json()` on a body-less GET request or reading the route
  segment params.
- The RPC client builds a fresh URL per request and no longer leaves stale
  `params`/`meta` query params on the module-level URL when a GET is made with
  empty params.
- App router responses now send `Content-Type: application/json`, finish the
  request via `rpcLogger.postResponse()`, and keep the error contract as HTTP
  200 with the error in the response body (status codes stay in logs/error
  objects) so the client does not drop the error into `response.statusText`.
