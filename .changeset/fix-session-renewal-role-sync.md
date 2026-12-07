---
"@blitzjs/auth": patch
---

Fix session renewal so a role change synced via `setPublicDataForUser` no
longer triggers an endless renew loop on every request.

- When the persisted `publicData` differs from the fingerprint embedded in the
  session token, the server now re-signs the token with the current
  publicData and persists the matching `hashedSessionToken` in the same
  update, then re-issues the session/CSRF/publicData cookies. The new token
  is derived deterministically from the current token so concurrent renewals
  converge to identical credentials.
- Renewal now also runs for read-only GET requests near the rolling-expiry
  threshold and re-issues cookies with the extended lifetime, so users only
  browsing lists are not logged out when the idle window elapses.
- In the React Server Components context (`getBlitzContext`), where refreshed
  `Set-Cookie` headers cannot reach the browser, renewal only slides the
  persisted expiry and never rotates the token checksum, preventing a
  client/server checksum mismatch that would force a logout.
- Anonymous sessions and cross-device role sync keep their existing behavior.
