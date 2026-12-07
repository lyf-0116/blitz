import {describe, expect, it, beforeEach, vi} from "vitest"
import {Writable} from "stream"
import {fromBase64} from "b64-lite"
import {getSession, setPublicDataForUser} from "./auth-sessions"
import {hash256} from "./auth-utils"
import type {SessionConfigMethods, SessionModel} from "../shared/types"

const PREFIX = "auth-renewal-test"
const SESSION_COOKIE = `${PREFIX}_sSessionToken`
const CSRF_COOKIE = `${PREFIX}_sAntiCsrfToken`
const PUBLIC_DATA_COOKIE = `${PREFIX}_sPublicDataToken`
const ANON_COOKIE = `${PREFIX}_sAnonymousSessionToken`

class MockServerResponse extends Writable {
  private headerMap = new Map<string, string | string[]>()
  blitzCtx: any = {}

  getHeader(name: string) {
    return this.headerMap.get(name.toLowerCase())
  }

  setHeader(name: string, value: string | string[]) {
    this.headerMap.set(name.toLowerCase(), value)
  }

  getSetCookie(): string[] {
    const value = this.headerMap.get("set-cookie")
    return Array.isArray(value) ? value : value ? [value] : []
  }

  _write(_chunk: unknown, _encoding: string, callback: (error?: Error | null) => void): void {
    callback()
  }
}

// Values in the returned jar are exactly what the browser would send on the
// wire (cookie.serialize percent-encodes base64 padding etc.).
function parseSetCookie(cookieStrings: string[]): Record<string, string> {
  const jar: Record<string, string> = {}
  for (const cookieString of cookieStrings) {
    const firstPair = cookieString.split(";")[0] ?? ""
    const separator = firstPair.indexOf("=")
    if (separator > -1) {
      const name = firstPair.slice(0, separator).trim()
      const value = firstPair.slice(separator + 1).trim()
      if (name) jar[name] = value
    }
  }
  return jar
}

function mergeJar(...jars: Array<Record<string, string>>): Record<string, string> {
  return Object.assign({}, ...jars)
}

function jarToCookieHeader(jar: Record<string, string>): string {
  return Object.entries(jar)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ")
}

function decodeCookieValue(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

function rawCookie(jar: Record<string, string>, name: string): string {
  return decodeCookieValue(jar[name] ?? "")
}

function csrfFromJar(jar: Record<string, string>): string {
  return rawCookie(jar, CSRF_COOKIE)
}

function decodeSessionToken(token: string) {
  const [handle, id, hashedPublicData, version] = fromBase64(token).split(";") as [
    string,
    string,
    string,
    string,
  ]
  return {handle, id, hashedPublicData, version}
}

function cookieExpiry(cookieString: string): number | null {
  const match = cookieString.match(/Expires=([^;]+)/i)
  return match?.[1] ? new Date(match[1]).getTime() : null
}

interface LoginDevice {
  jar: Record<string, string>
  csrfToken: string
  sessionToken: string
  handle: string
}

class SessionTestHarness {
  readonly rows = new Map<string, SessionModel>()
  readonly updateSession = vi.fn(async (handle: string, patch: Partial<SessionModel>) => {
    const row = this.rows.get(handle)
    if (!row) return undefined
    Object.assign(row, patch)
    return row
  })
  readonly createSession = vi.fn(async (session: SessionModel) => {
    this.rows.set(session.handle as string, {...session})
    return session
  })

  constructor(private readonly sessionExpiryMinutes = 30 * 24 * 60) {
    const storage: SessionConfigMethods = {
      getSession: async (handle) => {
        const row = this.rows.get(handle)
        // Return a snapshot so concurrent reads behave like a real DB round-trip
        return row ? {...row} : null
      },
      getSessions: async (userId) =>
        [...this.rows.values()].filter((row) => row.userId === userId).map((row) => ({...row})),
      createSession: this.createSession,
      updateSession: this.updateSession,
      deleteSession: async (handle) => {
        this.rows.delete(handle)
        return undefined
      },
    }

    ;(globalThis as any).__BLITZ_SESSION_COOKIE_PREFIX = PREFIX
    ;(globalThis as any).sessionConfig = {
      method: "essential",
      sessionExpiryMinutes: this.sessionExpiryMinutes,
      anonSessionExpiryMinutes: 5 * 365 * 24 * 60,
      sameSite: "lax",
      secureCookies: false,
      domain: undefined,
      isAuthorized: () => true,
      publicDataKeysToSyncAcrossSessions: ["role", "roles"],
      ...storage,
    }
    process.env.SESSION_SECRET_KEY = "test-secret-key-at-least-32-chars-long!!"
  }

  async login(role = "user", userId: number | string = 1): Promise<LoginDevice> {
    const response = new MockServerResponse()
    const anonymousSession = await getSession({method: "GET", headers: {}} as any, response as any)
    await anonymousSession.$create({userId, role})

    const jar = parseSetCookie(response.getSetCookie())
    const sessionToken = rawCookie(jar, SESSION_COOKIE)
    expect(sessionToken, "login should set the session cookie").toBeTruthy()
    return {
      jar,
      csrfToken: csrfFromJar(jar),
      sessionToken,
      handle: decodeSessionToken(sessionToken).handle,
    }
  }

  async request(
    jar: Record<string, string>,
    options: {method?: string; csrfToken?: string; isRsc?: boolean} = {},
  ) {
    const method = options.method ?? "POST"
    const headers: Record<string, string> = {cookie: jarToCookieHeader(jar)}
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS" && options.csrfToken) {
      headers["anti-csrf"] = options.csrfToken
    }
    const request = {method, headers}

    if (options.isRsc) {
      const session = await getSession(request as any, null as never, true)
      return {session, response: null as MockServerResponse | null}
    }

    const response = new MockServerResponse()
    const session = await getSession(request as any, response as any)
    return {session, response}
  }

  jarFromResponse(jar: Record<string, string>, response: MockServerResponse | null) {
    return mergeJar(jar, response ? parseSetCookie(response.getSetCookie()) : {})
  }

  row(handle: string): SessionModel {
    const row = this.rows.get(handle)
    expect(row, `session row ${handle} should exist`).toBeTruthy()
    return row!
  }

  onlyRow(): SessionModel {
    expect(this.rows.size).toBe(1)
    return [...this.rows.values()][0]!
  }
}

describe("session renewal and role sync", () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it("converges after a cross-device role change instead of renewing on every refresh", async () => {
    const harness = new SessionTestHarness()
    const device = await harness.login("user")
    const originalToken = device.sessionToken

    // Operations changes the role through the cross-device sync entry point.
    await setPublicDataForUser(1, {role: "admin"})
    expect(harness.updateSession).toHaveBeenCalledTimes(1)
    expect(harness.row(device.handle).publicData).toBe(JSON.stringify({userId: 1, role: "admin"}))

    // The user refreshes / makes a request while the browser still holds the old token.
    const first = await harness.request(device.jar, {csrfToken: device.csrfToken})
    expect(first.session.$publicData.role).toBe("admin")
    expect(first.response).not.toBeNull()

    // The renewal must re-sign the token and persist the matching checksum atomically.
    const firstJar = harness.jarFromResponse(device.jar, first.response)
    const renewedToken = rawCookie(firstJar, SESSION_COOKIE)
    expect(renewedToken).not.toBe(originalToken)
    const renewedHandle = decodeSessionToken(renewedToken).handle
    expect(renewedHandle).toBe(device.handle)
    const renewedRow = harness.row(renewedHandle)
    expect(renewedRow.hashedSessionToken).toBe(hash256(renewedToken))
    expect(decodeSessionToken(renewedToken).hashedPublicData).toBe(
      hash256(JSON.stringify({userId: 1, role: "admin"})),
    )

    const renewalCallCount = harness.updateSession.mock.calls.length

    // Every subsequent refresh with the updated cookie jar is a no-op renewal-wise.
    const second = await harness.request(firstJar, {csrfToken: csrfFromJar(firstJar)})
    expect(second.session.userId).toBe(1)
    expect(second.session.$publicData.role).toBe("admin")
    expect(harness.updateSession.mock.calls.length).toBe(renewalCallCount)

    const secondJar = harness.jarFromResponse(firstJar, second.response)
    const third = await harness.request(secondJar, {csrfToken: csrfFromJar(secondJar)})
    expect(third.session.userId).toBe(1)
    expect(third.session.$publicData.role).toBe("admin")
    expect(harness.updateSession.mock.calls.length).toBe(renewalCallCount)

    // The checksum still matches the token the browser now holds (no kick).
    const currentToken = rawCookie(secondJar, SESSION_COOKIE)
    expect(harness.row(decodeSessionToken(currentToken).handle).hashedSessionToken).toBe(
      hash256(currentToken),
    )
  })

  it("syncs the new role to every device/session and converges each one", async () => {
    const harness = new SessionTestHarness()
    const deviceA = await harness.login("user")
    const deviceB = await harness.login("user")
    expect(harness.rows.size).toBe(2)

    await setPublicDataForUser(1, {role: "admin"})
    expect(harness.updateSession).toHaveBeenCalledTimes(2)

    for (const device of [deviceA, deviceB]) {
      const first = await harness.request(device.jar, {csrfToken: device.csrfToken})
      expect(first.session.$publicData.role).toBe("admin")
      const jar = harness.jarFromResponse(device.jar, first.response)
      const followUp = await harness.request(jar, {csrfToken: csrfFromJar(jar)})
      expect(followUp.session.userId).toBe(1)
      expect(followUp.session.$publicData.role).toBe("admin")
      const token = rawCookie(jar, SESSION_COOKIE)
      expect(harness.row(decodeSessionToken(token).handle).hashedSessionToken).toBe(hash256(token))
    }

    // 2 sync writes + 2 one-time re-sign renewals; follow-ups add nothing.
    expect(harness.updateSession).toHaveBeenCalledTimes(4)
  })

  it("renews read-only GET requests near expiry and extends cookie lifetimes", async () => {
    const harness = new SessionTestHarness(60)
    const device = await harness.login("user")
    harness.onlyRow().expiresAt = new Date(Date.now() + 10 * 60 * 1000)

    const callsBefore = harness.updateSession.mock.calls.length
    const getResponse = await harness.request(device.jar, {method: "GET"})

    expect(getResponse.session.userId).toBe(1)
    expect(harness.updateSession.mock.calls.length).toBe(callsBefore + 1)

    const cookies = getResponse.response!.getSetCookie()
    const names = cookies.map((cookie) => cookie.split("=")[0])
    expect(names).toContain(SESSION_COOKIE)
    expect(names).toContain(CSRF_COOKIE)
    expect(names).toContain(PUBLIC_DATA_COOKIE)

    const sessionCookie = cookies.find((cookie) => cookie.startsWith(`${SESSION_COOKIE}=`))!
    const expiry = cookieExpiry(sessionCookie)
    expect(expiry).not.toBeNull()
    expect(expiry! - Date.now()).toBeGreaterThan(55 * 60 * 1000)

    // The sliding window is now full, so the next GET must not renew again.
    const jar = harness.jarFromResponse(device.jar, getResponse.response)
    const secondGet = await harness.request(jar, {method: "GET"})
    expect(secondGet.session.userId).toBe(1)
    expect(harness.updateSession.mock.calls.length).toBe(callsBefore + 1)
  })

  it("does not renew fresh GET requests outside the renewal window", async () => {
    const harness = new SessionTestHarness()
    const device = await harness.login("user")

    const response = await harness.request(device.jar, {method: "GET"})
    expect(response.session.userId).toBe(1)
    expect(harness.updateSession).not.toHaveBeenCalled()
    expect(response.response!.getSetCookie()).toHaveLength(0)
  })

  it("keeps the anonymous visitor path stateless and working", async () => {
    const harness = new SessionTestHarness()

    const firstResponse = new MockServerResponse()
    const anonymous = await getSession({method: "GET", headers: {}} as any, firstResponse as any)
    expect(anonymous.userId).toBeNull()

    const jar = parseSetCookie(firstResponse.getSetCookie())
    expect(jar[ANON_COOKIE]).toBeTruthy()
    expect(harness.createSession).not.toHaveBeenCalled()

    const secondResponse = new MockServerResponse()
    const secondAnonymous = await getSession(
      {
        method: "GET",
        headers: {cookie: jarToCookieHeader({[ANON_COOKIE]: jar[ANON_COOKIE] ?? ""})},
      } as any,
      secondResponse as any,
    )
    expect(secondAnonymous.userId).toBeNull()
    expect(secondAnonymous.$handle).toBeTruthy()

    // Anonymous POST still enforces the CSRF token issued with the anon cookies.
    const postResponse = new MockServerResponse()
    const postSession = await getSession(
      {
        method: "POST",
        headers: {
          cookie: jarToCookieHeader(jar),
          "anti-csrf": csrfFromJar(jar),
        },
      } as any,
      postResponse as any,
    )
    expect(postSession.userId).toBeNull()
    expect(harness.createSession).not.toHaveBeenCalled()
  })

  it("does not rotate the checksum in the RSC context where cookies cannot be delivered", async () => {
    const harness = new SessionTestHarness()
    const device = await harness.login("user")
    const originalToken = device.sessionToken

    await setPublicDataForUser(1, {role: "admin"})

    // `getBlitzContext` calls getSession with isRsc=true and no ServerResponse.
    const rsc = await harness.request(device.jar, {
      method: "POST",
      csrfToken: device.csrfToken,
      isRsc: true,
    })
    expect(rsc.session.$publicData.role).toBe("admin")
    expect(harness.row(device.handle).hashedSessionToken).toBe(hash256(originalToken))

    // A normal request from the browser still presenting the original token must
    // validate instead of being kicked to the login page.
    const normal = await harness.request(device.jar, {csrfToken: device.csrfToken})
    expect(normal.session.userId).toBe(1)
    expect(normal.session.$publicData.role).toBe("admin")
    const jar = harness.jarFromResponse(device.jar, normal.response)
    const token = rawCookie(jar, SESSION_COOKIE)
    expect(harness.row(decodeSessionToken(token).handle).hashedSessionToken).toBe(hash256(token))
  })

  it("derives identical re-signed tokens for concurrent renewals of one stale session", async () => {
    const harness = new SessionTestHarness()
    const device = await harness.login("user")
    await setPublicDataForUser(1, {role: "admin"})

    const [first, second] = await Promise.all([
      harness.request(device.jar, {csrfToken: device.csrfToken}),
      harness.request(device.jar, {csrfToken: device.csrfToken}),
    ])

    const jarA = harness.jarFromResponse(device.jar, first.response)
    const jarB = harness.jarFromResponse(device.jar, second.response)
    expect(rawCookie(jarA, SESSION_COOKIE)).toBe(rawCookie(jarB, SESSION_COOKIE))

    const renewedToken = rawCookie(jarA, SESSION_COOKIE)
    expect(harness.onlyRow().hashedSessionToken).toBe(hash256(renewedToken))

    const followUp = await harness.request(jarA, {csrfToken: csrfFromJar(jarA)})
    expect(followUp.session.userId).toBe(1)
    expect(followUp.session.$publicData.role).toBe("admin")
  })
})
