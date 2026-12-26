import { importJwkForVerify, verifyJwt } from '@xid-kit/crypto'
import { computeS256Challenge, generateCodeVerifier } from '@xid-kit/protocol'
import { describe, expect, it } from 'vitest'
import { buildTestTenant } from '../../oidc/__tests__/helpers'
import { registerAuthorizeRoutes } from '../../oidc/authorize'
import { registerTokenRoutes } from '../../oidc/token'
import { registerV1Routes } from '../index'
import { registerResourceServers } from '../resource-servers'
import {
  TENANT_A,
  buildApp,
  envOf,
  json,
  makeDb,
  seedApiKey,
  seedMembership,
  seedOrg,
  seedUser,
  sessionFor,
  tenantDb,
} from './console-fixtures'

const endpoint = '/v1/resource-servers'
const audience = 'https://api.example/orders'
const scopes = ['orders.read', 'orders.draft', 'orders.send']
const registration = { name: 'Orders', audience, scopes }

function post(body: unknown, key?: string): RequestInit {
  return {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(key && { Authorization: `Bearer ${key}` }) },
    body: JSON.stringify(body),
  }
}

describe('v1 resource servers', () => {
  it('separates management privileges and never overwrites the first registration', async () => {
    const d1 = makeDb()
    const env = envOf(d1)
    const app = buildApp(registerResourceServers)
    const reader = await seedApiKey(d1, { id: 'ak_read', scopes: ['resource_servers:read'] })
    const writer = await seedApiKey(d1, { id: 'ak_write', scopes: ['resource_servers:write'] })
    const clientAdmin = await seedApiKey(d1, { id: 'ak_apps', scopes: ['applications:*'] })
    const create = (key?: string, body = registration) =>
      app.request(endpoint, post(body, key), env)
    const get = (key: string, target = audience) =>
      app.request(
        endpoint + '?audience=' + encodeURIComponent(target),
        { headers: { Authorization: `Bearer ${key}` } },
        env,
      )

    expect((await create()).status).toBe(401)
    expect((await create(reader)).status).toBe(403)
    expect((await create(clientAdmin)).status).toBe(403)
    expect((await get(writer)).status).toBe(403)
    const created = await create(writer)
    expect(created.status).toBe(201)
    const record = await json(created)
    expect(record).toMatchObject({
      ...registration,
      id: expect.stringMatching(/^rs_/),
      access_token_format: 'jwt',
      signing_alg: 'ES256',
    })
    expect((await create(writer, { ...registration, scopes: ['orders.other'] })).status).toBe(409)
    expect((await get(reader, audience + '/')).status).toBe(404)
    expect(await json(await get(reader))).toEqual(record)
    expect(env.auditSend).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        action: 'resource_server.created',
        actorId: 'ak_write',
        tenantId: TENANT_A.tenantId,
        payload: expect.objectContaining({ targetType: 'resource_server', targetId: record['id'] }),
      }),
    )
  })

  it('rejects ambiguous identifiers, reserved or duplicate scopes and policy overrides', async () => {
    const d1 = makeDb()
    const env = envOf(d1)
    const app = buildApp(registerResourceServers)
    const key = await seedApiKey(d1, { id: 'ak_check', scopes: ['resource_servers:*'] })
    for (const invalid of [
      ...[
        'invalid',
        'http://api.example',
        'https://user@api.example',
        'https://*.example',
        audience + '#part',
        audience + '?x=y',
        audience + '/../other',
      ].map((value) => ({ audience: value })),
      ...[[], ['openid'], ['users:write'], ['orders.*'], ['two words'], ['a', 'a']].map(
        (values) => ({ scopes: values }),
      ),
      { signing_alg: 'none' },
      { access_token_format: 'opaque' },
    ]) {
      const result = await app.request(endpoint, post({ ...registration, ...invalid }, key), env)
      expect(result.status, JSON.stringify(invalid)).toBe(422)
    }
    const query = new URLSearchParams([
      ['audience', audience],
      ['audience', audience + '/'],
    ])
    const res = await app.request(
      endpoint + '?' + query,
      { headers: { Authorization: `Bearer ${key}` } },
      env,
    )
    expect(res.status).toBe(422)
    expect(await tenantDb(d1).resourceServers.count()).toBe(0)
    expect(env.auditSend).not.toHaveBeenCalled()
  })

  it('allows a verified top-level manager, but not a regular member or impersonated session', async () => {
    const d1 = makeDb()
    const env = envOf(d1)
    await seedOrg(d1, { id: TENANT_A.tenantId })
    for (const role of ['admin', 'member']) {
      await seedUser(d1, { id: role, email: role + '@example.invalid' })
      await seedMembership(d1, { id: 'm_' + role, userId: role, role, orgId: TENANT_A.tenantId })
    }
    const create = (user: string, isImpersonation = false) =>
      buildApp(registerResourceServers, {
        session: { ...sessionFor(user), isImpersonation },
      }).request(endpoint, post(registration), env)
    expect((await create('member')).status).toBe(403)
    expect((await create('admin', true)).status).toBe(403)
    expect((await create('admin')).status).toBe(201)
  })

  it('issues a signed access token only for the registered audience and requested client scopes', async () => {
    const { ctx, kekB64 } = await buildTestTenant()
    const d1 = makeDb()
    const env = { ...envOf(d1), KEK: kekB64 }
    const userId = 'user_demo'
    await seedUser(d1, { id: userId, tenant: ctx })
    const key = await seedApiKey(d1, {
      id: 'ak_setup',
      tenant: ctx,
      scopes: ['resource_servers:write', 'applications:write'],
    })
    const admin = buildApp(registerV1Routes, { tenant: ctx })
    const redirect = 'https://app.example/oauth/return'
    const createClient = (allowed: string[]) =>
      admin.request(
        '/v1/applications',
        post(
          {
            name: 'Order client',
            application_type: 'web',
            client_type: 'public',
            token_endpoint_auth_method: 'none',
            redirect_uris: [redirect],
            allowed_grant_types: ['authorization_code'],
            allowed_response_types: ['code'],
            allowed_scopes: allowed,
            require_pkce: true,
            dpop_bound_access_tokens: false,
          },
          key,
        ),
        env,
      )
    expect((await createClient(scopes)).status).toBe(422)
    expect((await admin.request(endpoint, post(registration, key), env)).status).toBe(201)
    expect((await createClient(['orders.Read'])).status).toBe(422)
    const client = await createClient(scopes)
    expect(client.status).toBe(201)
    const { client_id } = await json<{ client_id: string }>(client)
    await tenantDb(d1, ctx).oauthConsents.insert({
      id: 'consent_demo',
      tenantId: ctx.tenantId,
      clientId: client_id,
      userId,
      grantedScopes: scopes,
    })
    const session = { ...sessionFor(userId), authenticatedAt: new Date(Date.now() - 1000) }
    const auth = buildApp(registerAuthorizeRoutes, { tenant: ctx, session })
    const token = buildApp(registerTokenRoutes, { tenant: ctx })
    const exchange = async (resource: string) => {
      const verifier = generateCodeVerifier()
      const shared = { client_id, redirect_uri: redirect, resource }
      const query = new URLSearchParams({
        ...shared,
        response_type: 'code',
        scope: 'orders.read',
        state: 'state_demo',
        code_challenge_method: 'S256',
        code_challenge: await computeS256Challenge(verifier),
      })
      const response = await auth.request(ctx.issuer + '/authorize?' + query, {}, env)
      expect(response.status).toBe(302)
      const callback = new URL(response.headers.get('location') ?? '')
      expect(callback.origin + callback.pathname).toBe(redirect)
      expect(callback.searchParams.get('iss')).toBe(ctx.issuer)
      const code = callback.searchParams.get('code')
      expect(code).toMatch(/^ac_/)
      return token.request(
        ctx.issuer + '/token',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            ...shared,
            code: code!,
            grant_type: 'authorization_code',
            code_verifier: verifier,
          }),
        },
        env,
      )
    }
    const wrong = await exchange(audience + '/')
    expect(await json(wrong)).toMatchObject({ error: 'invalid_target' })
    const response = await exchange(audience)
    expect(response.status).toBe(200)
    const body = await json<{ access_token: string; scope: string }>(response)
    expect(body.scope).toBe('orders.read')
    expect(body).not.toHaveProperty('refresh_token')
    const signing = ctx.signingKeys.keys[0]!
    const publicKey = await importJwkForVerify({
      ...signing.publicKeyJwk,
      kid: signing.kid,
      use: 'sig',
      alg: signing.alg,
    })
    const verified = await verifyJwt(
      body.access_token,
      { keys: [{ kid: signing.kid, alg: signing.alg, publicKey }] },
      { expectedIssuer: ctx.issuer, expectedAudience: audience },
    )
    expect(verified).toMatchObject({
      ok: true,
      value: {
        header: { typ: 'at+jwt', alg: 'ES256' },
        payload: {
          aud: audience,
          iss: ctx.issuer,
          sub: userId,
          client_id,
          azp: client_id,
          tenant_id: ctx.tenantId,
          scope: 'orders.read',
          auth_time: Math.floor(session.authenticatedAt.getTime() / 1000),
        },
      },
    })
  })
})
