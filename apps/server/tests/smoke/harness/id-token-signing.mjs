// Executed inside the per-file Miniflare instance after password sign-in and TOTP step-up.
// Verify wire tokens independently of XID's token builder and verification code.
import assert from 'node:assert/strict'
import { createHash, createPublicKey, randomBytes, randomUUID, verify } from 'node:crypto'
import { d1 } from './local-d1.mjs'

const keysPath = '/v1/platform/signing-keys'
const appsPath = '/v1/applications'
const settings = { id_token_signed_alg: 'RS256', id_token_include_preferred_username: true }
const defaults = { id_token_signed_alg: 'ES256', id_token_include_preferred_username: false }
const scope = 'openid profile offline_access'
const digest = (value) => createHash('sha256').update(value).digest()
const halfHash = (value) => digest(value).subarray(0, 16).toString('base64url')
const decode = (part) => JSON.parse(Buffer.from(part, 'base64url').toString())

function checkJwt(token, { jwks, alg, kid, issuer, userId, client, typ = 'JWT' }) {
  const parts = token.split('.')
  assert.equal(parts.length, 3)
  const [header, payload, signature] = parts
  const jose = decode(header)
  assert.equal(jose.alg, alg)
  assert.equal(jose.kid, kid)
  assert.equal(jose.typ, typ)
  const matches = jwks.keys.filter((jwk) => jwk.kid === kid && jwk.alg === alg && jwk.use === 'sig')
  assert.equal(matches.length, 1)
  const key = createPublicKey({ key: matches[0], format: 'jwk' })
  const input = Buffer.from(`${header}.${payload}`)
  const options = alg === 'ES256' ? { key, dsaEncoding: 'ieee-p1363' } : key
  assert.ok(verify('sha256', input, options, Buffer.from(signature, 'base64url')))
  const claims = decode(payload)
  assert.equal(claims.iss, issuer)
  assert.equal(claims.sub, userId)
  assert.equal(claims.aud, client.client_id)
  assert.equal(claims.azp, client.client_id)
  assert.ok(claims.exp > Date.now() / 1000 && claims.iat < claims.exp)
  return claims
}

function requests(baseUrl) {
  return async function request(path, init = {}, status = 200) {
    const url = new URL(path, baseUrl)
    assert.equal(url.origin, baseUrl)
    const res = await fetch(url, { ...init, redirect: 'manual' })
    assert.equal(
      res.status,
      status,
      `${init.method ?? 'GET'} ${url.pathname} returned ${res.status}`,
    )
    if (status === 302) return new URL(res.headers.get('location'), baseUrl)
    return res.json()
  }
}

function manage(request, cookie) {
  return (path, method = 'GET', body, status = 200) =>
    request(
      path,
      {
        method,
        headers: { cookie, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      },
      status,
    )
}

async function authorize(test, hybrid, expectedFailure) {
  const { client, request, api, cookie, issuer } = test
  const verifier = randomBytes(40).toString('base64url')
  const nonce = randomUUID()
  const state = randomUUID()
  const redirectUri = client.redirect_uris[0]
  const params = new URLSearchParams({
    client_id: client.client_id,
    redirect_uri: redirectUri,
    nonce,
    scope,
    state,
    response_type: hybrid ? 'code id_token' : 'code',
    code_challenge_method: 'S256',
    code_challenge: digest(verifier).toString('base64url'),
  })
  const redirect = (path) => {
    const url = new URL(path, issuer)
    if (expectedFailure) url.searchParams.set('locale', expectedFailure.locale)
    return request(url, { headers: { cookie } }, 302)
  }
  let target = await redirect(`/authorize?${params}`)
  if (target.origin === issuer && target.pathname === '/consent') {
    const promptId =
      target.searchParams.get('authz_request_id') ?? target.searchParams.get('prompt_id')
    assert.ok(promptId)
    const consent = await api('/auth/consent', 'POST', { promptId, approved: true })
    assert.ok(consent.redirectUrl.startsWith('/authorize?'))
    target = await redirect(consent.redirectUrl)
  }
  assert.equal(target.origin + target.pathname, redirectUri)
  const result = hybrid ? new URLSearchParams(target.hash.slice(1)) : target.searchParams
  assert.equal(result.get('state'), state)
  assert.equal(result.get('iss'), issuer)
  if (expectedFailure) {
    assert.equal(result.get('error'), 'server_error')
    assert.equal(result.get('error_description'), expectedFailure.description)
    for (const field of ['code', 'id_token', 'access_token', 'preferred_username']) {
      assert.ok(!result.has(field))
    }
    return
  }
  const code = result.get('code')
  assert.ok(code)
  if (hybrid) {
    const claims = checkJwt(result.get('id_token'), test)
    assert.equal(claims.nonce, nonce)
    assert.equal(claims.c_hash, halfHash(code))
    assert.equal(claims.preferred_username, test.username)
    assert.ok(claims.sid)
  }
  return { nonce, code, verifier, redirectUri }
}

async function tokens(test, grant, nonce) {
  const { client, request, defaultKid } = test
  const basic = Buffer.from(`${client.client_id}:${client.client_secret}`).toString('base64')
  const response = await request('/token', {
    method: 'POST',
    headers: { authorization: `Basic ${basic}` },
    body: new URLSearchParams(grant),
  })
  const claims = checkJwt(response.id_token, test)
  assert.equal(claims.at_hash, halfHash(response.access_token))
  assert.equal(claims.nonce, nonce)
  assert.ok(claims.sid)
  assert.equal(claims.preferred_username, test.username)
  assert.ok(!('email' in claims || 'name' in claims || 'custom_claims_config' in claims))
  const access = checkJwt(response.access_token, {
    ...test,
    kid: defaultKid,
    alg: 'ES256',
    typ: 'at+jwt',
  })
  assert.ok(!('preferred_username' in access))
  const profile = await request('/userinfo', {
    headers: { authorization: `Bearer ${response.access_token}` },
  })
  assert.equal(profile.sub, test.userId)
  assert.equal(profile.preferred_username, grant.scope === 'openid' ? undefined : test.profile)
  return response
}

async function exchange(test, hybrid = false) {
  const { code, verifier, redirectUri, nonce } = await authorize(test, hybrid)
  return tokens(
    test,
    {
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      redirect_uri: redirectUri,
    },
    nonce,
  )
}

function assertSettings(app, expected) {
  assert.equal(app.id_token_signed_alg, expected.id_token_signed_alg)
  assert.equal(
    app.id_token_include_preferred_username,
    expected.id_token_include_preferred_username,
  )
}

async function stageRsa(test, replaceKid) {
  const { api, request } = test
  const { data } = await api(keysPath, 'POST', { alg: 'RS256', replaceKid }, 201)
  const next = data.find((key) => key.status === 'next' && key.alg === 'RS256')
  assert.ok(next?.idTokenOnly)
  assert.ok(!/private|ciphertext|kek|_iv|_tag/i.test(JSON.stringify(data)))
  const jwks = await request('/jwks')
  assert.ok(jwks.keys.some((key) => key.kid === next.kid && key.kty === 'RSA'))
  for (const key of jwks.keys) {
    assert.ok(!['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'].some((field) => field in key))
  }
  const path = `${keysPath}/${encodeURIComponent(next.kid)}/activate`
  await api(path, 'POST', {}, 409)
  // Only the disposable local fixture advances the publication timestamp.
  assert.match(next.kid, /^key_[a-f0-9-]+$/u)
  await d1(
    `UPDATE instance_signing_keys SET created_at = created_at - 3601000
      WHERE kid = '${next.kid}' AND status = 'id_token_next' AND alg = 'RS256'`,
    'advance local JWKS publication window',
  )
  return { kid: next.kid, path }
}

export async function verifyIdTokenSigning({ baseUrl, cookie, stepUpCookie, fixture }) {
  assert.equal(baseUrl, `http://localhost:${process.env.XID_SMOKE_PORT}`)
  assert.ok(process.env.XID_SMOKE_PERSIST_PATH)
  const request = requests(baseUrl)
  const api = manage(request, `${cookie}; ${stepUpCookie}`)
  const discovery = () => request('/.well-known/openid-configuration')
  const metadata = await discovery()
  assert.equal(metadata.issuer, baseUrl)
  assert.equal(metadata.jwks_uri, `${baseUrl}/jwks`)
  assert.deepEqual(metadata.id_token_signing_alg_values_supported, ['ES256'])
  const initial = await request(metadata.jwks_uri)
  assert.equal(initial.keys.length, 1)
  const defaultKid = initial.keys[0].kid
  const profile = `fixture-${randomBytes(6).toString('hex')}`
  const { userId, tenantId } = fixture
  for (const value of [userId, tenantId]) assert.match(value, /^[a-zA-Z0-9_-]+$/u)
  await d1(
    `UPDATE users SET username = '${profile}' WHERE id = '${userId}' AND tenant_id = '${tenantId}'
      AND username IS NULL AND status = 'active'`,
    'set isolated profile',
  )
  const create = () =>
    api(
      appsPath,
      'POST',
      {
        name: `OIDC fixture ${randomUUID()}`,
        redirect_uris: [`https://rp.example/${randomUUID()}`],
        allowed_response_types: ['code', 'code id_token'],
        allowed_scopes: scope.split(' '),
      },
      201,
    )
  const client = await create()
  const control = await create()
  assertSettings(client, defaults)
  const path = `${appsPath}/${client.id}`
  const test = {
    issuer: baseUrl,
    cookie,
    request,
    api,
    userId,
    profile,
    defaultKid,
    client,
    jwks: initial,
    alg: 'ES256',
    kid: defaultKid,
  }
  const legacy = await exchange({ ...test, client: control })
  await api(path, 'PATCH', settings, 422)
  await manage(request, cookie)(keysPath, 'POST', { alg: 'RS256' }, 401)
  const rsa = await stageRsa(test)
  assert.deepEqual((await discovery()).id_token_signing_alg_values_supported, ['ES256'])
  await api(path, 'PATCH', settings, 422)
  await api(rsa.path, 'POST', {})
  assert.deepEqual((await discovery()).id_token_signing_alg_values_supported, ['ES256', 'RS256'])
  assertSettings(await api(path, 'PATCH', settings), settings)
  const stored = await api(path)
  assertSettings(stored, settings)
  assert.deepEqual(stored.id_token_signing_alg_values_supported, ['ES256', 'RS256'])
  assert.deepEqual(stored.allowed_grant_types, client.allowed_grant_types)
  assert.equal(stored.client_id, client.client_id)
  assert.ok(!('client_secret' in stored))
  const dual = {
    ...test,
    jwks: await request('/jwks'),
    alg: 'RS256',
    kid: rsa.kid,
    username: profile,
  }
  const issued = await exchange(dual, true)
  assert.ok(issued.refresh_token)
  // Simulate an outage of this disposable fixture's RSA slot only. The normal
  // activation route verifies the same key before the next refresh.
  assert.match(rsa.kid, /^key_[a-f0-9-]+$/u)
  await d1(
    `UPDATE instance_signing_keys SET status = 'id_token_next', activated_at = NULL
      WHERE kid = '${rsa.kid}' AND status = 'id_token_active' AND alg = 'RS256'`,
    'simulate unavailable fixture ID token signer',
  )
  for (const [locale, description] of [
    ['en', 'An unexpected server error occurred. Try again.'],
    ['de', 'Ein unerwarteter Serverfehler ist aufgetreten. Versuchen Sie es erneut.'],
    ['zh-Hans', null],
  ]) {
    await authorize(dual, true, { locale, description })
  }
  await api(rsa.path, 'POST', {})
  const rotated = await tokens(dual, {
    grant_type: 'refresh_token',
    refresh_token: issued.refresh_token,
  })
  assert.ok(rotated.refresh_token && rotated.refresh_token !== issued.refresh_token)
  await tokens(
    { ...dual, username: undefined },
    {
      grant_type: 'refresh_token',
      refresh_token: rotated.refresh_token,
      scope: 'openid',
    },
  )
  const replacement = await stageRsa(test, rsa.kid)
  await api(replacement.path, 'POST', {})
  const jwks = await request('/jwks')
  assert.deepEqual(
    jwks.keys.find((key) => key.kid === defaultKid),
    initial.keys[0],
  )
  checkJwt(issued.id_token, { ...dual, jwks })
  checkJwt(legacy.id_token, { ...test, jwks, client: control })
  await exchange({ ...dual, jwks, kid: replacement.kid })
  assertSettings(await api(`${appsPath}/${control.id}`), defaults)
  await exchange({ ...test, jwks, client: control })
  assertSettings(await api(path, 'PATCH', defaults), defaults)
  await exchange({ ...test, jwks })
}
