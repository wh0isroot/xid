import { describe, it, expect } from 'vitest'

import { generateTenantSigningKey } from '../signing-key'
import { buildJwks, exportPublicJwk, importJwkForVerify } from '../jwks'
import { signJwt, verifyJwt } from '../jwt'

function randomKek(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32))
}

describe('buildJwks', () => {
  it('projects only the issuer public coordinates even with extraneous stored fields', async () => {
    const { material } = await generateTenantSigningKey({
      kid: 'rsa',
      alg: 'RS256',
      status: 'id_token_active',
      kekRaw: randomKek(),
      kekVersion: 1,
    })
    const { n, e, ext } = material.publicKeyJwk
    Object.assign(material.publicKeyJwk, {
      d: 'omit',
      p: 'omit',
      q: 'omit',
      dp: 'omit',
      dq: 'omit',
      qi: 'omit',
      jku: 'https://invalid.example/',
      key_ops: ['sign', 'verify'],
      kid: 'wrong',
      alg: 'PS256',
      use: 'enc',
    })
    const { keys } = buildJwks([material])
    expect(keys).toEqual([
      { kid: 'rsa', kty: 'RSA', use: 'sig', alg: 'RS256', n, e, ext, key_ops: ['verify'] },
    ])
  })

  it('outputs all kids (active/next/retiring) with use=sig', async () => {
    const kek = randomKek()
    const a = await generateTenantSigningKey({
      kid: 'kid-a',
      kekRaw: kek,
      kekVersion: 1,
      status: 'active',
    })
    const n = await generateTenantSigningKey({
      kid: 'kid-n',
      kekRaw: kek,
      kekVersion: 1,
      status: 'next',
    })
    const r = await generateTenantSigningKey({
      kid: 'kid-r',
      kekRaw: kek,
      kekVersion: 1,
      status: 'retiring',
    })

    const jwks = buildJwks([a.material, n.material, r.material])
    expect(jwks.keys.map((k) => k.kid)).toEqual(['kid-a', 'kid-n', 'kid-r'])
    expect(jwks.keys.every((k) => k.use === 'sig')).toBe(true)
    expect(jwks.keys.every((k) => k.d === undefined)).toBe(true)
  })
})

describe('exportPublicJwk / importJwkForVerify', () => {
  it('exported JWK re-imports and verifies a token signed by its private key', async () => {
    const kek = randomKek()
    const { material, signingKey } = await generateTenantSigningKey({
      kid: 'kid-1',
      kekRaw: kek,
      kekVersion: 1,
    })

    const jwks = buildJwks([material])
    const jwk = jwks.keys[0]
    expect(jwk).toBeDefined()
    if (!jwk) return
    const publicKey = await importJwkForVerify(jwk)

    const now = Math.floor(Date.now() / 1000)
    const token = await signJwt(
      { header: { alg: 'ES256', kid: 'kid-1' }, payload: { exp: now + 60, iat: now } },
      signingKey,
    )
    const result = await verifyJwt(token, { alg: 'ES256', publicKey })
    expect(result.ok).toBe(true)
  })

  it('rejects a private key passed to the public export helper', async () => {
    const { signingKey } = await generateTenantSigningKey({
      kid: 'test',
      kekRaw: randomKek(),
      kekVersion: 1,
    })
    await expect(exportPublicJwk(signingKey, 'test', 'ES256')).rejects.toThrow(
      /public verification key/,
    )
  })

  it('exportPublicJwk attaches kid/use/alg', async () => {
    const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair
    const jwk = await exportPublicJwk(pair.publicKey, 'kid-x', 'ES256')
    expect(jwk.kid).toBe('kid-x')
    expect(jwk.use).toBe('sig')
    expect(jwk.alg).toBe('ES256')
  })
})
