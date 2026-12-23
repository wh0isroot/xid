// JWKS 输出全部未过期公钥(active/next/retiring 多 kid 并存),轮换期间验证不中断。

import type { SigningAlg, SigningKeyMaterial } from '@xid-kit/types'

export type PublicJwk = JsonWebKey & {
  kid: string
  use: 'sig'
  alg: SigningAlg
}

export type Jwks = {
  keys: PublicJwk[]
}

export async function exportPublicJwk(
  publicKey: CryptoKey,
  kid: string,
  alg: SigningAlg,
): Promise<PublicJwk> {
  if (publicKey.type !== 'public') throw new Error('A public verification key is required')
  // workers-types exportKey 返回联合类型,按 jwk format 断言。
  const jwk = (await crypto.subtle.exportKey('jwk', publicKey)) as JsonWebKey
  return { ...jwk, kid, use: 'sig', alg }
}

function materialToJwk(material: SigningKeyMaterial): PublicJwk {
  // Project public coordinates explicitly. Never forward arbitrary stored JWK fields.
  const { kid, alg, publicKeyJwk: jwk } = material
  const publicFields =
    alg === 'ES256'
      ? { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y }
      : { kty: 'RSA', n: jwk.n, e: jwk.e }
  return {
    ...publicFields,
    ...(typeof jwk.ext === 'boolean' ? { ext: jwk.ext } : {}),
    ...(jwk.key_ops?.includes('verify') ? { key_ops: ['verify'] } : {}),
    kid,
    use: 'sig',
    alg,
  }
}

// retiring 公钥保留到旧 token 过期后再由 planRotation retire_old 删除。
export function buildJwks(materials: readonly SigningKeyMaterial[]): Jwks {
  return { keys: materials.map(materialToJwk) }
}

export async function importJwkForVerify(jwk: PublicJwk): Promise<CryptoKey> {
  const params: SubtleCryptoImportKeyAlgorithm =
    jwk.alg === 'ES256'
      ? { name: 'ECDSA', namedCurve: 'P-256' }
      : { name: jwk.alg === 'RS256' ? 'RSASSA-PKCS1-v1_5' : 'RSA-PSS', hash: 'SHA-256' }
  return crypto.subtle.importKey('jwk', jwk, params, true, ['verify'])
}
