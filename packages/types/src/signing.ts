// instance 签名密钥材料与 KEK 信封加密结构（见 signing-keys rule）。

export const SIGNING_ALGS = ['ES256', 'RS256', 'PS256'] as const
export type SigningAlg = (typeof SIGNING_ALGS)[number]

// ID token uses a narrower allowlist than client assertions and DPoP.
export const ID_TOKEN_SIGNING_ALGS = ['ES256', 'RS256'] as const
export type IdTokenSigningAlg = (typeof ID_TOKEN_SIGNING_ALGS)[number]

// Keep the default signer distinct even during a rolling upgrade.
export const SIGNING_KEY_STATUSES = [
  'active',
  'next',
  'id_token_active',
  'id_token_next',
  'retiring',
] as const
export type SigningKeyStatus = (typeof SIGNING_KEY_STATUSES)[number]

// AES-256-GCM 密文分字段存 D1；私钥明文永不入库，仅 isolate 内短暂存在
export type EnvelopeEncryptedKey = {
  iv: Uint8Array
  ciphertext: Uint8Array
  tag: Uint8Array
  kekVersion: number
  kid: string
  alg: SigningAlg
}

export type SigningKeyMaterial = {
  kid: string
  alg: SigningAlg
  status: SigningKeyStatus
  publicKeyJwk: JsonWebKey
  encryptedPrivateKey: EnvelopeEncryptedKey
}
