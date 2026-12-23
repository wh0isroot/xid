// 轮换第 3 步:next key 发布满一个 JWKS 缓存周期后才能设为 active;服务端要求 step-up,
// 收到 step_up_required 时去 Core /mfa 重新验证,带 confirm=activate&kid= 回来重新打开确认框。

import { Trans, useLingui } from '@lingui/react/macro'
import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import * as stylex from '@stylexjs/stylex'
import { useManagementErrorMessage } from '@xid-kit/web-ui/api-error-message'
import { ConfirmDialog } from '@xid-kit/web-ui/ConfirmDialog'
import { tokens } from '@xid-kit/web-ui/styles/tokens.stylex'
import { leading, text } from '@xid-kit/web-ui/styles/scale.stylex'
import { useLocation, useNavigate, useSearchParams } from '@xid-kit/web-ui/tanstack-router'
import { Alert, Badge, Button, Skeleton, useToast } from '@xid-kit/web-ui/ui'
import type { BadgeTone } from '@xid-kit/web-ui/ui'
import { formatDate, formatDateTime } from '../../lib/date-format'
import { stepUpUrl } from '../users/DeleteUserDialog'
import { useActivateSigningKey, usePublishSigningKey } from './settings-queries'
import type { PlatformSigningKey, SigningKeyStatus } from './settings-queries'

const styles = stylex.create({
  list: {
    display: 'flex',
    flexDirection: 'column',
    margin: 0,
    padding: 0,
    listStyle: 'none',
    borderTopWidth: '1px',
    borderTopStyle: 'solid',
    borderTopColor: tokens['--xid-border'],
  },
  row: {
    display: 'flex',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: '0.75rem',
    paddingBlock: '0.75rem',
    borderBottomWidth: '1px',
    borderBottomStyle: 'solid',
    borderBottomColor: tokens['--xid-border'],
  },
  body: {
    display: 'flex',
    flexDirection: 'column',
    gap: '0.125rem',
    flex: '1 1 16rem',
    minWidth: 0,
  },
  heading: {
    display: 'flex',
    alignItems: 'center',
    gap: '0.5rem',
    minWidth: 0,
  },
  kid: {
    color: tokens['--xid-fg'],
    fontFamily: tokens['--xid-font-mono'],
    fontSize: text.sm,
    lineHeight: leading.sm,
    overflowWrap: 'anywhere',
  },
  wrapKey: { overflowWrap: 'anywhere' },
  keyDetails: {
    display: 'flex',
    flexWrap: 'wrap',
    columnGap: '0.5rem',
  },
  kidRetiring: {
    color: tokens['--xid-muted-foreground'],
  },
  detail: {
    margin: 0,
    color: tokens['--xid-muted-foreground'],
    fontSize: text.sm,
    lineHeight: leading.sm,
    fontVariantNumeric: 'tabular-nums',
  },
  action: {
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'flex-end',
    gap: '0.25rem',
  },
  stepUpText: {
    margin: 0,
    fontSize: text.sm,
    color: tokens['--xid-muted-foreground'],
  },
})

const STATUS_TONES: Record<SigningKeyStatus, BadgeTone> = {
  next: 'info',
  active: 'success',
  retiring: 'neutral',
}

function useStatusLabel(): (status: SigningKeyStatus) => string {
  const { t } = useLingui()
  return (status) => {
    if (status === 'next') return t`Next`
    if (status === 'active') return t`Active`
    return t`Retiring`
  }
}

// next key 的可激活时间到达时重新渲染,按钮随之解锁。
function useNow(keys: readonly PlatformSigningKey[] | undefined): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const upcoming = keys?.flatMap(({ activatableAt }) =>
      activatableAt !== null && activatableAt > now ? [activatableAt] : [],
    )
    if (!upcoming?.length) return
    const delay = Math.max(0, Math.min(...upcoming) - Date.now())
    const timer = globalThis.setTimeout(() => setNow(Date.now()), delay + 500)
    return () => globalThis.clearTimeout(timer)
  }, [keys, now])
  return now
}

function KeyDetail({ signingKey }: { signingKey: PlatformSigningKey }): ReactNode {
  const { i18n } = useLingui()
  const published = formatDate(i18n, signingKey.createdAt)
  const since = formatDate(i18n, signingKey.activatedAt)
  const leaves = formatDate(i18n, signingKey.retireAfter)
  if (signingKey.status === 'next') {
    return <Trans>Published {published}. In JWKS, not signing yet.</Trans>
  }
  if (signingKey.status === 'active') {
    return since ? <Trans>Signing since {since}.</Trans> : <Trans>Signing new tokens.</Trans>
  }
  return leaves ? (
    <Trans>Verifies older tokens. Leaves JWKS on {leaves}.</Trans>
  ) : (
    <Trans>Verifies older tokens.</Trans>
  )
}

function returnPathWithConfirm(kid: string | null, publish: boolean): string {
  const { pathname, search } = globalThis.location
  const params = new URLSearchParams(search)
  params.set('section', 'signing-keys')
  params.set('confirm', publish ? 'publish' : 'activate')
  if (kid) params.set('kid', kid)
  else params.delete('kid')
  return `${pathname}?${params.toString()}`
}

function requestStepUp(kid: string | null, publish: boolean): void {
  globalThis.location.assign(stepUpUrl(returnPathWithConfirm(kid, publish)))
}

function StepUpPrompt(): ReactNode {
  return (
    <p {...stylex.props(styles.stepUpText)}>
      <Trans>
        Changing the signing key needs a fresh check that it is you. It stays valid for 5 minutes.
      </Trans>
    </p>
  )
}

function PublishDialog({
  replaceKid,
  onClose,
}: {
  replaceKid: string | null
  onClose: () => void
}): ReactNode {
  const { t } = useLingui()
  const { notify } = useToast()
  const errorMessage = useManagementErrorMessage()
  const publish = usePublishSigningKey()
  const needsStepUp = publish.error?.code === 'step_up_required'

  return (
    <ConfirmDialog
      title={<Trans>Publish a new RS256 key?</Trans>}
      description={
        <Trans>
          Only the public key appears in JWKS. After one hour you can activate it for apps using
          RS256. The default key stays active.
        </Trans>
      }
      confirmLabel={needsStepUp ? <Trans>Confirm it is you</Trans> : <Trans>Publish key</Trans>}
      confirmVariant="primary"
      isLoading={publish.isPending}
      error={publish.error && !needsStepUp ? errorMessage(publish.error) : undefined}
      onConfirm={() =>
        needsStepUp
          ? requestStepUp(replaceKid, true)
          : publish.mutate(replaceKid ? { replaceKid } : {}, {
              onSuccess: () => {
                notify({ title: t`RS256 public key published` })
                onClose()
              },
            })
      }
      onCancel={onClose}
    >
      {needsStepUp ? <StepUpPrompt /> : null}
    </ConfirmDialog>
  )
}

function ActivateDialog({
  signingKey,
  previous,
  onClose,
}: {
  signingKey: PlatformSigningKey
  previous: PlatformSigningKey | null
  onClose: () => void
}): ReactNode {
  const { t } = useLingui()
  const { notify } = useToast()
  const errorMessage = useManagementErrorMessage()
  const activate = useActivateSigningKey()
  const kid = signingKey.kid
  const previousKid = previous?.kid ?? null
  const alg = signingKey.alg
  const needsStepUp = activate.error?.code === 'step_up_required'

  return (
    <ConfirmDialog
      title={
        <span {...stylex.props(styles.wrapKey)}>
          <Trans>Make {kid} the active key?</Trans>
        </span>
      }
      description={
        previousKid ? (
          <span {...stylex.props(styles.wrapKey)}>
            <Trans>
              New {alg} tokens use {kid}. The previous key {previousKid} stays in JWKS until its
              tokens expire.
            </Trans>
          </span>
        ) : (
          <Trans>
            After activation, apps can use {alg} for ID tokens. Existing apps keep their current
            settings.
          </Trans>
        )
      }
      confirmLabel={needsStepUp ? <Trans>Confirm it is you</Trans> : <Trans>Make active</Trans>}
      confirmVariant="primary"
      isLoading={activate.isPending}
      error={activate.error && !needsStepUp ? errorMessage(activate.error) : undefined}
      onConfirm={() =>
        needsStepUp
          ? requestStepUp(kid, false)
          : activate.mutate(
              { kid },
              {
                onSuccess: () => {
                  notify({
                    title: (
                      <span
                        {...stylex.props(styles.wrapKey)}
                      >{t`${kid} is now the active key`}</span>
                    ),
                  })
                  onClose()
                },
              },
            )
      }
      onCancel={onClose}
    >
      {needsStepUp ? <StepUpPrompt /> : null}
    </ConfirmDialog>
  )
}

export function SigningKeysSection({
  keys,
  isLoading,
  isError,
}: {
  keys: readonly PlatformSigningKey[] | undefined
  isLoading: boolean
  isError: boolean
}): ReactNode {
  const { i18n } = useLingui()
  const statusLabel = useStatusLabel()
  const [params] = useSearchParams()
  const location = useLocation()
  const navigate = useNavigate()
  const now = useNow(keys)
  const requestedKid = params.get('confirm') === 'activate' ? params.get('kid') : null
  const requestedPublish = params.get('confirm') === 'publish'
  const requestedReplacement = requestedPublish ? params.get('kid') : null
  const [dialogKid, setDialogKid] = useState<string | null>(requestedKid)
  const [publishing, setPublishing] = useState<string | null | undefined>(
    requestedPublish ? requestedReplacement : undefined,
  )
  const dialogKey =
    keys?.find(
      (key) =>
        key.kid === dialogKid &&
        key.status === 'next' &&
        key.activatableAt !== null &&
        key.activatableAt <= now,
    ) ?? null
  const previous =
    keys?.find(
      (key) =>
        key.status === 'active' &&
        key.alg === dialogKey?.alg &&
        key.idTokenOnly === dialogKey.idTokenOnly,
    ) ?? null
  const rsa = keys?.find((key) => key.alg === 'RS256' && key.status === 'active')
  const canPublish =
    keys?.some(
      (key) => key.alg === 'ES256' && key.status === 'active' && key.idTokenOnly === false,
    ) &&
    !keys.some((key) => key.alg === 'RS256' && key.status === 'next') &&
    (!rsa || rsa.idTokenOnly)

  useEffect(() => {
    if (requestedKid) setDialogKid(requestedKid)
    if (requestedPublish) setPublishing(requestedReplacement)
  }, [requestedKid, requestedPublish, requestedReplacement])

  function closeDialog(): void {
    setDialogKid(null)
    setPublishing(undefined)
    if (!requestedKid && !requestedPublish) return
    const nextParams = new URLSearchParams(params)
    nextParams.delete('confirm')
    nextParams.delete('kid')
    navigate(`${location.pathname}?${nextParams.toString()}`, { replace: true })
  }

  if (isError) {
    return (
      <Alert tone="error">
        <Trans>Failed to load signing keys.</Trans>
      </Alert>
    )
  }
  if (isLoading || !keys) return <Skeleton height="10rem" />
  if (keys.length === 0) {
    return (
      <p {...stylex.props(styles.detail)}>
        <Trans>No signing keys are published. Run the bootstrap for this instance.</Trans>
      </p>
    )
  }

  return (
    <>
      <ul {...stylex.props(styles.list)}>
        {keys.map((signingKey) => {
          const readyAt = signingKey.activatableAt
          const isWaiting = readyAt !== null && readyAt > now
          const readyTime = formatDateTime(i18n, readyAt)
          return (
            <li key={signingKey.kid} {...stylex.props(styles.row)}>
              <div {...stylex.props(styles.body)}>
                <div {...stylex.props(styles.heading)}>
                  <span
                    {...stylex.props(
                      styles.kid,
                      signingKey.status === 'retiring' && styles.kidRetiring,
                    )}
                  >
                    {signingKey.kid}
                  </span>
                  <Badge tone={STATUS_TONES[signingKey.status]}>
                    {statusLabel(signingKey.status)}
                  </Badge>
                </div>
                <p {...stylex.props(styles.detail, styles.keyDetails)}>
                  <span>{signingKey.alg}</span>
                  {signingKey.idTokenOnly ? (
                    <span>
                      <Trans>ID tokens only</Trans>
                    </span>
                  ) : null}
                  <span>
                    <KeyDetail signingKey={signingKey} />
                  </span>
                </p>
              </div>
              {signingKey.status === 'next' ? (
                <div {...stylex.props(styles.action)}>
                  <Button
                    variant="secondary"
                    disabled={readyAt === null || isWaiting}
                    onClick={() => setDialogKid(signingKey.kid)}
                  >
                    <Trans>Make active…</Trans>
                  </Button>
                  {isWaiting ? (
                    <p {...stylex.props(styles.detail)}>
                      <Trans>Ready at {readyTime}, after apps refresh their key cache.</Trans>
                    </p>
                  ) : null}
                </div>
              ) : null}
            </li>
          )
        })}
      </ul>
      {canPublish ? (
        <div>
          <Button variant="secondary" onClick={() => setPublishing(rsa?.kid ?? null)}>
            <Trans>Publish new RS256 key…</Trans>
          </Button>
        </div>
      ) : null}
      {canPublish && publishing === (rsa?.kid ?? null) ? (
        <PublishDialog replaceKid={publishing} onClose={closeDialog} />
      ) : null}
      {dialogKey ? (
        <ActivateDialog signingKey={dialogKey} previous={previous} onClose={closeDialog} />
      ) : null}
    </>
  )
}
