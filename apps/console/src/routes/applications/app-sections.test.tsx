// @vitest-environment jsdom

import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { ToastProvider } from '@xid-kit/web-ui/ui'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'
import type { ReactNode } from 'react'
import type { AppRecord } from './app-api'

vi.mock('@lingui/react/macro', () => ({
  Trans: ({ children }: { children: ReactNode }) => <>{children}</>,
  useLingui: () => ({ t: (strings: TemplateStringsArray) => strings[0] }),
}))

vi.mock('@lingui/core/macro', () => ({
  msg: (strings: TemplateStringsArray) => ({ id: strings.join(''), message: strings.join('') }),
}))

vi.mock('@xid-kit/web-ui/api-error-message', () => ({
  useManagementErrorMessage: () => (error: { code: string } | null | undefined) => error?.code,
  errorTargetsField: () => false,
}))

const update = vi.hoisted(() => vi.fn())

vi.mock('./app-api', () => ({
  appKind: (app: AppRecord) => (app.client_type === 'public' ? 'spa' : 'web'),
  useUpdateApplication: () => ({ error: null, isPending: false, mutate: update }),
}))

import { IdTokenSection, redirectProblem } from './app-protocol-sections'
import { CredentialsSection } from './app-sections'

function app(overrides: Partial<AppRecord>): AppRecord {
  return {
    id: 'app_1',
    name: 'Billing',
    client_id: 'client_1',
    client_type: 'confidential',
    token_endpoint_auth_method: 'client_secret_basic',
    redirect_uris: [],
    post_logout_redirect_uris: [],
    allowed_grant_types: ['authorization_code'],
    allowed_response_types: ['code'],
    allowed_scopes: ['openid'],
    ...overrides,
  } as AppRecord
}

describe('ID token settings', () => {
  it('only saves the two application fields after an explicit change', async () => {
    globalThis.IS_REACT_ACT_ENVIRONMENT = true
    const container = document.createElement('div')
    const root = createRoot(container)
    const record = app({
      id_token_signed_alg: 'ES256',
      id_token_include_preferred_username: false,
      id_token_signing_alg_values_supported: ['ES256', 'RS256'],
      allowed_scopes: ['openid', 'profile'],
    })
    await act(async () =>
      root.render(
        <ToastProvider>
          <IdTokenSection app={record} />
        </ToastProvider>,
      ),
    )
    try {
      const select = container.querySelector('select')!
      const checkbox = container.querySelector<HTMLElement>('[role="checkbox"]')!
      const save = container.querySelector<HTMLButtonElement>('button[type="submit"]')!
      expect(select.value).toBe('ES256')
      expect(checkbox.getAttribute('aria-checked')).toBe('false')
      expect(save.getAttribute('aria-disabled')).toBe('true')
      expect(update).not.toHaveBeenCalled()
      await act(async () => {
        select.value = 'RS256'
        select.dispatchEvent(new Event('change', { bubbles: true }))
        checkbox.click()
      })
      expect(save.hasAttribute('aria-disabled')).toBe(false)
      await act(async () => {
        container
          .querySelector('form')!
          .dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
      })
      expect(update).toHaveBeenCalledExactlyOnceWith(
        {
          id_token_signed_alg: 'RS256',
          id_token_include_preferred_username: true,
        },
        expect.anything(),
      )
    } finally {
      await act(async () => root.unmount())
    }
  })

  it('disables unavailable signing and profile options', () => {
    const record = app({
      id_token_signed_alg: 'ES256',
      id_token_include_preferred_username: false,
      id_token_signing_alg_values_supported: ['ES256'],
    })
    const html = renderToStaticMarkup(
      <ToastProvider>
        <IdTokenSection app={record} />
      </ToastProvider>,
    )
    const container = document.createElement('div')
    container.innerHTML = html
    expect(container.querySelector<HTMLOptionElement>('option[value="RS256"]')?.disabled).toBe(true)
    expect(container.querySelector('[role="checkbox"]')?.getAttribute('aria-disabled')).toBe('true')
    expect(html).toContain('must first activate an RS256 key')
    expect(html).toContain('does not allow the profile scope')
  })
})

describe('CredentialsSection', () => {
  it('offers secret rotation for an app that authenticates with a shared secret', () => {
    const html = renderToStaticMarkup(
      <CredentialsSection app={app({})} onRotate={() => undefined} />,
    )

    expect(html).toContain('Rotate secret')
  })

  it('does not offer secret rotation for a public PKCE client', () => {
    const html = renderToStaticMarkup(
      <CredentialsSection
        app={app({ client_type: 'public', token_endpoint_auth_method: 'none' })}
        onRotate={() => undefined}
      />,
    )

    expect(html).not.toContain('Rotate secret')
    expect(html).toContain('client_1')
  })
})

describe('redirectProblem', () => {
  it('rejects wildcards and fragments for every application type', () => {
    expect(redirectProblem('https://*.example.com/cb', false)).toBe('wildcard')
    expect(redirectProblem('com.example.app:/cb#x', true)).toBe('fragment')
  })

  it('requires https for web apps but allows loopback and custom schemes for native apps', () => {
    expect(redirectProblem('http://localhost:3000/cb', false)).toBe('not_https')
    expect(redirectProblem('http://127.0.0.1:3000/cb', true)).toBeNull()
    expect(redirectProblem('https://app.example.com/cb', false)).toBeNull()
  })

  it('ignores blank rows', () => {
    expect(redirectProblem('   ', false)).toBeNull()
  })
})
