import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  createMemoryHistory,
  createRootRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router'
import {
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'

import { api } from '@/lib/api'

import { ModerationAudit } from '../moderation-audit'

function renderAuditPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const router = createRouter({
    routeTree: createRootRoute({ component: () => <ModerationAudit /> }),
    history: createMemoryHistory({ initialEntries: ['/'] }),
  })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

test.each([
  {
    action: 'Remove risk hash',
    button: 'Remove risk hash',
    path: '/api/request_plugin/moderation/audits/7/risk_hash',
    params: undefined,
  },
  {
    action: 'Clear risk hashes',
    button: 'Clear risk hashes: Test moderation',
    path: '/api/request_plugin/moderation/risk_hashes',
    params: { instance_id: 'rp_fixture' },
  },
])(
  '$action needs confirmation and keeps the audit record visible',
  async (fixture) => {
    let present = true
    const record = {
      id: 7,
      request_id: 'test-request',
      instance_id: 'rp_fixture',
      instance_name: 'Test moderation',
      user_id: 15,
      model: 'test-model',
      engine: 'typesafe',
      stage: 'ingress',
      mode: 'enforce',
      decision: 'blocked',
      created_at: 1795180000,
      expires_at: 1795266400,
    }
    vi.spyOn(api, 'get').mockImplementation(async (url) => {
      if (url === '/api/request_plugin/moderation/audits') {
        return {
          data: {
            success: true,
            data: {
              items: [{ ...record, has_risk_hash: present }],
              next_before_id: 0,
            },
          },
        }
      }
      if (url === '/api/request_plugin/moderation/status') {
        return {
          data: {
            success: true,
            data: {
              node: 'fixture',
              version: '1.3.0',
              can_manage_hashes: true,
              queues: {},
              instances: [
                {
                  instance_id: 'rp_fixture',
                  name: 'Test moderation',
                  engine: 'typesafe',
                  keys: [],
                },
              ],
            },
          },
        }
      }
      throw new Error(`Unexpected GET ${url}`)
    })
    const remove = vi.spyOn(api, 'delete').mockImplementation(async () => {
      present = false
      return { data: { success: true } }
    })
    renderAuditPage()
    const user = userEvent.setup()
    await user.click(
      await screen.findByRole('button', { name: fixture.button })
    )
    const dialog = screen.getByRole('alertdialog', {
      name: `${fixture.action}: Test moderation`,
    })
    expect(remove).not.toHaveBeenCalled()
    await user.click(
      within(dialog).getByRole('button', { name: fixture.action })
    )
    await waitFor(() =>
      expect(
        screen.queryByRole('button', { name: 'Remove risk hash' })
      ).not.toBeInTheDocument()
    )
    expect(remove).toHaveBeenCalledTimes(1)
    expect(remove.mock.calls[0][0]).toBe(fixture.path)
    expect(remove.mock.calls[0][1]?.params).toEqual(fixture.params)
    expect(screen.getByRole('cell', { name: 'test-model' })).toBeVisible()
  }
)

test('removes a pasted risk fingerprint and refreshes the count without a matching audit row', async () => {
  let count = 1
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? {
            node: 'fixture',
            queues: {},
            instances: [],
            can_manage_all_hashes: true,
            flagged_hash_count: count,
          }
        : { items: [], next_before_id: 0 },
    },
  }))
  const remove = vi.spyOn(api, 'delete').mockImplementation(async () => {
    count = 0
    return {
      data: { success: true, data: { updated_rows: 0, removed_hashes: 1 } },
    }
  })
  renderAuditPage()
  const user = userEvent.setup()
  expect(await screen.findByText('Saved risk hashes: 1')).toBeVisible()
  await user.click(
    screen.getByRole('button', { name: 'Remove by fingerprint' })
  )
  const dialog = screen.getByRole('alertdialog', {
    name: 'Remove by fingerprint',
  })
  const submit = within(dialog).getByRole('button', {
    name: 'Remove risk hash',
  })
  expect(submit).toBeDisabled()
  await user.type(
    within(dialog).getByLabelText('Risk fingerprint'),
    'not-a-hash'
  )
  expect(submit).toBeDisabled()
  await user.clear(within(dialog).getByLabelText('Risk fingerprint'))
  await user.type(
    within(dialog).getByLabelText('Risk fingerprint'),
    'AB'.repeat(32)
  )
  await user.click(submit)
  expect(remove).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/risk_hashes/by_fingerprint',
    expect.objectContaining({ data: { fingerprint: 'ab'.repeat(32) } })
  )
  expect(await screen.findByText('Saved risk hashes: 0')).toBeVisible()
  expect(
    screen.getByRole('button', { name: 'Clear all risk hashes' })
  ).toBeDisabled()
})

test('an unavailable hash count is not presented as a confirmed empty history', async () => {
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? {
            node: 'fixture',
            queues: {},
            instances: [],
            can_manage_all_hashes: true,
          }
        : { items: [], next_before_id: 0 },
    },
  }))
  renderAuditPage()
  expect(
    await screen.findByText('Risk hash count is unavailable')
  ).toBeVisible()
  expect(screen.queryByText('Saved risk hashes: 0')).not.toBeInTheDocument()
  expect(
    screen.getByRole('button', { name: 'Clear all risk hashes' })
  ).toBeDisabled()
})

test('clears all risk hashes only after confirmation and a fresh verification proof', async () => {
  const scope = 'moderation.risk_hashes.clear'
  vi.spyOn(api, 'get').mockImplementation(async (url) => {
    if (url.endsWith('/methods')) {
      return {
        data: {
          success: true,
          data: {
            scope,
            methods: [{ method: '2fa', available: true }],
            oauth_providers: [],
            password_encryption_enabled: false,
          },
        },
      }
    }
    return {
      data: {
        success: true,
        data: url.endsWith('/status')
          ? {
              node: 'fixture',
              queues: {},
              instances: [],
              can_manage_all_hashes: true,
              flagged_hash_count: 2,
            }
          : { items: [], next_before_id: 0 },
      },
    }
  })
  vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        scope,
        method: '2fa',
        proof_token: 'fixture-proof',
        expires_at: Math.floor(Date.now() / 1000) + 60,
      },
    },
  })
  const remove = vi.spyOn(api, 'delete').mockResolvedValue({
    data: { success: true, data: { removed_hashes: 2, updated_rows: 2 } },
  })
  renderAuditPage()
  const user = userEvent.setup()
  await user.click(
    await screen.findByRole('button', { name: 'Clear all risk hashes' })
  )
  const dialog = screen.getByRole('alertdialog', {
    name: 'Clear all risk hashes',
  })
  expect(remove).not.toHaveBeenCalled()
  await user.click(
    within(dialog).getByRole('button', { name: 'Clear all risk hashes' })
  )
  await user.type(
    await screen.findByLabelText('Authenticator code or backup code'),
    '123456'
  )
  expect(remove).not.toHaveBeenCalled()
  await user.click(screen.getByRole('button', { name: 'Verify' }))
  await waitFor(() =>
    expect(remove).toHaveBeenCalledWith(
      '/api/request_plugin/moderation/risk_hashes/all',
      {
        data: { confirm: true },
        headers: { 'X-Security-Proof': 'fixture-proof' },
      }
    )
  )
})
