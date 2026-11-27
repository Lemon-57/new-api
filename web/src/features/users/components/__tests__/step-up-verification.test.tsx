/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { Row } from '@tanstack/react-table'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useEffect } from 'react'
import { afterEach, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import { ROLE } from '@/lib/roles'
import { useAuthStore } from '@/stores/auth-store'

import type { User } from '../../types'
import { DataTableRowActions } from '../data-table-row-actions'
import { UsersDeleteDialog } from '../users-delete-dialog'
import { UsersProvider, useUsers } from '../users-provider'

const target: User = {
  id: 2,
  username: 'managed-user',
  display_name: 'Managed user',
  role: 1,
  status: 1,
  quota: 0,
  used_quota: 0,
  request_count: 0,
  group: 'default',
}

const originalAuth = useAuthStore.getState().auth
const suspensionPath = '/api/request_plugin/moderation/users/2'
const suspendedTarget = { ...target, status: 2 }

function mockVerification(
  scope: string,
  proofToken: string,
  loadSuspension?: () => { audit_id: number } | null
) {
  vi.spyOn(api, 'get').mockImplementation(async (url) => {
    if (url === '/api/verify/methods') {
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
    if (url === `${suspensionPath}/suspension` && loadSuspension) {
      return { data: { success: true, data: loadSuspension() } }
    }
    return { data: { success: true, data: [] } }
  })
  return {
    data: {
      success: true,
      data: {
        proof_token: proofToken,
        method: '2fa',
        scope,
        expires_at: Math.floor(Date.now() / 1000) + 60,
      },
    },
  }
}

function OpenDeleteDialog() {
  const users = useUsers()
  useEffect(() => {
    users.setCurrentRow(target)
    users.setOpen('delete')
    // The harness only seeds provider state once on mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  return null
}

function renderInProvider(children: React.ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={client}>
      <UsersProvider>{children}</UsersProvider>
    </QueryClientProvider>
  )
}

async function completeTwoFactorVerification() {
  await userEvent.type(
    await screen.findByLabelText('Authenticator code or backup code'),
    '123456'
  )
  await userEvent.click(screen.getByRole('button', { name: 'Verify' }))
}

afterEach(() => {
  cleanup()
  useAuthStore.setState({ auth: originalAuth })
  vi.restoreAllMocks()
})

it('deleting a user sends the request only with a single-use proof for that user', async () => {
  const proof = mockVerification('admin.user.delete', 'delete-proof')
  const post = vi.spyOn(api, 'post').mockResolvedValue(proof)
  const del = vi
    .spyOn(api, 'delete')
    .mockResolvedValue({ data: { success: true } })
  renderInProvider(
    <>
      <OpenDeleteDialog />
      <UsersDeleteDialog />
    </>
  )
  await userEvent.click(await screen.findByRole('button', { name: 'Delete' }))
  await screen.findByLabelText('Authenticator code or backup code')
  expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
  expect(del).not.toHaveBeenCalled()
  await completeTwoFactorVerification()
  await waitFor(() =>
    expect(del).toHaveBeenCalledWith(
      '/api/user/2/',
      expect.objectContaining({
        headers: { 'X-Security-Proof': 'delete-proof' },
        singleUseAuthorization: true,
      })
    )
  )
  expect(post).toHaveBeenCalledWith(
    '/api/verify',
    expect.objectContaining({
      scope: 'admin.user.delete',
      context: { user_id: 2 },
    }),
    expect.anything()
  )
})

it('cancelling verification leaves the user untouched and returns to the confirmation', async () => {
  mockVerification('admin.user.delete', 'delete-proof')
  const del = vi.spyOn(api, 'delete')
  renderInProvider(
    <>
      <OpenDeleteDialog />
      <UsersDeleteDialog />
    </>
  )
  await userEvent.click(await screen.findByRole('button', { name: 'Delete' }))
  await screen.findByLabelText('Authenticator code or backup code')
  await userEvent.keyboard('{Escape}')
  await screen.findByRole('alertdialog')
  expect(del).not.toHaveBeenCalled()
})

it('disabling a user from the row menu binds the proof to the user and action', async () => {
  const proof = mockVerification('admin.user.manage', 'manage-proof')
  const post = vi.spyOn(api, 'post').mockImplementation(async (url) => {
    if (url === '/api/verify') return proof
    if (url === '/api/user/manage') return { data: { success: true } }
    throw new Error(`Unexpected POST ${url}`)
  })
  renderInProvider(
    <DataTableRowActions row={{ original: target } as Row<User>} />
  )
  await userEvent.click(screen.getByRole('button', { name: 'Open menu' }))
  await userEvent.click(
    await screen.findByRole('menuitem', { name: 'Disable' })
  )
  expect(post).not.toHaveBeenCalledWith(
    '/api/user/manage',
    expect.anything(),
    expect.anything()
  )
  await completeTwoFactorVerification()
  await waitFor(() =>
    expect(post).toHaveBeenCalledWith(
      '/api/user/manage',
      { id: 2, action: 'disable' },
      expect.objectContaining({
        headers: { 'X-Security-Proof': 'manage-proof' },
        singleUseAuthorization: true,
      })
    )
  )
  expect(post).toHaveBeenCalledWith(
    '/api/verify',
    expect.objectContaining({
      scope: 'admin.user.manage',
      context: { user_id: 2, action: 'disable' },
    }),
    expect.anything()
  )
})

function renderSuspendedUser(
  operatorRole: typeof ROLE.SUPER_ADMIN | typeof ROLE.ADMIN
) {
  useAuthStore.setState({
    auth: {
      ...originalAuth,
      user: { id: 1, username: 'operator', role: operatorRole },
    },
  })
  renderInProvider(
    <DataTableRowActions row={{ original: suspendedTarget } as Row<User>} />
  )
}

it('releases a moderation suspension directly from the user with a bound proof', async () => {
  const proof = mockVerification(
    'moderation.suspension.release',
    'release-proof',
    () => ({ audit_id: 42 })
  )
  const post = vi.spyOn(api, 'post').mockImplementation(async (url) => {
    if (url === '/api/verify') return proof
    if (url === `${suspensionPath}/unban`) return { data: { success: true } }
    throw new Error(`Unexpected POST ${url}`)
  })
  renderSuspendedUser(ROLE.SUPER_ADMIN)

  await userEvent.click(screen.getByRole('button', { name: 'Open menu' }))
  await userEvent.click(
    await screen.findByRole('menuitem', {
      name: 'Release moderation suspension',
    })
  )
  const confirm = await screen.findByRole('button', {
    name: 'Release suspension',
  })
  await waitFor(() => expect(confirm).toBeEnabled())
  expect(post).not.toHaveBeenCalled()
  await userEvent.click(confirm)
  await completeTwoFactorVerification()

  await waitFor(() =>
    expect(post).toHaveBeenCalledWith(
      `${suspensionPath}/unban`,
      { audit_id: 42 },
      expect.objectContaining({
        headers: { 'X-Security-Proof': 'release-proof' },
        singleUseAuthorization: true,
      })
    )
  )
  expect(post).toHaveBeenCalledWith(
    '/api/verify',
    expect.objectContaining({
      scope: 'moderation.suspension.release',
      context: { user_id: 2, audit_id: 42 },
    }),
    expect.anything()
  )
  await waitFor(() =>
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
  )
})

it('does not offer confirmation for a manually disabled user', async () => {
  mockVerification('moderation.suspension.release', 'unused', () => null)
  const post = vi.spyOn(api, 'post')
  renderSuspendedUser(ROLE.SUPER_ADMIN)

  await userEvent.click(screen.getByRole('button', { name: 'Open menu' }))
  await userEvent.click(
    await screen.findByRole('menuitem', {
      name: 'Release moderation suspension',
    })
  )
  expect(
    await screen.findByText('No active moderation suspension')
  ).toBeVisible()
  expect(
    screen.getByRole('button', { name: 'Release suspension' })
  ).toBeDisabled()
  expect(post).not.toHaveBeenCalled()
})

it('does not expose moderation recovery to an ordinary administrator', async () => {
  const get = vi.spyOn(api, 'get')
  renderSuspendedUser(ROLE.ADMIN)
  await userEvent.click(screen.getByRole('button', { name: 'Open menu' }))
  expect(await screen.findByRole('menuitem', { name: 'Enable' })).toBeVisible()
  expect(
    screen.queryByRole('menuitem', { name: 'Release moderation suspension' })
  ).not.toBeInTheDocument()
  expect(get).not.toHaveBeenCalledWith(
    `${suspensionPath}/suspension`,
    expect.anything()
  )
})

it('refreshes a stale suspension without replaying the release', async () => {
  let active = true
  const proof = mockVerification(
    'moderation.suspension.release',
    'stale-proof',
    () => (active ? { audit_id: 42 } : null)
  )
  const post = vi.spyOn(api, 'post').mockImplementation(async (url) => {
    if (url === '/api/verify') return proof
    if (url === `${suspensionPath}/unban`) {
      active = false
      throw Object.assign(new Error('The moderation suspension changed'), {
        response: {
          status: 409,
          data: { message: 'The moderation suspension changed' },
        },
      })
    }
    throw new Error(`Unexpected POST ${url}`)
  })
  renderSuspendedUser(ROLE.SUPER_ADMIN)

  await userEvent.click(screen.getByRole('button', { name: 'Open menu' }))
  await userEvent.click(
    await screen.findByRole('menuitem', {
      name: 'Release moderation suspension',
    })
  )
  const confirm = await screen.findByRole('button', {
    name: 'Release suspension',
  })
  await waitFor(() => expect(confirm).toBeEnabled())
  await userEvent.click(confirm)
  await completeTwoFactorVerification()

  expect(
    await screen.findByText('No active moderation suspension')
  ).toBeVisible()
  expect(
    screen.getByRole('button', { name: 'Release suspension' })
  ).toBeDisabled()
  expect(
    post.mock.calls.filter(([url]) => url === `${suspensionPath}/unban`)
  ).toHaveLength(1)
})
