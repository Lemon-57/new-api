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
import { webcrypto } from 'node:crypto'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  createMemoryHistory,
  createRootRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router'
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createInstance } from 'i18next'
import { I18nextProvider } from 'react-i18next'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'

import type { TaskPluginOption } from '@/features/channels/api'
import type { RequestPluginInstance } from '@/features/task-plugins/types'
import french from '@/i18n/locales/fr.json'
import { api } from '@/lib/api'

import { RequestProcessing } from '..'

vi.mock('@/lib/lobe-icon', () => ({ getLobeIcon: () => null }))

const filterPlugin: TaskPluginOption = {
  key: 'request-filter',
  name: 'Request filter',
  name_i18n: { en: 'Request filter', zh: '请求过滤' },
  icon: 'text:RF',
  models: [],
  task: false,
  provider: false,
  transform: true,
  configSchema: {
    type: 'object',
    required: ['message'],
    properties: {
      message: {
        type: 'string',
        title: { en: 'Refusal message', zh: '拒绝提示' },
        default: 'Blocked by policy',
      },
      mode: {
        type: 'string',
        title: 'Action',
        enum: ['reject', 'log'],
        enumTitles: ['Refuse', 'Log only'],
        default: 'reject',
      },
      limit: { type: 'integer', title: 'Limit', examples: [10] },
      caseSensitive: {
        type: 'boolean',
        title: 'Case sensitive',
        default: true,
      },
      categories: {
        type: 'array',
        title: 'Categories',
        items: {
          type: 'string',
          title: 'Category',
          enum: ['email', 'phone'],
          enumTitles: ['Email', 'Phone'],
        },
        default: ['email'],
      },
      keywords: {
        type: 'array',
        title: 'Keywords',
        items: { type: 'string', title: 'Keyword' },
        examples: [['secret', 'password']],
      },
      rules: {
        type: 'array',
        title: 'Rules',
        items: { type: 'object', title: 'Rule' },
        examples: [[{ id: 'r1', pattern: 'x' }]],
      },
      notes: { type: 'string', title: 'Notes', format: 'textarea' },
    },
  },
}

const taskPlugin: TaskPluginOption = {
  key: 'kling',
  name: 'Kling',
  models: ['kling-v1'],
  task: true,
  provider: false,
}

const moderationPlugin: TaskPluginOption = {
  key: 'content-moderation',
  name: 'Content moderation',
  models: [],
  task: false,
  provider: false,
  transform: true,
  configSchema: {
    type: 'object',
    properties: {
      openAIProxyId: { type: 'string', title: 'OpenAI saved proxy' },
    },
  },
}

let instances: RequestPluginInstance[]
let client: QueryClient
let riskControlEnabled: boolean | undefined
let sitePromptGuardConfigured: boolean | undefined
let configVersion: number

beforeEach(() => {
  riskControlEnabled = undefined
  sitePromptGuardConfigured = undefined
  configVersion = 7
  instances = [
    {
      id: 'rp_aaaa1111',
      name: 'Block secrets',
      plugin: 'request-filter',
      enabled: true,
      global: true,
      groups: [],
      models: [],
      config: { message: 'No' },
    },
    {
      id: 'rp_bbbb2222',
      name: 'VIP filter',
      plugin: 'request-filter',
      enabled: false,
      global: false,
      groups: ['vip', 'svip'],
      models: ['gpt-4o', 'claude-sonnet-4-5'],
      config: {},
    },
    {
      id: 'rp_cccc3333',
      name: 'Channel filter',
      plugin: 'request-filter',
      enabled: true,
      global: false,
      groups: [],
      models: [],
      config: {},
    },
  ]
  // jsdom cannot draw the sample image of the editor's try panel.
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null)
  client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  vi.spyOn(api, 'get').mockImplementation(async (url) => {
    if (url === '/api/request_plugin/instances') {
      return {
        data: {
          success: true,
          data: {
            instances,
            config_version: configVersion,
            risk_control_enabled: riskControlEnabled,
            site_prompt_guard_configured: sitePromptGuardConfigured,
          },
        },
      }
    }
    if (url === '/api/task_plugin_options') {
      return {
        data: {
          success: true,
          data: [filterPlugin, taskPlugin, moderationPlugin],
        },
      }
    }
    if (url === '/api/request_plugin/moderation/proxies') {
      return {
        data: {
          success: true,
          data: {
            config_version: 7,
            proxies: [
              {
                id: 'proxy-active',
                name: 'In use proxy',
                in_use: true,
                expires_at: 1700000000,
                expired: true,
              },
            ],
          },
        },
      }
    }
    if (url === '/api/group/') {
      return { data: { success: true, data: ['default', 'vip', 'svip'] } }
    }
    if (url === '/api/channel/models_enabled') {
      return {
        data: {
          success: true,
          data: ['gpt-4o', 'claude-sonnet-4-5', 'gemini-2.5-flash'],
        },
      }
    }
    throw new Error(`Unexpected GET ${url}`)
  })
})

afterEach(() => {
  cleanup()
  client.clear()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

function mockSave() {
  return vi.spyOn(api, 'put').mockImplementation(async (_url, body) => {
    const saved = (body as { instances: RequestPluginInstance[] }).instances
    return {
      data: {
        success: true,
        data: {
          config_version: 8,
          instances: saved.map((instance) => ({
            ...instance,
            id: instance.id || 'rp_new00001',
          })),
        },
      },
    }
  })
}

function renderInstances(language?: ReturnType<typeof createInstance>) {
  const route = createRootRoute({ component: RequestProcessing })
  const router = createRouter({
    routeTree: route,
    history: createMemoryHistory({ initialEntries: ['/'] }),
  })
  const view = (
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
  return render(
    language ? <I18nextProvider i18n={language}>{view}</I18nextProvider> : view
  )
}

async function openNewInstance(plugin = /Request filter/) {
  const user = userEvent.setup()
  renderInstances()
  await screen.findByText('Block secrets')
  await user.click(screen.getByRole('button', { name: 'Add' }))
  const picker = await screen.findByRole('dialog', {
    name: 'Add request processing',
  })
  await user.click(within(picker).getByRole('button', { name: plugin }))
  return { user, dialog: screen.getByRole('dialog') }
}

test('pausing risk control preserves the instance list and settings', async () => {
  riskControlEnabled = true
  const put = vi.spyOn(api, 'put').mockImplementation(async () => {
    riskControlEnabled = false
    configVersion = 8
    return {
      data: {
        success: true,
        data: { config_version: 8, risk_control_enabled: false },
      },
    }
  })
  const user = userEvent.setup()
  renderInstances()
  const switcher = await screen.findByRole('switch', { name: 'Risk control' })
  expect(switcher).toBeChecked()
  await user.click(switcher)
  await waitFor(() => expect(switcher).not.toBeChecked())
  expect(put).toHaveBeenCalledExactlyOnceWith(
    '/api/request_plugin/moderation/risk-control',
    { risk_control_enabled: false, expected_config_version: 7 },
    expect.anything()
  )
  expect(screen.getByText('Block secrets')).toBeVisible()
})

test('resuming risk control requires confirmation before writing', async () => {
  riskControlEnabled = false
  const put = vi.spyOn(api, 'put').mockImplementation(async () => {
    riskControlEnabled = true
    configVersion = 8
    return {
      data: {
        success: true,
        data: { config_version: 8, risk_control_enabled: true },
      },
    }
  })
  const user = userEvent.setup()
  renderInstances()
  const switcher = await screen.findByRole('switch', { name: 'Risk control' })
  expect(switcher).not.toBeChecked()
  await user.click(switcher)
  const dialog = await screen.findByRole('alertdialog', {
    name: 'Enable risk control?',
  })
  expect(put).not.toHaveBeenCalled()
  await user.click(within(dialog).getByRole('button', { name: 'Enable' }))
  await waitFor(() => expect(switcher).toBeChecked())
  expect(put).toHaveBeenCalledExactlyOnceWith(
    '/api/request_plugin/moderation/risk-control',
    {
      risk_control_enabled: true,
      expected_config_version: 7,
      confirm_prompt_guard_blocking: true,
    },
    expect.anything()
  )
})

test('the site allowlist selects users by email and saves only the verified revision and IDs', async () => {
  riskControlEnabled = false
  const scope = 'moderation.allowlist.update'
  const existingGet = vi.mocked(api.get).getMockImplementation()
  vi.mocked(api.get).mockImplementation(async (url, config) => {
    if (url === '/api/request_plugin/moderation/allowlist') {
      return {
        data: {
          success: true,
          data: {
            config_version: 7,
            risk_control_log_only_user_ids: [12],
            users: [{ id: 12, email: 'saved@example.test', username: 'saved' }],
          },
        },
      }
    }
    if (url.startsWith('/api/user/search?')) {
      expect(
        new URL(url, 'http://fixture.invalid').searchParams.get('keyword')
      ).toBe('reviewer@example.test')
      return {
        data: {
          success: true,
          data: {
            items: [
              { id: 34, email: 'reviewer@example.test', username: 'reviewer' },
            ],
          },
        },
      }
    }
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
    if (!existingGet) throw new Error(`Unexpected GET ${url}`)
    return existingGet(url, config)
  })
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        scope,
        method: '2fa',
        proof_token: 'fixture-allowlist-proof',
        expires_at: Math.floor(Date.now() / 1000) + 60,
      },
    },
  })
  const put = vi.spyOn(api, 'put').mockResolvedValue({
    data: {
      success: true,
      data: { config_version: 8, risk_control_log_only_user_ids: [12, 34] },
    },
  })
  const user = userEvent.setup()
  renderInstances()
  await user.click(
    await screen.findByRole('button', { name: 'Risk control allowlist' })
  )
  const dialog = screen.getByRole('dialog', { name: 'Risk control allowlist' })
  expect(
    await within(dialog).findByText('saved@example.test · saved (#12)')
  ).toBeVisible()
  const save = within(dialog).getByRole('button', { name: 'Save' })
  expect(save).toBeDisabled()
  await user.type(
    within(dialog).getByRole('combobox', {
      name: 'Search by email, username or user ID',
    }),
    'reviewer@example.test'
  )
  await screen.findByRole('option', { name: /reviewer@example\.test/ })
  await user.keyboard('{ArrowDown}{Enter}')
  expect(
    await within(dialog).findByText('reviewer@example.test · reviewer (#34)')
  ).toBeVisible()
  await user.click(save)
  expect(put).not.toHaveBeenCalled()
  await user.type(
    await screen.findByLabelText('Authenticator code or backup code'),
    '123456'
  )
  await user.click(screen.getByRole('button', { name: 'Verify' }))
  const request = {
    expected_config_version: 7,
    risk_control_log_only_user_ids: [12, 34],
  }
  await waitFor(() =>
    expect(put).toHaveBeenCalledExactlyOnceWith(
      '/api/request_plugin/moderation/allowlist',
      request,
      expect.objectContaining({
        headers: { 'X-Security-Proof': 'fixture-allowlist-proof' },
        singleUseAuthorization: true,
      })
    )
  )
  expect(post).toHaveBeenCalledWith(
    expect.any(String),
    expect.objectContaining({ scope, context: request }),
    expect.anything()
  )
  expect(
    await screen.findByRole('switch', { name: 'Risk control' })
  ).not.toBeChecked()
})

test('the CyberPolicy session setting saves its own switch and valid duration through step-up', async () => {
  riskControlEnabled = false
  const scope = 'moderation.cyber_session.update'
  const existingGet = vi.mocked(api.get).getMockImplementation()
  vi.mocked(api.get).mockImplementation(async (url, config) => {
    if (url === '/api/request_plugin/moderation/cyber-session') {
      return {
        data: {
          success: true,
          data: {
            config_version: 7,
            enabled: false,
            ttl_seconds: 3600,
            max_ttl_seconds: 9223372036,
            legacy_instance_settings: true,
            cache_configured: true,
          },
        },
      }
    }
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
    if (!existingGet) throw new Error(`Unexpected GET ${url}`)
    return existingGet(url, config)
  })
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        scope,
        method: '2fa',
        proof_token: 'fixture-cyber-session-proof',
        expires_at: Math.floor(Date.now() / 1000) + 60,
      },
    },
  })
  const put = vi.spyOn(api, 'put').mockResolvedValue({
    data: {
      success: true,
      data: { config_version: 8, enabled: true, ttl_seconds: 90 },
    },
  })
  const user = userEvent.setup()
  renderInstances()
  await user.click(
    await screen.findByRole('button', { name: 'CyberPolicy session blocking' })
  )
  const dialog = screen.getByRole('dialog', {
    name: 'CyberPolicy session blocking',
  })
  const toggle = await within(dialog).findByRole('switch', {
    name: 'Block sessions across requests',
  })
  const ttl = within(dialog).getByRole('spinbutton', {
    name: 'Session block duration (seconds)',
  })
  const save = within(dialog).getByRole('button', { name: 'Save' })
  expect(toggle).not.toBeChecked()
  expect(ttl).toHaveValue(3600)
  expect(
    within(dialog).getByText(/Saving a site policy replaces legacy/)
  ).toBeVisible()
  await user.click(toggle)
  await user.clear(ttl)
  await user.type(ttl, '0')
  await waitFor(() => expect(save).toBeDisabled())
  expect(ttl).toHaveAttribute('aria-invalid', 'true')
  await user.clear(ttl)
  await user.type(ttl, '90')
  await waitFor(() => expect(save).toBeEnabled())
  await user.click(save)
  expect(put).not.toHaveBeenCalled()
  await user.type(
    await screen.findByLabelText('Authenticator code or backup code'),
    '123456'
  )
  await user.click(screen.getByRole('button', { name: 'Verify' }))
  const request = { expected_config_version: 7, enabled: true, ttl_seconds: 90 }
  await waitFor(() =>
    expect(put).toHaveBeenCalledExactlyOnceWith(
      '/api/request_plugin/moderation/cyber-session',
      request,
      expect.objectContaining({
        headers: { 'X-Security-Proof': 'fixture-cyber-session-proof' },
        singleUseAuthorization: true,
      })
    )
  )
  expect(post).toHaveBeenCalledWith(
    expect.any(String),
    expect.objectContaining({ scope, context: request }),
    expect.anything()
  )
  expect(
    await screen.findByRole('switch', { name: 'Risk control' })
  ).not.toBeChecked()
})

test('key management deletes the selected masked key from only the selected engine after verification', async () => {
  instances = [
    {
      id: 'rp_review',
      name: 'Review fixture',
      plugin: 'content-moderation',
      enabled: false,
      global: true,
      groups: [],
      models: [],
      config: {},
    },
  ]
  const scope = 'moderation.provider_keys.update'
  const fingerprint = 'a'.repeat(64)
  const openAIKeys = {
    keys: [{ fingerprint, masked: '••••1234' }],
    locked: false,
  }
  const typeSafeKeys = {
    keys: [{ fingerprint: 'b'.repeat(64), masked: '••••9876' }],
    locked: false,
  }
  const get = vi.mocked(api.get).getMockImplementation()
  vi.mocked(api.get).mockImplementation(async (url, config) => {
    if (url === '/api/request_plugin/moderation/keys') {
      return {
        data: {
          success: true,
          data: {
            config_version: 7,
            engines: { openai: openAIKeys, typesafe: typeSafeKeys },
          },
        },
      }
    }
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
    if (!get) throw new Error(`Unexpected GET ${url}`)
    return get(url, config)
  })
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        scope,
        method: '2fa',
        proof_token: 'fixture-key-proof',
        expires_at: Math.floor(Date.now() / 1000) + 60,
      },
    },
  })
  const put = vi.spyOn(api, 'put').mockResolvedValue({
    data: {
      success: true,
      data: {
        config_version: 8,
        engines: {
          openai: { keys: [], locked: false },
          typesafe: typeSafeKeys,
        },
      },
    },
  })
  const user = userEvent.setup()
  renderInstances()
  await user.click(await screen.findByRole('button', { name: 'Manage Keys' }))
  const dialog = screen.getByRole('dialog', { name: 'Manage Keys' })
  await user.click(await within(dialog).findByRole('tab', { name: 'TypeSafe' }))
  expect(
    await within(dialog).findByRole('checkbox', { name: 'Remove key ••••9876' })
  ).not.toBeChecked()
  expect(
    within(dialog).queryByRole('checkbox', { name: 'Remove key ••••1234' })
  ).not.toBeInTheDocument()
  await user.click(within(dialog).getByRole('tab', { name: 'OpenAI' }))
  const remove = await within(dialog).findByRole('checkbox', {
    name: 'Remove key ••••1234',
  })
  expect(within(dialog).queryByText('••••9876')).not.toBeInTheDocument()
  expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled()
  await user.click(remove)
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(put).not.toHaveBeenCalled()
  await user.type(
    await screen.findByLabelText('Authenticator code or backup code'),
    '123456'
  )
  await user.click(screen.getByRole('button', { name: 'Verify' }))
  const request = {
    expected_config_version: 7,
    instance_id: 'rp_review',
    engine: 'openai',
    mode: 'append',
    keys: [],
    delete_hashes: [fingerprint],
  }
  await waitFor(() =>
    expect(put).toHaveBeenCalledExactlyOnceWith(
      '/api/request_plugin/moderation/keys',
      request,
      expect.objectContaining({
        headers: { 'X-Security-Proof': 'fixture-key-proof' },
        singleUseAuthorization: true,
      })
    )
  )
  expect(post).toHaveBeenCalledWith(
    expect.any(String),
    expect.objectContaining({
      scope,
      context: {
        expected_config_version: 7,
        instance_id: 'rp_review',
        engine: 'openai',
        mode: 'append',
        delete_hashes: [fingerprint],
        key_digest:
          'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
    }),
    expect.anything()
  )
})

test('the moderation mail language label follows the interface language', async () => {
  riskControlEnabled = false
  const previousGet = vi.mocked(api.get).getMockImplementation()
  vi.mocked(api.get).mockImplementation(async (url, config) => {
    if (url === '/api/request_plugin/moderation/mail-template') {
      return { data: { success: false, message: 'Template unavailable' } }
    }
    if (!previousGet) throw new Error(`Unexpected GET ${url}`)
    return previousGet(url, config)
  })
  const language = createInstance()
  await language.init({
    lng: 'en',
    fallbackLng: false,
    resources: { en: { translation: {} }, fr: french },
  })
  const user = userEvent.setup()
  renderInstances(language)
  await user.click(
    await screen.findByRole('button', { name: 'Moderation email templates' })
  )
  expect(
    within(screen.getByRole('dialog')).getByLabelText('Language')
  ).toBeVisible()

  await act(() => language.changeLanguage('fr'))

  expect(
    within(screen.getByRole('dialog')).getByLabelText('Langue')
  ).toBeVisible()
})

test('moderation mail previews an unsaved draft without saving or loading links', async () => {
  riskControlEnabled = false
  const previousGet = vi.mocked(api.get).getMockImplementation()
  const template = { subject: 'Default notice', html: '<p>{{request_id}}</p>' }
  vi.mocked(api.get).mockImplementation(async (url, config) => {
    if (url === '/api/request_plugin/moderation/mail-template') {
      return {
        data: {
          success: true,
          data: {
            config_version: 7,
            is_custom: false,
            template,
            default_template: template,
            placeholders: ['request_id'],
            max_subject: 200,
            max_html: 30000,
          },
        },
      }
    }
    if (!previousGet) throw new Error(`Unexpected GET ${url}`)
    return previousGet(url, config)
  })
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        subject: 'Draft notice',
        html: '<p>Preview content</p><a href="https://example.test">Help</a>',
      },
    },
  })
  const put = vi.spyOn(api, 'put')
  const user = userEvent.setup()
  renderInstances()
  await user.click(
    await screen.findByRole('button', { name: 'Moderation email templates' })
  )
  const dialog = screen.getByRole('dialog', {
    name: 'Moderation email templates',
  })
  const subject = await within(dialog).findByRole('textbox', {
    name: 'Subject',
  })
  await user.clear(subject)
  await user.type(subject, 'Draft notice')
  await user.click(within(dialog).getByRole('button', { name: 'Preview' }))
  const frame = await within(dialog).findByTitle('Email preview')
  expect(frame).toHaveAttribute('sandbox', '')
  expect(frame.getAttribute('srcdoc')).toContain("default-src 'none'")
  expect(frame.getAttribute('srcdoc')).toContain('Preview content')
  expect(frame.getAttribute('srcdoc')).not.toContain('href=')
  expect(post).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/mail-template/preview',
    {
      event: 'content_moderation.violation_notice',
      locale: 'en',
      template: { ...template, subject: 'Draft notice' },
    },
    expect.anything()
  )
  expect(put).not.toHaveBeenCalled()
})

test('restoring a moderation mail template requires proof and removes only its override', async () => {
  riskControlEnabled = false
  const previousGet = vi.mocked(api.get).getMockImplementation()
  const scope = 'moderation.mail_templates.update'
  const defaults = { subject: 'Built-in notice', html: '<p>{{request_id}}</p>' }
  const saved = {
    config_version: 7,
    is_custom: true,
    template: { ...defaults, subject: 'Custom notice' },
    default_template: defaults,
    placeholders: ['request_id'],
    max_subject: 200,
    max_html: 30000,
  }
  vi.mocked(api.get).mockImplementation(async (url, config) => {
    if (url === '/api/request_plugin/moderation/mail-template') {
      return { data: { success: true, data: saved } }
    }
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
    if (!previousGet) throw new Error(`Unexpected GET ${url}`)
    return previousGet(url, config)
  })
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        scope,
        method: '2fa',
        proof_token: 'fixture-mail-proof',
        expires_at: Math.floor(Date.now() / 1000) + 60,
      },
    },
  })
  const put = vi.spyOn(api, 'put').mockResolvedValue({
    data: {
      success: true,
      data: {
        ...saved,
        config_version: 8,
        is_custom: false,
        template: defaults,
      },
    },
  })
  const user = userEvent.setup()
  renderInstances()
  await user.click(
    await screen.findByRole('button', { name: 'Moderation email templates' })
  )
  const dialog = screen.getByRole('dialog', {
    name: 'Moderation email templates',
  })
  await user.click(
    await within(dialog).findByRole('button', { name: 'Restore defaults' })
  )
  const confirmation = screen.getByRole('alertdialog', {
    name: 'Restore defaults',
  })
  expect(put).not.toHaveBeenCalled()
  await user.click(
    within(confirmation).getByRole('button', { name: 'Restore defaults' })
  )
  await user.type(
    await screen.findByLabelText('Authenticator code or backup code'),
    '123456'
  )
  expect(put).not.toHaveBeenCalled()
  await user.click(screen.getByRole('button', { name: 'Verify' }))
  const target = {
    expected_config_version: 7,
    event: 'content_moderation.violation_notice',
    locale: 'en',
  }
  await waitFor(() => {
    expect(
      within(dialog).getByRole('textbox', { name: 'Subject' })
    ).toHaveValue('Built-in notice')
    expect(
      within(dialog).getByRole('button', { name: 'Restore defaults' })
    ).toBeDisabled()
  })
  expect(post).toHaveBeenCalledWith(
    expect.any(String),
    expect.objectContaining({
      scope,
      context: { ...target, template_digest: '' },
    }),
    expect.anything()
  )
  expect(put).toHaveBeenCalledExactlyOnceWith(
    '/api/request_plugin/moderation/mail-template',
    { ...target, template: null },
    expect.objectContaining({
      headers: { 'X-Security-Proof': 'fixture-mail-proof' },
      singleUseAuthorization: true,
    })
  )
})

test.each([
  { state: 'new policy', invalidPolicy: false, instancesUnavailable: false },
  {
    state: 'malformed stored policy',
    invalidPolicy: true,
    instancesUnavailable: false,
  },
  {
    state: 'unavailable instance list',
    invalidPolicy: false,
    instancesUnavailable: true,
  },
])(
  'site Prompt Guard can be saved after verification with $state',
  async ({ invalidPolicy, instancesUnavailable }) => {
    vi.stubGlobal('crypto', webcrypto)
    riskControlEnabled = false
    instances = []
    const scope = 'moderation.prompt_guard.update'
    const previousGet = vi.mocked(api.get).getMockImplementation()
    const initial = {
      instance_id: 'site-prompt-guard',
      config_version: 7,
      configured: invalidPolicy || instancesUnavailable,
      risk_control_enabled: instancesUnavailable,
      policy_load_error: invalidPolicy
        ? 'invalid_site_prompt_guard'
        : undefined,
      policy: {
        all_groups: !invalidPolicy,
        groups: [],
        config: { promptGuardMode: instancesUnavailable ? 'blocking' : 'off' },
      },
      schema: {
        type: 'object',
        properties: {
          promptGuardMode: {
            type: 'string',
            title: 'Prompt Guard mode',
            enum: ['off', 'async_audit', 'blocking'],
            enumTitles: ['Off', 'Background review', 'Blocking review'],
          },
        },
      },
    }
    vi.mocked(api.get).mockImplementation(async (url, config) => {
      if (instancesUnavailable && url === '/api/request_plugin/instances') {
        return {
          data: { success: false, message: 'Instance catalog is unavailable' },
        }
      }
      if (url === '/api/request_plugin/moderation/prompt_guard/config') {
        return { data: { success: true, data: initial } }
      }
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
      if (!previousGet) throw new Error(`Unexpected GET ${url}`)
      return previousGet(url, config)
    })
    const post = vi.spyOn(api, 'post').mockResolvedValue({
      data: {
        success: true,
        data: {
          scope,
          method: '2fa',
          proof_token: 'fixture-guard-config-proof',
          expires_at: Math.floor(Date.now() / 1000) + 60,
        },
      },
    })
    const policy = {
      all_groups: true,
      groups: [],
      config: { promptGuardMode: instancesUnavailable ? 'off' : 'async_audit' },
    }
    const put = vi.spyOn(api, 'put').mockResolvedValue({
      data: {
        success: true,
        data: { ...initial, configured: true, config_version: 8, policy },
      },
    })
    const user = userEvent.setup()
    renderInstances()
    if (instancesUnavailable) {
      expect(
        await screen.findByText('Instance catalog is unavailable')
      ).toBeVisible()
      expect(screen.getByRole('button', { name: 'Add' })).toBeDisabled()
    }
    await user.click(
      await screen.findByRole('button', { name: 'Site Prompt Guard policy' })
    )
    const dialog = screen.getByRole('dialog', {
      name: 'Site Prompt Guard policy',
    })
    if (invalidPolicy) {
      expect(await within(dialog).findByRole('alert')).toHaveTextContent(
        'Configuration load error: invalid_site_prompt_guard'
      )
      await user.click(
        within(dialog).getByRole('switch', { name: 'All Groups' })
      )
    }
    await user.click(
      await within(dialog).findByRole('combobox', { name: 'Prompt Guard mode' })
    )
    await user.click(
      await screen.findByRole('option', {
        name: instancesUnavailable ? 'Off' : 'Background review',
      })
    )
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(put).not.toHaveBeenCalled()
    await user.type(
      await screen.findByLabelText('Authenticator code or backup code'),
      '123456'
    )
    await user.click(screen.getByRole('button', { name: 'Verify' }))
    await waitFor(() =>
      expect(put).toHaveBeenCalledExactlyOnceWith(
        '/api/request_plugin/moderation/prompt_guard/config',
        {
          expected_config_version: 7,
          policy_json: JSON.stringify(policy),
          confirm_prompt_guard_blocking: false,
        },
        expect.objectContaining({
          headers: { 'X-Security-Proof': 'fixture-guard-config-proof' },
          singleUseAuthorization: true,
        })
      )
    )
    expect(post).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({
        scope,
        context: {
          expected_config_version: 7,
          policy_digest: expect.stringMatching(/^[a-f0-9]{64}$/),
        },
      }),
      expect.anything()
    )
  }
)

test('the content moderation editor hides the inactive legacy Prompt Guard controls after site takeover', async () => {
  sitePromptGuardConfigured = true
  instances = [
    {
      id: 'rp_legacy_guard',
      name: 'Review fixture',
      plugin: 'content-moderation',
      enabled: false,
      global: true,
      groups: [],
      models: [],
      config: { promptGuardMode: 'blocking' },
    },
  ]
  const previousGet = vi.mocked(api.get).getMockImplementation()
  vi.mocked(api.get).mockImplementation(async (url, config) => {
    if (url === '/api/task_plugin_options') {
      return {
        data: {
          success: true,
          data: [
            {
              ...moderationPlugin,
              configSchema: {
                type: 'object',
                properties: {
                  promptGuardMode: {
                    type: 'string',
                    title: 'Prompt Guard mode',
                    enum: ['off', 'blocking'],
                  },
                  blockMessage: { type: 'string', title: 'Block message' },
                },
              },
            },
          ],
        },
      }
    }
    if (!previousGet) throw new Error(`Unexpected GET ${url}`)
    return previousGet(url, config)
  })
  const user = userEvent.setup()
  renderInstances()
  await user.click(
    await screen.findByRole('button', { name: 'Edit Review fixture' })
  )
  const dialog = screen.getByRole('dialog')
  expect(
    within(dialog).getByRole('textbox', { name: 'Block message' })
  ).toBeVisible()
  expect(
    within(dialog).queryByRole('combobox', { name: 'Prompt Guard mode' })
  ).not.toBeInTheDocument()
})

test('the saved proxy catalog submits new URLs once and prevents deleting a referenced proxy', async () => {
  const put = vi.spyOn(api, 'put').mockResolvedValue({
    data: { success: true, data: { config_version: 8, proxies: [] } },
  })
  const user = userEvent.setup()
  renderInstances()
  await user.click(
    await screen.findByRole('button', { name: 'Saved audit proxies' })
  )
  const dialog = screen.getByRole('dialog', { name: 'Saved audit proxies' })
  expect(
    await within(dialog).findByRole('button', { name: 'Delete In use proxy' })
  ).toBeDisabled()
  const bound = within(dialog).getByRole('group', { name: 'In use proxy' })
  expect(within(bound).getByLabelText('Proxy URL')).toHaveValue('')
  await user.click(within(dialog).getByRole('button', { name: 'Add proxy' }))
  const url = within(dialog).getAllByLabelText('Proxy URL')[1]
  expect(url).toHaveAttribute('type', 'password')
  await user.type(within(dialog).getAllByLabelText('Name')[1], 'Secondary')
  fireEvent.change(url, { target: { value: 'socks5h://example.invalid:1080' } })
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  await waitFor(() =>
    expect(put).toHaveBeenCalledWith(
      '/api/request_plugin/moderation/proxies',
      {
        expected_config_version: 7,
        proxies: [
          { id: 'proxy-active', name: 'In use proxy' },
          {
            name: 'Secondary',
            url: 'socks5h://example.invalid:1080',
          },
        ],
      },
      expect.anything()
    )
  )
})

test('a bound proxy with legacy expiry can replace its URL without modifying expiry', async () => {
  const put = vi.spyOn(api, 'put').mockResolvedValue({
    data: { success: true, data: { config_version: 8, proxies: [] } },
  })
  const user = userEvent.setup()
  renderInstances()
  await user.click(
    await screen.findByRole('button', { name: 'Saved audit proxies' })
  )
  const dialog = screen.getByRole('dialog', { name: 'Saved audit proxies' })
  const proxy = await within(dialog).findByRole('group', {
    name: 'In use proxy',
  })
  expect(within(proxy).queryByText('Expires at')).not.toBeInTheDocument()
  const url = within(proxy).getByLabelText('Proxy URL')
  expect(url).toHaveAttribute('type', 'password')
  expect(url).toHaveValue('')
  fireEvent.change(url, {
    target: { value: 'socks5h://replacement.invalid:1080' },
  })
  expect(
    within(proxy).queryByRole('button', { name: 'Check proxy quality' })
  ).not.toBeInTheDocument()
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  await waitFor(() =>
    expect(put).toHaveBeenCalledWith(
      '/api/request_plugin/moderation/proxies',
      {
        expected_config_version: 7,
        proxies: [
          {
            id: 'proxy-active',
            name: 'In use proxy',
            url: 'socks5h://replacement.invalid:1080',
          },
        ],
      },
      expect.anything()
    )
  )
})

test('adding content moderation leaves the instance disabled until explicitly enabled', async () => {
  const put = mockSave()
  const { user, dialog } = await openNewInstance(/Content moderation/)

  expect(
    within(dialog).getByRole('switch', { name: 'Enabled' })
  ).not.toBeChecked()
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  expect(put.mock.calls[0][1]).toMatchObject({
    instances: [...instances, { plugin: 'content-moderation', enabled: false }],
  })
})

test('the page shows its title and each instance in order with its scope and plugin', async () => {
  renderInstances()
  await screen.findByText('Block secrets')

  expect(
    screen.getByRole('heading', { name: 'Request processing' })
  ).toBeVisible()

  const rows = screen.getAllByRole('row').slice(1)
  expect(
    rows.map((row) => within(row).getAllByRole('cell')[1].textContent)
  ).toEqual(['Block secrets', 'VIP filter', 'Channel filter'])
  expect(rows[0]).toHaveTextContent('All requests')
  expect(rows[0]).toHaveTextContent('Request filter')
  expect(rows[1]).toHaveTextContent('vip, svip')
  expect(rows[1]).toHaveTextContent('Models: gpt-4o, claude-sonnet-4-5')
  expect(rows[0]).not.toHaveTextContent('Models:')
  expect(rows[2]).toHaveTextContent('Channels only')
  expect(
    within(rows[1]).getByRole('switch', { name: 'Enable VIP filter' })
  ).not.toBeChecked()
})

test('moving an instance down saves the whole list in the new order', async () => {
  const put = mockSave()
  const user = userEvent.setup()
  renderInstances()
  await screen.findByText('Block secrets')

  expect(
    screen.getByRole('button', { name: 'Move Block secrets up' })
  ).toBeDisabled()
  await user.click(
    screen.getByRole('button', { name: 'Move Block secrets down' })
  )

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  expect(put).toHaveBeenCalledWith(
    '/api/request_plugin/instances',
    {
      instances: [instances[1], instances[0], instances[2]],
      expected_config_version: 7,
    },
    expect.anything()
  )
  await waitFor(() =>
    expect(
      within(screen.getAllByRole('row')[1]).getAllByRole('cell')[1]
    ).toHaveTextContent('VIP filter')
  )
})

test('deleting an instance after confirmation saves the list without it', async () => {
  const put = mockSave()
  const user = userEvent.setup()
  renderInstances()
  await screen.findByText('Block secrets')

  await user.click(screen.getByRole('button', { name: 'Delete VIP filter' }))
  const confirm = await screen.findByRole('alertdialog', {
    name: 'Delete instance?',
  })
  await user.click(within(confirm).getByRole('button', { name: 'Delete' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  expect(put.mock.calls[0][1]).toEqual({
    instances: [instances[0], instances[2]],
    expected_config_version: 7,
  })
})

test('an open editor does not use a newer list version for its old draft', async () => {
  const put = vi.spyOn(api, 'put').mockRejectedValue({
    response: {
      status: 409,
      data: {
        message: 'Request processing changed. Reload before saving again.',
      },
    },
  })
  const user = userEvent.setup()
  renderInstances()
  await user.click(
    await screen.findByRole('button', { name: 'Edit Block secrets' })
  )
  const dialog = await screen.findByRole('dialog')
  client.setQueryData(['request-plugin-instances'], {
    instances: instances.map((item) => ({
      ...item,
      name: `${item.name} updated`,
    })),
    config_version: 8,
  })
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  await waitFor(() =>
    expect(put).toHaveBeenCalledWith(
      '/api/request_plugin/instances',
      expect.objectContaining({ expected_config_version: 7 }),
      expect.anything()
    )
  )
  expect(
    await within(dialog).findByText(
      'Request processing changed. Reload before saving again.'
    )
  ).toBeVisible()
})

test('adding an instance starts from the plugin cards and can go back to them', async () => {
  const user = userEvent.setup()
  renderInstances()
  await screen.findByText('Block secrets')
  await user.click(screen.getByRole('button', { name: 'Add' }))
  const picker = await screen.findByRole('dialog', {
    name: 'Add request processing',
  })

  const card = within(picker).getByRole('button', { name: /Request filter/ })
  expect(card).toHaveTextContent('3 added')
  expect(card).toHaveTextContent('Refuses the request when it fails')
  expect(within(picker).queryByRole('button', { name: /Kling/ })).toBeNull()
  await user.click(card)
  await user.click(screen.getByRole('button', { name: 'Other plugins' }))

  expect(
    await screen.findByRole('dialog', { name: 'Add request processing' })
  ).toBeVisible()
})

test('a new instance is named after its plugin and can be renamed in its title', async () => {
  const put = mockSave()
  const { user, dialog } = await openNewInstance()

  await user.click(within(dialog).getByRole('button', { name: 'Rename' }))
  const name = within(dialog).getByRole('textbox', { name: 'Name' })
  expect(name).toHaveValue('Request filter')
  await user.clear(name)
  await user.type(name, 'Block payroll{Enter}')
  expect(within(dialog).queryByRole('textbox', { name: 'Name' })).toBeNull()
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  const saved = (put.mock.calls[0][1] as { instances: RequestPluginInstance[] })
    .instances
  expect(saved[3]).toMatchObject({
    name: 'Block payroll',
    enabled: true,
    global: true,
    groups: [],
  })
})

test('a new instance renders every config field type with the schema defaults prefilled', async () => {
  const { dialog } = await openNewInstance()

  expect(
    within(dialog).getByRole('textbox', { name: 'Refusal message' })
  ).toHaveValue('Blocked by policy')
  expect(
    within(dialog).getByRole('combobox', { name: 'Action' })
  ).toHaveTextContent('Refuse')
  const limit = within(dialog).getByRole('spinbutton', { name: 'Limit' })
  expect(limit).toHaveValue(null)
  expect(limit).toHaveAttribute('placeholder', '10')
  expect(
    within(dialog).getByRole('switch', { name: 'Case sensitive' })
  ).toBeChecked()
  expect(within(dialog).getByRole('button', { name: 'Email' })).toHaveAttribute(
    'aria-pressed',
    'true'
  )
  expect(within(dialog).getByRole('button', { name: 'Phone' })).toHaveAttribute(
    'aria-pressed',
    'false'
  )
  expect(
    within(dialog).getByRole('textbox', { name: 'Keywords' })
  ).toHaveAttribute('placeholder', 'secret\npassword')
  const rules = within(dialog).getByRole('textbox', { name: 'Rules' })
  expect(rules).toHaveValue('')
  expect(within(dialog).getByText(/"pattern": "x"/)).toBeVisible()
  expect(within(dialog).getByRole('textbox', { name: 'Notes' }).tagName).toBe(
    'TEXTAREA'
  )
})

test('scope and config values reach the saved list', async () => {
  const put = mockSave()
  const { user, dialog } = await openNewInstance()

  expect(
    within(dialog).getByText('Refuses the request when it fails')
  ).toBeVisible()
  await user.click(within(dialog).getByRole('radio', { name: /Chosen groups/ }))
  await user.click(
    within(dialog).getByRole('combobox', { name: 'Select groups' })
  )
  await user.click(await screen.findByRole('option', { name: 'vip' }))
  await user.keyboard('{Escape}')
  fireEvent.change(
    within(dialog).getByRole('textbox', { name: 'Refusal message' }),
    { target: { value: 'Custom refusal' } }
  )
  fireEvent.change(within(dialog).getByRole('spinbutton', { name: 'Limit' }), {
    target: { value: '25' },
  })
  fireEvent.change(within(dialog).getByRole('textbox', { name: 'Keywords' }), {
    target: { value: 'alpha\n\n beta ' },
  })
  fireEvent.input(within(dialog).getByRole('textbox', { name: 'Rules' }), {
    target: { value: '[{"id":"r1","pattern":"a+"}]' },
  })
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  const saved = (put.mock.calls[0][1] as { instances: RequestPluginInstance[] })
    .instances
  expect(saved.slice(0, 3)).toEqual(instances)
  expect(saved[3]).toEqual({
    id: '',
    name: 'Request filter',
    plugin: 'request-filter',
    enabled: true,
    global: false,
    groups: ['vip'],
    models: [],
    config: {
      message: 'Custom refusal',
      mode: 'reject',
      limit: 25,
      caseSensitive: true,
      categories: ['email'],
      keywords: ['alpha', 'beta'],
      rules: [{ id: 'r1', pattern: 'a+' }],
    },
  })
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
})

test('chosen groups need at least one group before the instance saves', async () => {
  const put = mockSave()
  const { user, dialog } = await openNewInstance()

  await user.click(within(dialog).getByRole('radio', { name: /Chosen groups/ }))
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(within(dialog).getByText('Pick at least one group')).toBeVisible()
  expect(put).not.toHaveBeenCalled()
  await user.click(
    within(dialog).getByRole('radio', { name: /Channels that add it/ })
  )
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  const saved = (put.mock.calls[0][1] as { instances: RequestPluginInstance[] })
    .instances
  expect(saved[3]).toMatchObject({ global: false, groups: [] })
})

test('an instance for chosen groups opens with those groups picked', async () => {
  const user = userEvent.setup()
  renderInstances()
  await screen.findByText('VIP filter')

  await user.click(screen.getByRole('button', { name: 'Edit VIP filter' }))
  const dialog = await screen.findByRole('dialog')

  expect(
    within(dialog).getByRole('radio', { name: /Chosen groups/ })
  ).toBeChecked()
  expect(
    within(dialog).getByRole('radio', { name: /Chosen models/ })
  ).toBeChecked()
  expect(within(dialog).getByText('gpt-4o')).toBeVisible()
  expect(within(dialog).getByText('claude-sonnet-4-5')).toBeVisible()
  expect(
    within(dialog).getByRole('switch', { name: 'Enabled' })
  ).not.toBeChecked()
  expect(
    within(dialog).queryByRole('button', { name: 'Other plugins' })
  ).toBeNull()
})

test('chosen models, picked or typed in, reach the saved instance', async () => {
  const put = mockSave()
  const { user, dialog } = await openNewInstance()

  expect(
    within(dialog).getByRole('radio', { name: /All models/ })
  ).toBeChecked()
  await user.click(within(dialog).getByRole('radio', { name: /Chosen models/ }))
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(within(dialog).getByText('Pick at least one model')).toBeVisible()
  expect(put).not.toHaveBeenCalled()

  const picker = within(dialog).getByRole('combobox', {
    name: 'Select models or add custom ones',
  })
  await user.click(picker)
  await user.click(await screen.findByRole('option', { name: 'gpt-4o' }))
  await user.type(picker, 'my-model{Enter}')
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  const saved = (put.mock.calls[0][1] as { instances: RequestPluginInstance[] })
    .instances
  expect(saved[3]).toMatchObject({
    global: true,
    models: ['gpt-4o', 'my-model'],
  })
})

test('switching back to all models saves an empty model list', async () => {
  instances[1] = { ...instances[1], config: { message: 'No' } }
  const put = mockSave()
  const user = userEvent.setup()
  renderInstances()
  await screen.findByText('VIP filter')

  await user.click(screen.getByRole('button', { name: 'Edit VIP filter' }))
  const dialog = await screen.findByRole('dialog')
  await user.click(within(dialog).getByRole('radio', { name: /All models/ }))
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  const saved = (put.mock.calls[0][1] as { instances: RequestPluginInstance[] })
    .instances
  expect(saved[1]).toMatchObject({ groups: ['vip', 'svip'], models: [] })
})

test('a config the gateway rejects keeps the editor open with its message', async () => {
  vi.spyOn(api, 'put').mockResolvedValue({
    data: {
      success: false,
      message: 'Rule "r1" has an invalid regular expression',
    },
  })
  const { user, dialog } = await openNewInstance()

  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(
    await within(dialog).findByText(
      'Rule "r1" has an invalid regular expression'
    )
  ).toBeVisible()
  expect(screen.getByRole('dialog')).toBeVisible()
})

test('malformed JSON in a config field is reported on that field and nothing is saved', async () => {
  const put = mockSave()
  const { user, dialog } = await openNewInstance()

  fireEvent.input(within(dialog).getByRole('textbox', { name: 'Rules' }), {
    target: { value: '[{' },
  })
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(within(dialog).getByRole('alert')).toHaveTextContent('Invalid JSON')
  expect(
    within(dialog).getByRole('textbox', { name: 'Rules' })
  ).toHaveAttribute('aria-invalid', 'true')
  expect(put).not.toHaveBeenCalled()
})

test('plugin names follow the interface language when the plugin has one', async () => {
  const language = createInstance()
  await language.init({
    lng: 'zh',
    fallbackLng: 'en',
    resources: { zh: { translation: {} } },
  })
  renderInstances(language)
  await screen.findByText('Block secrets')

  expect(screen.getAllByRole('row')[1]).toHaveTextContent('请求过滤')
  expect(screen.queryByText('Request filter')).toBeNull()
})

test('an instance whose plugin is disabled or removed is marked in the list', async () => {
  instances[2] = { ...instances[2], plugin: 'removed-plugin' }
  renderInstances()
  await screen.findByText('Block secrets')

  const rows = screen.getAllByRole('row').slice(1)
  expect(await within(rows[2]).findByText('Plugin disabled')).toBeVisible()
  expect(within(rows[0]).queryByText('Plugin disabled')).toBeNull()
})

const scopedPlugin: TaskPluginOption = {
  key: 'scoped-filter',
  name: 'Scoped filter',
  icon: 'text:SF',
  models: [],
  transform: true,
  scope: { models: ['gpt-4o', 'claude-sonnet-4-5'], channelTypes: [1, 14] },
}

function mockPluginsWithScope(plugin: TaskPluginOption) {
  const get = vi.mocked(api.get)
  const original = get.getMockImplementation()
  get.mockImplementation(async (url, config) => {
    if (url === '/api/task_plugin_options') {
      return { data: { success: true, data: [filterPlugin, plugin] } }
    }
    if (!original) throw new Error(`Unexpected GET ${url}`)
    return original(url, config)
  })
}

test('a plugin with a suggested scope starts on it and saves the scope it shows', async () => {
  mockPluginsWithScope(scopedPlugin)
  const put = mockSave()
  const user = userEvent.setup()
  renderInstances()
  await screen.findByText('Block secrets')
  await user.click(screen.getByRole('button', { name: 'Add' }))
  const picker = await screen.findByRole('dialog', {
    name: 'Add request processing',
  })
  await user.click(
    within(picker).getByRole('button', { name: /Scoped filter/ })
  )
  const dialog = screen.getByRole('dialog')

  expect(
    within(dialog).getByRole('radio', { name: /Where the plugin suggests/ })
  ).toBeChecked()
  expect(dialog).toHaveTextContent('OpenAI')
  expect(dialog).toHaveTextContent('Anthropic')
  expect(dialog).toHaveTextContent('claude-sonnet-4-5')
  // The plugin's scope names the models; the model choice is hidden.
  expect(
    within(dialog).queryByRole('radio', { name: /Chosen models/ })
  ).toBeNull()
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  const saved = (put.mock.calls[0][1] as { instances: RequestPluginInstance[] })
    .instances
  expect(saved[3]).toMatchObject({
    plugin: 'scoped-filter',
    global: false,
    groups: [],
    models: [],
    plugin_scope: {
      models: ['gpt-4o', 'claude-sonnet-4-5'],
      channel_types: [1, 14],
    },
  })
})

test('choosing another place for a scoped plugin saves no plugin scope', async () => {
  mockPluginsWithScope(scopedPlugin)
  const put = mockSave()
  const user = userEvent.setup()
  renderInstances()
  await screen.findByText('Block secrets')
  await user.click(screen.getByRole('button', { name: 'Add' }))
  const picker = await screen.findByRole('dialog', {
    name: 'Add request processing',
  })
  await user.click(
    within(picker).getByRole('button', { name: /Scoped filter/ })
  )
  const dialog = screen.getByRole('dialog')
  await user.click(within(dialog).getByRole('radio', { name: /All requests/ }))
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  const saved = (put.mock.calls[0][1] as { instances: RequestPluginInstance[] })
    .instances
  expect(saved[3]).toMatchObject({ plugin: 'scoped-filter', global: true })
  expect(saved[3].plugin_scope).toBeUndefined()
})

test('a plugin that changed its scope is marked and its review saves the new scope', async () => {
  mockPluginsWithScope(scopedPlugin)
  instances.push({
    id: 'rp_dddd4444',
    name: 'Scoped',
    plugin: 'scoped-filter',
    enabled: true,
    global: false,
    groups: [],
    models: [],
    config: {},
    plugin_scope: { models: ['gpt-4o'], channel_types: [1] },
  })
  const put = mockSave()
  const user = userEvent.setup()
  renderInstances()
  await screen.findByText('Scoped')

  const rows = screen.getAllByRole('row').slice(1)
  expect(rows[3]).toHaveTextContent('Where the plugin suggests')
  expect(
    within(rows[3]).getByText('Plugin changed where it runs')
  ).toBeVisible()
  // An instance whose plugin did not change shows no mark.
  expect(within(rows[0]).queryByText('Plugin changed where it runs')).toBeNull()

  await user.click(within(rows[3]).getByRole('button', { name: /Review/ }))
  const dialog = await screen.findByRole('dialog')
  expect(dialog).toHaveTextContent(
    'The plugin changed where it runs. Saving confirms the new range.'
  )
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  await waitFor(() => expect(put).toHaveBeenCalledOnce())
  const saved = (put.mock.calls[0][1] as { instances: RequestPluginInstance[] })
    .instances
  expect(saved[3].plugin_scope).toEqual({
    models: ['gpt-4o', 'claude-sonnet-4-5'],
    channel_types: [1, 14],
  })
})
