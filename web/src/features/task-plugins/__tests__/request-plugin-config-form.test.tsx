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
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  within,
  waitFor,
} from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'

import type { TaskPluginOption } from '@/features/channels/api'
import { api } from '@/lib/api'

import { RequestPluginInstanceEditor } from '../components/request-plugin-instance-editor'
import type { RequestPluginInstance } from '../types'

vi.mock('@/lib/lobe-icon', () => ({ getLobeIcon: () => null }))

const imagePlugin: TaskPluginOption = {
  key: 'image-compress',
  name: 'Image compress',
  models: [],
  task: false,
  provider: false,
  transform: true,
  optional: true,
  configSchema: {
    type: 'object',
    properties: {
      mode: {
        type: 'string',
        title: 'Mode',
        enum: ['lossless', 'lossy'],
        enumTitles: ['Lossless', 'Lossy'],
        default: 'lossless',
      },
      minBytes: {
        type: 'integer',
        title: 'Minimum image size',
        unit: 'byte',
        minimum: 0,
        default: 512000,
      },
      maxSide: {
        type: 'integer',
        title: 'Maximum side length',
        unit: 'pixel',
        minimum: 16,
        maximum: 16384,
        default: 2048,
        visibleWhen: { mode: ['lossy'] },
      },
      quality: {
        type: 'integer',
        title: 'Quality',
        minimum: 1,
        maximum: 100,
        default: 85,
        visibleWhen: { mode: ['lossy'] },
      },
    },
  },
}

const filterPlugin: TaskPluginOption = {
  key: 'request-filter',
  name: 'Request filter',
  models: [],
  task: false,
  provider: false,
  transform: true,
  configSchema: {
    type: 'object',
    properties: {
      keywords: {
        type: 'string',
        title: 'Keywords',
        format: 'textarea',
        maxLength: 24,
        examples: ['spam\nscam'],
      },
      blocked: {
        type: 'string',
        title: 'Keyword list',
        format: 'keywords',
        maxLength: 1048576,
      },
      rules: {
        type: 'array',
        title: 'Rules',
        default: [],
        maxItems: 2,
        items: {
          type: 'object',
          title: 'Rule',
          required: ['pattern'],
          properties: {
            pattern: { type: 'string', title: 'Pattern', maxLength: 1024 },
            type: {
              type: 'string',
              title: 'Match type',
              enum: ['keyword', 'regex'],
              enumTitles: ['Keyword', 'Regular expression'],
              default: 'keyword',
            },
            id: { type: 'string', title: 'Rule ID', maxLength: 64 },
          },
        },
      },
    },
  },
}

const typeSafeDefaults = [
  { category: 'harassment', threshold: 0.98 },
  { category: 'harassment/threatening', threshold: 0.9 },
  { category: 'hate', threshold: 0.65 },
  { category: 'hate/threatening', threshold: 0.65 },
  { category: 'illicit', threshold: 0.95 },
  { category: 'illicit/violent', threshold: 0.95 },
  { category: 'self-harm', threshold: 0.65 },
  { category: 'self-harm/intent', threshold: 0.85 },
  { category: 'self-harm/instructions', threshold: 0.65 },
  { category: 'sexual', threshold: 0.65 },
  { category: 'sexual/minors', threshold: 0.65 },
  { category: 'violence', threshold: 0.95 },
  { category: 'violence/graphic', threshold: 0.95 },
]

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
      baseUrl: {
        type: 'string',
        title: 'OpenAI Base URL',
        format: 'url',
        default: 'https://api.openai.com',
        visibleWhen: { engine: ['openai'] },
      },
      url: {
        type: 'string',
        title: 'Moderation endpoint',
        format: 'url',
        visibleWhen: { engine: ['openai'] },
      },
      typeSafeBaseUrl: {
        type: 'string',
        title: 'TypeSafe Base URL',
        format: 'url',
        default: 'https://api.typesafe.ai',
        visibleWhen: { engine: ['typesafe'] },
      },
      apiKey: { type: 'string', title: 'API key', format: 'password' },
      engine: {
        type: 'string',
        title: 'Moderation engine',
        enum: ['openai', 'typesafe'],
        enumTitles: ['OpenAI', 'TypeSafe'],
        default: 'openai',
      },
      apiKeys: {
        type: 'array',
        title: 'OpenAI backup keys',
        visibleWhen: { engine: ['openai'] },
        items: {
          type: 'object',
          title: 'Backup key',
          required: ['key'],
          properties: {
            key: { type: 'string', title: 'API key', format: 'password' },
          },
        },
      },
      auditMode: {
        type: 'string',
        title: 'Audit mode',
        enum: ['enforce', 'observe'],
        enumTitles: ['Enforce synchronously', 'Observe in the background'],
        default: 'enforce',
      },
      auditBanHits: {
        type: 'integer',
        title: 'Legacy effective suspension threshold',
        default: 0,
      },
      auditAutoBanEnabled: { type: 'boolean', title: 'Automatic suspension' },
      auditBanThreshold: {
        type: 'integer',
        title: 'Hits before automatic suspension',
        minimum: 1,
        maximum: 1000,
      },
      promptGuardEndpoints: {
        type: 'array',
        title: 'Prompt Guard endpoints',
        items: {
          type: 'object',
          title: 'Review node',
          required: ['name', 'url'],
          properties: {
            name: { type: 'string', title: 'Node name', maxLength: 64 },
            urlMode: {
              type: 'string',
              title: 'Node address type',
              enum: ['endpoint', 'base'],
              enumTitles: ['Full endpoint URL', 'Base URL'],
              default: 'endpoint',
            },
            url: {
              type: 'string',
              title: 'Node address',
              format: 'url',
            },
            model: {
              type: 'string',
              title: 'Prompt Guard model',
              default: 'guard-model',
            },
            key: { type: 'string', title: 'API key', format: 'password' },
          },
        },
      },
      typeSafeThresholds: {
        type: 'array',
        title: 'TypeSafe risk thresholds',
        default: [],
        examples: [typeSafeDefaults],
        visibleWhen: { engine: ['typesafe'] },
        items: {
          type: 'object',
          title: 'Category threshold',
          required: ['category', 'threshold'],
          properties: {
            category: {
              type: 'string',
              title: 'Category',
              enum: typeSafeDefaults.map(({ category }) => category),
              enumTitles: typeSafeDefaults.map(({ category }) =>
                category === 'harassment' ? 'Harassment' : category
              ),
            },
            threshold: {
              type: 'number',
              title: 'Threshold',
              minimum: 0,
              maximum: 1,
            },
          },
        },
      },
    },
  },
}

beforeEach(() => {
  // jsdom cannot draw the sample image of the try panel.
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null)
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

async function openEditor(
  pluginName: string,
  instance: RequestPluginInstance | null = null,
  moderation = moderationPlugin
) {
  const user = userEvent.setup()
  const onSave = vi.fn<(instance: RequestPluginInstance) => void>()
  render(
    <QueryClientProvider client={new QueryClient()}>
      <RequestPluginInstanceEditor
        open
        instance={instance}
        plugins={[imagePlugin, filterPlugin, moderation]}
        instanceCounts={{}}
        groups={[]}
        models={[]}
        saving={false}
        onOpenChange={() => {}}
        onSave={onSave}
      />
    </QueryClientProvider>
  )
  if (!instance) {
    const picker = await screen.findByRole('dialog', {
      name: 'Add request processing',
    })
    await user.click(
      within(picker).getByRole('button', { name: new RegExp(pluginName) })
    )
  }
  const dialog = screen.getByRole('dialog')
  return { user, dialog, onSave }
}

test('each engine can select its own saved proxy without echoing the custom URL', async () => {
  const get = vi.spyOn(api, 'get').mockResolvedValue({
    data: {
      success: true,
      data: {
        config_version: 7,
        proxies: [
          { id: 'proxy-first', name: 'First proxy', in_use: false },
          { id: 'proxy-second', name: 'Second proxy', in_use: true },
        ],
      },
    },
  })
  const plugin: TaskPluginOption = {
    ...moderationPlugin,
    configSchema: {
      type: 'object',
      properties: {
        ...moderationPlugin.configSchema?.properties,
        openAIProxyId: {
          type: 'string',
          title: 'OpenAI saved proxy',
          visibleWhen: { engine: ['openai'] },
        },
        openAIProxy: {
          type: 'string',
          title: 'OpenAI audit proxy',
          format: 'password',
          visibleWhen: { engine: ['openai'] },
        },
        typeSafeProxyId: {
          type: 'string',
          title: 'TypeSafe saved proxy',
          visibleWhen: { engine: ['typesafe'] },
        },
      },
    },
  }
  const { user, dialog, onSave } = await openEditor(
    'Content moderation',
    null,
    plugin
  )
  const openAI = within(dialog).getByRole('combobox', {
    name: 'OpenAI saved proxy',
  })
  await within(openAI).findByRole('option', { name: 'First proxy' })
  await user.type(
    within(dialog).getByLabelText('OpenAI audit proxy'),
    'fixture-custom-proxy'
  )
  await user.selectOptions(openAI, 'proxy-first')
  expect(within(dialog).queryByLabelText('OpenAI audit proxy')).toBeNull()
  await user.click(
    within(dialog).getByRole('combobox', { name: 'Moderation engine' })
  )
  await user.click(await screen.findByRole('option', { name: 'TypeSafe' }))
  const typeSafe = within(dialog).getByRole('combobox', {
    name: 'TypeSafe saved proxy',
  })
  await within(typeSafe).findByRole('option', { name: 'Second proxy' })
  await user.selectOptions(typeSafe, 'proxy-second')
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(onSave.mock.calls[0][0].config).toMatchObject({
    engine: 'typesafe',
    openAIProxyId: 'proxy-first',
    typeSafeProxyId: 'proxy-second',
  })
  expect(onSave.mock.calls[0][0].config.openAIProxy).toBeUndefined()
  expect(get).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/proxies',
    expect.objectContaining({ signal: expect.any(AbortSignal) })
  )
})

test('a new moderation instance enables automatic suspension at ten hits', async () => {
  const { dialog } = await openEditor('Content moderation')
  expect(
    within(dialog).getByRole('switch', { name: 'Automatic suspension' })
  ).toBeChecked()
  expect(
    within(dialog).getByRole('spinbutton', {
      name: 'Hits before automatic suspension',
    })
  ).toHaveValue(10)
  expect(
    within(dialog).queryByText('Legacy effective suspension threshold')
  ).toBeNull()
})

test('disabling a legacy suspension preserves its editable threshold', async () => {
  const { user, dialog, onSave } = await openEditor('Content moderation', {
    id: 'rp_suspension_fixture',
    plugin: 'content-moderation',
    name: 'Content moderation',
    enabled: true,
    global: true,
    groups: [],
    models: [],
    config: { auditBanHits: 23 },
  })
  const toggle = within(dialog).getByRole('switch', {
    name: 'Automatic suspension',
  })
  const threshold = within(dialog).getByRole('spinbutton', {
    name: 'Hits before automatic suspension',
  })
  expect(toggle).toBeChecked()
  expect(threshold).toHaveValue(23)
  await user.click(toggle)
  expect(toggle).not.toBeChecked()
  expect(threshold).toHaveValue(23)
  fireEvent.change(threshold, { target: { value: '31' } })
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(onSave.mock.calls[0][0].config).toMatchObject({
    auditAutoBanEnabled: false,
    auditBanThreshold: 31,
  })
})

test('tests an unsaved Prompt Guard Base URL without saving the instance', async () => {
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        status: 'ok',
        ok: true,
        token_applied: true,
        probe_method: 'models',
        http_status: 200,
        latency_ms: 17,
      },
    },
  })
  const { user, dialog, onSave } = await openEditor('Content moderation')
  await user.click(
    within(dialog).getByRole('button', { name: 'Add Review node' })
  )
  const row = within(dialog).getByRole('listitem', { name: 'Review node 1' })
  const probe = within(row).getByRole('button', { name: 'Test connection' })
  expect(probe).toBeDisabled()
  fireEvent.change(within(row).getByLabelText(/^Node name/), {
    target: { value: 'Fixture scanner' },
  })
  await user.click(
    within(row).getByRole('combobox', { name: 'Node address type' })
  )
  await user.click(await screen.findByRole('option', { name: 'Base URL' }))
  const address = within(row).getByLabelText(/^Node address/, {
    selector: 'input',
  })
  fireEvent.change(address, {
    target: { value: 'https://guard.example.test/prefix' },
  })
  fireEvent.change(
    within(row).getByLabelText(/^API key/, { selector: 'input' }),
    { target: { value: 'draft-key-fixture' } }
  )
  await user.click(probe)
  await waitFor(() =>
    expect(within(row).getByRole('status')).toHaveTextContent(
      'Available (200) · Model list · 17 ms · API key: Yes'
    )
  )
  expect(post).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/prompt_guard/probe',
    {
      draft: {
        name: 'Fixture scanner',
        url: 'https://guard.example.test/prefix',
        urlMode: 'base',
        key: 'draft-key-fixture',
        model: 'guard-model',
      },
    },
    expect.objectContaining({ signal: expect.any(AbortSignal) })
  )
  expect(onSave).not.toHaveBeenCalled()
  expect(within(row).getByRole('status')).not.toHaveTextContent(
    'draft-key-fixture'
  )

  let resolveProbe: (result: {
    data: { success: boolean; data: { ok: boolean; probe_method: 'sample' } }
  }) => void = () => {}
  const slowProbe = new Promise<{
    data: { success: boolean; data: { ok: boolean; probe_method: 'sample' } }
  }>((resolve) => {
    resolveProbe = resolve
  })
  post.mockReturnValueOnce(slowProbe)
  await user.click(probe)
  expect(probe).toBeDisabled()
  fireEvent.change(address, {
    target: { value: 'https://other.example.test/v1/chat/completions' },
  })
  expect(probe).toBeEnabled()
  await act(async () =>
    resolveProbe({
      data: { success: true, data: { ok: true, probe_method: 'sample' } },
    })
  )
  expect(within(row).getByRole('status')).toBeEmptyDOMElement()
  expect(onSave).not.toHaveBeenCalled()
})

test('keeps a masked backup key when switching engines and saving', async () => {
  const { user, dialog, onSave } = await openEditor('Content moderation')
  await user.click(
    within(dialog).getByRole('button', { name: 'Add Backup key' })
  )
  const backup = within(dialog).getByRole('listitem', { name: 'Backup key 1' })
  const key = within(backup).getByLabelText(/^API key/, { selector: 'input' })
  expect(key).toHaveAttribute('type', 'password')
  await user.type(key, 'sample-backup-key')
  await user.click(
    within(dialog).getByRole('combobox', { name: 'Moderation engine' })
  )
  await user.click(await screen.findByRole('option', { name: 'TypeSafe' }))
  expect(
    within(dialog).queryByRole('listitem', { name: 'Backup key 1' })
  ).not.toBeInTheDocument()
  await user.click(
    within(dialog).getByRole('combobox', { name: 'Moderation engine' })
  )
  await user.click(await screen.findByRole('option', { name: 'OpenAI' }))
  const retained = within(dialog).getByRole('listitem', {
    name: 'Backup key 1',
  })
  expect(
    within(retained).getByLabelText(/^API key/, { selector: 'input' })
  ).toHaveValue('sample-backup-key')
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(onSave.mock.calls[0][0].config.apiKeys).toEqual([
    { key: 'sample-backup-key' },
  ])
})

test('keeps separate moderation Base URLs when switching the audit engine', async () => {
  const { user, dialog, onSave } = await openEditor('Content moderation')
  const openAI = within(dialog).getByLabelText(/^OpenAI Base URL/)
  expect(openAI).toHaveValue('https://api.openai.com')
  const endpoint = within(dialog).getByLabelText(/^Moderation endpoint/)
  expect(endpoint).toHaveValue('')
  fireEvent.change(openAI, { target: { value: 'https://review.test/openai' } })

  await user.click(
    within(dialog).getByRole('combobox', { name: 'Moderation engine' })
  )
  await user.click(await screen.findByRole('option', { name: 'TypeSafe' }))
  expect(within(dialog).queryByLabelText(/^OpenAI Base URL/)).toBeNull()
  const typeSafe = within(dialog).getByLabelText(/^TypeSafe Base URL/)
  expect(typeSafe).toHaveValue('https://api.typesafe.ai')
  fireEvent.change(typeSafe, { target: { value: 'https://review.test/jev' } })

  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(onSave.mock.calls[0][0].config).toMatchObject({
    engine: 'typesafe',
    baseUrl: 'https://review.test/openai',
    typeSafeBaseUrl: 'https://review.test/jev',
  })
})

async function chooseMode(
  user: ReturnType<typeof userEvent.setup>,
  dialog: HTMLElement,
  mode: string
) {
  await user.click(within(dialog).getByRole('combobox', { name: 'Mode' }))
  await user.click(await screen.findByRole('option', { name: mode }))
}

test('a byte field shows its default in KB and saves bytes in the unit picked', async () => {
  const { user, dialog, onSave } = await openEditor('Image compress')
  const amount = within(dialog).getByRole('spinbutton', {
    name: 'Minimum image size',
  })
  const unit = within(dialog).getByRole('combobox', {
    name: 'Unit of Minimum image size',
  })
  expect(amount).toHaveValue(512)
  expect(unit).toHaveTextContent('KB')

  await user.click(unit)
  await user.click(await screen.findByRole('option', { name: 'MB' }))
  fireEvent.change(amount, { target: { value: '2' } })
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(onSave).toHaveBeenCalledOnce()
  expect(onSave.mock.calls[0][0].config.minBytes).toBe(2000000)
})

test('fields shown only for another mode stay hidden until that mode is chosen and keep their values', async () => {
  const { user, dialog, onSave } = await openEditor('Image compress')
  expect(
    within(dialog).queryByRole('spinbutton', { name: 'Maximum side length' })
  ).toBeNull()

  await chooseMode(user, dialog, 'Lossy')
  const maxSide = within(dialog).getByRole('spinbutton', {
    name: 'Maximum side length',
  })
  expect(maxSide).toHaveValue(2048)
  expect(within(dialog).getByText('px')).toBeVisible()
  fireEvent.change(maxSide, { target: { value: '1024' } })
  await chooseMode(user, dialog, 'Lossless')
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(onSave.mock.calls[0][0].config).toMatchObject({
    mode: 'lossless',
    maxSide: 1024,
  })
})

test('a whole number with a range of at most 100 is picked with a slider that follows the typed number', async () => {
  const { user, dialog } = await openEditor('Image compress')
  await chooseMode(user, dialog, 'Lossy')

  // Base UI keeps the thumb invisible until it can measure the track, which
  // jsdom never lets it do, so the slider is found through its label.
  const slider = within(dialog).getByLabelText('Quality', {
    selector: 'input[type=range]',
  })
  expect(slider).toHaveAttribute('aria-valuenow', '85')
  fireEvent.change(
    within(dialog).getByRole('spinbutton', { name: 'Quality' }),
    {
      target: { value: '60' },
    }
  )

  expect(slider).toHaveAttribute('aria-valuenow', '60')
})

test('an out-of-range number shows its error while typing and blocks the save', async () => {
  const { user, dialog, onSave } = await openEditor('Image compress')
  await chooseMode(user, dialog, 'Lossy')
  expect(
    within(dialog).getByText('Allowed range: 16 px to 16,384 px')
  ).toBeVisible()

  const maxSide = within(dialog).getByRole('spinbutton', {
    name: 'Maximum side length',
  })
  fireEvent.change(maxSide, { target: { value: '99999' } })

  expect(within(dialog).getByRole('alert')).toHaveTextContent(
    'Enter at most 16384'
  )
  expect(maxSide).toHaveAttribute('aria-invalid', 'true')
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(onSave).not.toHaveBeenCalled()
})

test('TypeSafe shows every default as an editable field and only saves changes', async () => {
  const { user, dialog, onSave } = await openEditor('Content moderation')
  expect(
    within(dialog).queryByRole('group', { name: 'TypeSafe risk thresholds' })
  ).toBeNull()

  await user.click(
    within(dialog).getByRole('combobox', { name: 'Moderation engine' })
  )
  await user.click(await screen.findByRole('option', { name: 'TypeSafe' }))
  const thresholds = within(dialog).getByRole('group', {
    name: 'TypeSafe risk thresholds',
  })
  const fields = within(thresholds).getAllByRole('spinbutton')
  expect(
    fields.map((field) => (field as HTMLInputElement).valueAsNumber)
  ).toEqual(typeSafeDefaults.map(({ threshold }) => threshold))
  expect(within(thresholds).queryByRole('combobox')).toBeNull()

  const harassment = within(thresholds).getByRole('spinbutton', {
    name: 'Harassment',
  })
  fireEvent.change(harassment, { target: { value: '1.1' } })
  expect(harassment).toHaveAttribute('aria-invalid', 'true')
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(onSave).not.toHaveBeenCalled()

  fireEvent.change(harassment, { target: { value: '0.8' } })
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(onSave.mock.calls[0][0].config.typeSafeThresholds).toEqual([
    { category: 'harassment', threshold: 0.8 },
  ])
})

test('TypeSafe shows a saved threshold of zero and resetting it restores the default', async () => {
  const user = userEvent.setup()
  const onSave = vi.fn<(instance: RequestPluginInstance) => void>()
  render(
    <QueryClientProvider client={new QueryClient()}>
      <RequestPluginInstanceEditor
        open
        instance={{
          id: 'rp_test',
          name: 'Content moderation',
          plugin: 'content-moderation',
          enabled: true,
          global: true,
          groups: [],
          models: [],
          config: {
            engine: 'typesafe',
            url: 'https://api.openai.com/v1/moderations',
            typeSafeThresholds: [{ category: 'harassment', threshold: 0 }],
          },
        }}
        plugins={[moderationPlugin]}
        instanceCounts={{}}
        groups={[]}
        models={[]}
        saving={false}
        onOpenChange={() => {}}
        onSave={onSave}
      />
    </QueryClientProvider>
  )
  const harassment = screen.getByRole('spinbutton', { name: 'Harassment' })
  expect(harassment).toHaveValue(0)

  await user.click(
    screen.getByRole('button', { name: 'Reset to default: Harassment' })
  )
  expect(harassment).toHaveValue(0.98)
  await user.click(screen.getByRole('button', { name: 'Save' }))
  expect(onSave.mock.calls[0][0].config.typeSafeThresholds).toEqual([])
})

test('rules are edited one row each and saved in the order shown', async () => {
  const { user, dialog, onSave } = await openEditor('Request filter')
  expect(within(dialog).getByText('None added yet')).toBeVisible()

  await user.click(within(dialog).getByRole('button', { name: 'Add Rule' }))
  await user.click(within(dialog).getByRole('button', { name: 'Add Rule' }))
  const first = within(dialog).getByRole('group', { name: 'Rule 1' })
  const second = within(dialog).getByRole('group', { name: 'Rule 2' })
  fireEvent.change(within(first).getByRole('textbox', { name: 'Pattern' }), {
    target: { value: 'alpha' },
  })
  fireEvent.change(within(second).getByRole('textbox', { name: 'Pattern' }), {
    target: { value: 'beta' },
  })
  fireEvent.change(within(second).getByRole('textbox', { name: 'Rule ID' }), {
    target: { value: 'b' },
  })
  await user.click(
    within(dialog).getByRole('button', { name: 'Move Rule 2 up' })
  )
  expect(
    within(dialog).getByRole('button', { name: 'Add Rule' })
  ).toBeDisabled()
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(onSave.mock.calls[0][0].config.rules).toEqual([
    { pattern: 'beta', type: 'keyword', id: 'b' },
    { pattern: 'alpha', type: 'keyword' },
  ])
})

test('deleting a rule row leaves it out of the saved rules', async () => {
  const { user, dialog, onSave } = await openEditor('Request filter')
  await user.click(within(dialog).getByRole('button', { name: 'Add Rule' }))
  fireEvent.change(within(dialog).getByRole('textbox', { name: 'Pattern' }), {
    target: { value: 'alpha' },
  })

  await user.click(
    within(dialog).getByRole('button', { name: 'Delete Rule 1' })
  )
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(onSave.mock.calls[0][0].config.rules).toEqual([])
})

test('a required rule field left empty is marked on its row once a save is tried', async () => {
  const { user, dialog, onSave } = await openEditor('Request filter')
  await user.click(within(dialog).getByRole('button', { name: 'Add Rule' }))
  expect(within(dialog).queryByRole('alert')).toBeNull()

  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  const row = within(dialog).getByRole('group', { name: 'Rule 1' })
  expect(within(row).getByRole('alert')).toHaveTextContent(
    'This field is required'
  )
  expect(within(row).getByRole('textbox', { name: 'Pattern' })).toHaveAttribute(
    'aria-invalid',
    'true'
  )
  expect(onSave).not.toHaveBeenCalled()
})

test('an address without http:// or https:// shows its error and blocks the save', async () => {
  const { user, dialog, onSave } = await openEditor('Content moderation')
  const url = within(dialog).getByRole('textbox', {
    name: 'Moderation endpoint',
  })
  fireEvent.change(url, { target: { value: 'api.openai.com/v1/moderations' } })

  expect(within(dialog).getByRole('alert')).toHaveTextContent(
    'Enter a full address starting with http:// or https://'
  )
  expect(url).toHaveAttribute('aria-invalid', 'true')
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(onSave).not.toHaveBeenCalled()
})

test('a key field hides what is typed until the toggle shows it', async () => {
  const { user, dialog } = await openEditor('Content moderation')
  const key = within(dialog).getByLabelText('API key')
  expect(key).toHaveAttribute('type', 'password')

  await user.click(
    within(dialog).getByRole('button', { name: 'Show password' })
  )
  expect(key).toHaveAttribute('type', 'text')
})

test('a plugin that may be skipped says so instead of asking whether failures refuse requests', async () => {
  const { dialog } = await openEditor('Image compress')

  expect(within(dialog).getByText('Skipped when it fails')).toBeVisible()
  expect(within(dialog).queryByRole('switch', { name: 'Required' })).toBeNull()
})

test('a multi-line text shows its example as the placeholder, counts the lines that hold something and saves the text as typed', async () => {
  const { user, dialog, onSave } = await openEditor('Request filter')
  const keywords = within(dialog).getByRole('textbox', { name: 'Keywords' })
  expect(keywords.tagName).toBe('TEXTAREA')
  expect(keywords).toHaveAttribute('placeholder', 'spam\nscam')
  expect(within(dialog).queryByText(/^Lines:/)).toBeNull()

  fireEvent.change(keywords, { target: { value: 'alpha\n\n   \nbeta\n' } })
  expect(within(dialog).getByText('Lines: 2')).toBeVisible()
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(onSave.mock.calls[0][0].config.keywords).toBe('alpha\n\n   \nbeta\n')
})

test('a multi-line text over its length limit shows its error while typing and blocks the save', async () => {
  const { user, dialog, onSave } = await openEditor('Request filter')
  const keywords = within(dialog).getByRole('textbox', { name: 'Keywords' })

  // 25 characters, one of them outside the basic plane.
  fireEvent.change(keywords, {
    target: { value: 'alpha\nbeta\ngamma\ndelta\n😀😀' },
  })

  expect(within(dialog).getByRole('alert')).toHaveTextContent(
    'Enter at most 24 characters'
  )
  expect(keywords).toHaveAttribute('aria-invalid', 'true')
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  expect(onSave).not.toHaveBeenCalled()
})

test('a multi-line text at its length limit in characters saves even when emoji make it longer in code units', async () => {
  const { user, dialog, onSave } = await openEditor('Request filter')
  const value = 'alpha\nbeta\ngamma\ndelta😀😀'

  fireEvent.change(within(dialog).getByRole('textbox', { name: 'Keywords' }), {
    target: { value },
  })
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(onSave.mock.calls[0][0].config.keywords).toBe(value)
})

test('a keyword list is edited like a multi-line text and saved as typed', async () => {
  const { user, dialog, onSave } = await openEditor('Request filter')
  const list = within(dialog).getByRole('textbox', { name: 'Keyword list' })
  expect(list.tagName).toBe('TEXTAREA')

  fireEvent.change(list, { target: { value: 'spam\n\nscam' } })
  expect(within(dialog).getByText('Lines: 2')).toBeVisible()
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))

  expect(onSave.mock.calls[0][0].config.blocked).toBe('spam\n\nscam')
})
