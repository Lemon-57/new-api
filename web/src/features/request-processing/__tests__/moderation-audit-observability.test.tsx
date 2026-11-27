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
import { afterEach, expect, test, vi } from 'vitest'

import { api } from '@/lib/api'

import { ModerationAudit } from '../moderation-audit'
import {
  getModerationAudit,
  previewModerationAuditDelete,
  type ModerationAuditRow,
} from '../moderation-audit-api'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

function renderAudit(promptGuardOnly = false) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const router = createRouter({
    routeTree: createRootRoute({
      component: () => <ModerationAudit promptGuardOnly={promptGuardOnly} />,
    }),
    history: createMemoryHistory({ initialEntries: ['/'] }),
  })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
}

const auditPaginationRow: ModerationAuditRow = {
  id: 17,
  request_id: 'fixture-audit-pagination',
  instance_id: 'fixture-review',
  instance_name: 'Review instance',
  user_id: 37,
  model: 'page-one-model',
  engine: 'openai',
  engine_model: 'scanner',
  stage: 'ingress',
  mode: 'observe',
  decision: 'observed_hit',
  auto_disabled: false,
  created_at: 1795536000,
  expires_at: 1795543200,
}

test('shows the filtered total and goes back to the first numbered page on search', async () => {
  const get = vi.spyOn(api, 'get').mockImplementation(async (url, config) => {
    const params = config?.params as {
      page?: number
      page_size?: number
      model?: string
    }
    const page = params?.page ?? 1
    const model =
      params?.model ||
      (page === 2 ? 'page-two-model' : auditPaginationRow.model)
    return {
      data: {
        success: true,
        data: url.endsWith('/status')
          ? { node: 'fixture', queues: {}, instances: [] }
          : {
              items: [{ ...auditPaginationRow, model }],
              page,
              page_size: params?.page_size ?? 20,
              total: params?.model ? 1 : 40,
              next_before_id: 0,
            },
      },
    }
  })
  renderAudit()
  const user = userEvent.setup()
  expect(await screen.findByText('page-one-model')).toBeVisible()
  expect(screen.getByText('40')).toBeVisible()
  await user.click(screen.getByRole('button', { name: 'Go to next page' }))
  expect(await screen.findByText('page-two-model')).toBeVisible()
  await user.click(screen.getByRole('combobox', { name: 'Rows per page' }))
  await user.click(await screen.findByRole('option', { name: '10' }))
  expect(await screen.findByText('page-one-model')).toBeVisible()
  expect(get).toHaveBeenLastCalledWith(
    '/api/request_plugin/moderation/audits',
    expect.objectContaining({ params: { page: 1, page_size: 10 } })
  )
  await user.click(screen.getByRole('button', { name: 'Go to next page' }))
  expect(await screen.findByText('page-two-model')).toBeVisible()
  await user.type(
    screen.getByRole('textbox', { name: 'Model' }),
    'filtered-model'
  )
  await user.click(screen.getByRole('button', { name: 'Search' }))
  expect(await screen.findByText('filtered-model')).toBeVisible()
  expect(screen.getByRole('button', { name: 'Go to next page' })).toBeDisabled()
  expect(get).toHaveBeenLastCalledWith(
    '/api/request_plugin/moderation/audits',
    expect.objectContaining({
      params: { page: 1, page_size: 10, model: 'filtered-model' },
    })
  )
})

test('uses the old cursor controls when a receiver returns no numbered page', async () => {
  vi.spyOn(api, 'get').mockImplementation(async (url, config) => {
    const next = (config?.params as { before_id?: number })?.before_id === 17
    return {
      data: {
        success: true,
        data: url.endsWith('/status')
          ? { node: 'legacy-fixture', queues: {}, instances: [] }
          : {
              items: [
                next
                  ? {
                      ...auditPaginationRow,
                      id: 16,
                      model: 'older-cursor-model',
                    }
                  : auditPaginationRow,
              ],
              next_before_id: next ? 0 : 17,
            },
      },
    }
  })
  renderAudit()
  const user = userEvent.setup()
  expect(await screen.findByText('page-one-model')).toBeVisible()
  await user.click(screen.getByRole('button', { name: 'Next' }))
  expect(await screen.findByText('older-cursor-model')).toBeVisible()
  await user.click(screen.getByRole('button', { name: 'Previous' }))
  expect(await screen.findByText('page-one-model')).toBeVisible()
})

test('shows the last retention cleanup and both deletion counts', async () => {
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? {
            node: 'fixture',
            version: '1.9.0',
            queues: {},
            instances: [],
            last_cleanup_at: '2026-11-23T00:00:00Z',
            last_cleanup_deleted_hit: 0,
            last_cleanup_deleted_non_hit: 12,
          }
        : { items: [], next_before_id: 0 },
    },
  }))
  renderAudit()
  const status = await screen.findByRole('region', {
    name: 'Audit service status',
  })
  expect(await within(status).findByText(/^Last audit cleanup:/)).toBeVisible()
  expect(
    within(status).getByText('Deleted hits: 0 · Deleted non-hits: 12')
  ).toBeVisible()
})

test('shows per-key synchronous load separately from background and reply attempts', async () => {
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? {
            node: 'local',
            queues: {},
            instances: [
              {
                instance_id: 'fixture-observer',
                name: 'Live audit',
                engine: 'typesafe',
                audit_mode: 'observe',
                effective_audit_mode: 'observe',
                available_key_count: 1,
                observation: {
                  accepting: true,
                  worker_limit: 4,
                  active_workers: 2,
                  idle_workers: 2,
                  pending: 32,
                  queue_capacity: 128,
                },
                keys: [
                  {
                    slot: 1,
                    result: 'ok',
                    calls: 24,
                    active: 2,
                    traffic: {
                      synchronous_ingress: {
                        active: 1,
                        total: 3,
                        success: 2,
                        errors: 1,
                        avg_latency_ms: 18,
                      },
                      background: {
                        active: 1,
                        total: 17,
                        success: 15,
                        errors: 2,
                      },
                      reply: { active: 0, total: 2, success: 2, errors: 0 },
                    },
                  },
                ],
              },
              {
                instance_id: 'unloaded',
                name: 'Unavailable profile',
                engine: 'openai',
                audit_mode: 'enforce',
                effective_audit_mode: 'unavailable',
                keys: [],
              },
            ],
          }
        : { items: [], next_before_id: 0 },
    },
  }))
  renderAudit()
  const sync = await screen.findByText(
    /Synchronous ingress.*Completed attempts: 3.*Average latency: 18 ms/
  )
  expect(sync).toBeVisible()
  expect(
    screen.getByText(/Background audits.*Completed attempts: 17/)
  ).toBeVisible()
  expect(screen.getByText(/Reply audits.*Completed attempts: 2/)).toBeVisible()
  expect(screen.getByText('Available audit keys: 1')).toBeVisible()
  expect(
    screen.getByText('Audit mode: Observe in the background')
  ).toBeVisible()
  expect(screen.getByText('Audit mode: Unavailable')).toBeVisible()
  expect(screen.getByText('Configured: Enforce synchronously')).toBeVisible()
  expect(
    screen.getByText(/Worker slots: 2 \/ 4.*Idle workers: 2/)
  ).toBeVisible()
  expect(
    screen.getByRole('progressbar', {
      name: 'Background queue usage: Live audit',
    })
  ).toHaveAttribute('aria-valuenow', '25')
})

test('shows a same-node pause at a new revision without refetching the same revision repeatedly', async () => {
  vi.useFakeTimers()
  let completeRefresh: (() => void) | undefined
  try {
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible')
    let paused = false
    let fullReads = 0
    vi.spyOn(api, 'get').mockImplementation(async (url, options) => {
      if (!url.endsWith('/status')) {
        return {
          data: { success: true, data: { items: [], next_before_id: 0 } },
        }
      }
      const params = options?.params as { runtime_only?: number } | undefined
      const runtime = params?.runtime_only === 1
      if (!runtime) {
        fullReads++
        if (paused && fullReads === 2) {
          await new Promise<void>((resolve) => {
            completeRefresh = resolve
          })
        }
      }
      return {
        data: {
          success: true,
          data: {
            node: 'fixture',
            version: '1.9.10',
            active_config_version: paused ? 8 : 7,
            config_loaded_at: paused ? 1795200015 : 1795200000,
            can_poll_runtime: !runtime,
            runtime_only: runtime,
            queues: {},
            instances: [
              {
                instance_id: 'observer',
                name: 'Review profile',
                engine: 'typesafe',
                audit_mode: 'observe',
                effective_audit_mode: paused ? 'off' : 'observe',
                keys: [],
              },
            ],
          },
        },
      }
    })
    await act(async () => renderAudit())
    await act(async () => {
      await vi.advanceTimersByTimeAsync(100)
    })
    const status = within(
      screen.getByRole('region', { name: 'Audit service status' })
    )
    expect(
      status.getByText('Audit mode: Observe in the background')
    ).toBeVisible()
    paused = true
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_100)
    })
    expect(status.getByText('Configuration not synchronized')).toBeVisible()
    expect(
      status.queryByText('Audit mode: Observe in the background')
    ).toBeNull()
    await act(async () => {
      completeRefresh?.()
      await vi.advanceTimersByTimeAsync(100)
    })
    expect(status.getByText('Audit mode: Off')).toBeVisible()
    expect(
      status.getByText('Configured: Observe in the background')
    ).toBeVisible()
    expect(fullReads).toBe(2)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_100)
    })
    expect(fullReads).toBe(2)
  } finally {
    completeRefresh?.()
    vi.useRealTimers()
  }
})

test('refreshes matching audit runtime every 15 seconds without fetching a full status', async () => {
  vi.useFakeTimers()
  try {
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible')
    let polls = 0
    const get = vi
      .spyOn(api, 'get')
      .mockImplementation(async (url, options) => {
        const params = options?.params as { runtime_only?: number } | undefined
        if (!url.endsWith('/status')) {
          return {
            data: { success: true, data: { items: [], next_before_id: 0 } },
          }
        }
        const isRuntime = params?.runtime_only === 1
        if (isRuntime) polls++
        const guardTelemetry = {
          active_config_version: isRuntime && polls === 3 ? 8 : 7,
          processed_total: isRuntime ? polls : 0,
          guard_metrics: {
            total: isRuntime ? polls : 1,
            allowed: 1,
            flagged: 0,
            blocked: 0,
            unavailable: 0,
            invalid: 0,
            timeouts: 0,
            failovers: 0,
            bulkhead_full: 0,
            record_failed: isRuntime ? 1 : 0,
            latency_count: 1,
            latency_avg_ms: 0,
            latency_p50_ms: 0,
            latency_p95_ms: isRuntime ? polls * 100 : 0,
            latency_p99_ms: isRuntime ? polls * 100 : 0,
            latency_max_ms: isRuntime ? polls * 100 : 0,
          },
        }
        return {
          data: {
            success: true,
            data: {
              node: isRuntime && polls > 3 ? 'other-node' : 'fixture',
              version: '1.9.0',
              active_config_version: isRuntime && polls > 3 ? 8 : 7,
              config_loaded_at: 1795200000 + (isRuntime ? polls : 0),
              can_poll_runtime: !isRuntime,
              runtime_only: isRuntime,
              queues: {
                observations: {
                  active: 0,
                  pending: isRuntime ? polls : 0,
                  dropped: 0,
                },
              },
              instances: [],
              ...(isRuntime
                ? { prompt_guard_telemetry: guardTelemetry }
                : {
                    prompt_guard_runtime: {
                      status: 'running',
                      redis: 'ok',
                      ...guardTelemetry,
                    },
                  }),
            },
          },
        }
      })
    await act(async () => renderAudit())
    await act(async () => {
      await vi.advanceTimersByTimeAsync(100)
    })
    const health = screen.getByRole('region', { name: 'Audit service status' })
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_000)
    })
    expect(within(health).getByText(/Queued: 2/)).toBeVisible()
    const guard = within(health).getByRole('region', {
      name: 'Prompt Guard audits',
    })
    expect(within(guard).getByText(/P95: 200 ms/)).toBeVisible()
    expect(
      within(guard).getByText(/Audit record write failures: 1/)
    ).toBeVisible()
    expect(
      within(guard).getByText(/Jobs on this node.*Processed: 2/)
    ).toBeVisible()
    expect(
      get.mock.calls.filter(
        ([url, options]) =>
          url.endsWith('/status') &&
          !(options?.params as { runtime_only?: number } | undefined)
            ?.runtime_only
      )
    ).toHaveLength(1)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_000)
    })
    expect(within(health).getByText(/Queued: 3/)).toBeVisible()
    expect(within(guard).getByText(/P95: 0 ms/)).toBeVisible()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_000)
    })
    expect(within(health).queryByText(/Queued: 4/)).not.toBeInTheDocument()
    expect(within(guard).queryByText(/P95: 400 ms/)).not.toBeInTheDocument()
  } finally {
    vi.useRealTimers()
  }
})

test('tests saved audit keys in slot order and displays their updated health', async () => {
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? {
            node: 'fixture',
            version: '1.8.0',
            active_config_version: 7,
            expected_config_version: 7,
            can_probe_keys: true,
            queues: {},
            instances: [
              {
                instance_id: 'review-fixture',
                name: 'Saved review',
                engine: 'openai',
                keys: [
                  { slot: 1, result: 'not_checked' },
                  { slot: 2, result: 'not_checked' },
                ],
              },
            ],
          }
        : { items: [], next_before_id: 0 },
    },
  }))
  const post = vi.spyOn(api, 'post').mockImplementation(async (_url, body) => {
    const next = (body as { after_slot: number }).after_slot === 0
    return {
      data: {
        success: true,
        data: {
          node: 'fixture',
          config_version: 7,
          engine: 'openai',
          keys: next
            ? [{ slot: 1, result: 'ok', status_code: 200 }]
            : [
                {
                  slot: 2,
                  result: 'http_error',
                  status_code: 401,
                  retry_at: '2099-01-01T00:00:00Z',
                  failure_count: 2,
                },
              ],
          next_after_slot: next ? 1 : 0,
        },
      },
    }
  })
  renderAudit()
  const user = userEvent.setup()
  await user.click(
    await screen.findByRole('button', { name: 'Test audit keys: Saved review' })
  )
  expect(await screen.findByText(/Key 1: Available \(200\)/)).toBeVisible()
  expect(screen.getByText(/Key 2: Cooling down \(401\)/)).toBeVisible()
  expect(screen.getByText('Consecutive key failures: 2')).toBeVisible()
  const probePath = '/api/request_plugin/moderation/keys/probe'
  const profile = {
    instance_id: 'review-fixture',
    engine: 'openai',
    expected_config_version: 7,
    expected_node: 'fixture',
  }
  expect(post).toHaveBeenNthCalledWith(
    1,
    probePath,
    { ...profile, after_slot: 0 },
    expect.objectContaining({ signal: expect.any(AbortSignal) })
  )
  expect(post).toHaveBeenNthCalledWith(
    2,
    probePath,
    { ...profile, after_slot: 1 },
    expect.objectContaining({ signal: expect.any(AbortSignal) })
  )
})

test('runs a saved sample with an image and distinguishes score from threshold hits', async () => {
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? {
            node: 'fixture',
            version: '1.8.0',
            active_config_version: 7,
            expected_config_version: 7,
            can_probe_sample: true,
            queues: {},
            instances: [
              {
                instance_id: 'review-fixture',
                name: 'Saved review',
                engine: 'openai',
                keys: [{ slot: 2, result: 'ok' }],
              },
            ],
          }
        : { items: [], next_before_id: 0 },
    },
  }))
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        node: 'fixture',
        config_version: 7,
        engine: 'openai',
        status: 'ok',
        key: { slot: 2, result: 'ok', status_code: 200 },
        image_count: 1,
        skipped_images: 0,
        input_truncated: false,
        audit_result: {
          flagged: true,
          actual_engine_model: 'fixture-auditor',
          highest_category: 'harassment',
          highest_score: 0.97,
          composite_score: 0.97,
          category_scores: { harassment: 0.97, violence: 0.8 },
          thresholds: { harassment: 0.98, violence: 0.8 },
          matched_categories: ['violence'],
        },
      },
    },
  })
  renderAudit()
  const user = userEvent.setup()
  await user.click(
    await screen.findByRole('button', {
      name: 'Test saved audit settings: Saved review',
    })
  )
  const dialog = screen.getByRole('dialog', {
    name: 'Test saved audit settings',
  })
  expect(within(dialog).getByRole('button', { name: 'Run' })).toBeDisabled()
  await user.type(within(dialog).getByLabelText('Prompt'), 'Garden sample')
  await user.upload(
    within(dialog).getByLabelText('Image'),
    new File(['fixture'], 'fixture.png', { type: 'image/png' })
  )
  await user.click(within(dialog).getByRole('button', { name: 'Run' }))
  expect(await within(dialog).findByText('Would block')).toBeVisible()
  expect(within(dialog).getByText(/Highest score.*0\.97/)).toBeVisible()
  expect(within(dialog).getByText(/Matched categories.*violence/)).toBeVisible()
  expect(within(dialog).getByText(/fixture-auditor/)).toBeVisible()
  expect(post).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/sample',
    {
      instance_id: 'review-fixture',
      engine: 'openai',
      expected_config_version: 7,
      expected_node: 'fixture',
      prompt: 'Garden sample',
      images: ['data:image/png;base64,Zml4dHVyZQ=='],
    },
    expect.objectContaining({ signal: expect.any(AbortSignal) })
  )
})

test('a saved sample with all keys cooling shows the failure for each slot', async () => {
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? {
            node: 'fixture',
            active_config_version: 7,
            expected_config_version: 7,
            can_probe_sample: true,
            queues: {},
            instances: [
              {
                instance_id: 'review-fixture',
                name: 'Saved review',
                engine: 'openai',
                keys: [{ slot: 1, result: 'http_error' }],
              },
            ],
          }
        : { items: [], next_before_id: 0 },
    },
  }))
  vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        node: 'fixture',
        config_version: 7,
        engine: 'openai',
        status: 'no_usable_key',
        image_count: 0,
        skipped_images: 0,
        input_truncated: false,
        keys: [
          {
            slot: 1,
            result: 'http_error',
            status_code: 429,
            retry_at: '2099-01-01T00:00:00Z',
            failure_count: 3,
          },
          {
            slot: 2,
            result: 'invalid_response',
            status_code: 200,
            retry_at: '2099-01-01T00:00:00Z',
            failure_count: 1,
          },
        ],
      },
    },
  })
  renderAudit()
  const user = userEvent.setup()
  await user.click(
    await screen.findByRole('button', {
      name: 'Test saved audit settings: Saved review',
    })
  )
  const dialog = within(screen.getByRole('dialog'))
  await user.type(dialog.getByLabelText('Prompt'), 'Garden sample')
  await user.click(dialog.getByRole('button', { name: 'Run' }))
  expect(await dialog.findByText('No usable audit key')).toBeVisible()
  expect(
    dialog.getByText(/Key 1: Cooling down \(429\).*HTTP error/)
  ).toBeVisible()
  expect(dialog.getByText('Consecutive key failures: 3')).toBeVisible()
  expect(dialog.getAllByText(/^Cooling down until:/)).toHaveLength(2)
  expect(
    dialog.getByText(/Key 2: Cooling down \(200\).*Invalid response/)
  ).toBeVisible()
  expect(dialog.queryByText('Would allow')).not.toBeInTheDocument()
  expect(dialog.queryByText('Would block')).not.toBeInTheDocument()
})

test('the dedicated Prompt Guard workspace requests numbered pages of Guard events', async () => {
  const get = vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? { node: 'local', queues: {}, instances: [] }
        : { items: [], next_before_id: 0 },
    },
  }))
  renderAudit(true)
  expect(
    await screen.findByRole('heading', { name: 'Prompt Guard audits' })
  ).toBeVisible()
  expect(screen.queryByRole('combobox', { name: 'Engine' })).toBeNull()
  await waitFor(() =>
    expect(get).toHaveBeenCalledWith(
      '/api/request_plugin/moderation/audits',
      expect.objectContaining({
        params: { engine: 'prompt_guard', page: 1, page_size: 20 },
      })
    )
  )
})

test('a TypeSafe sample with an image alone reports that no text was audited, not a verdict', async () => {
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? {
            node: 'fixture',
            active_config_version: 7,
            expected_config_version: 7,
            can_probe_sample: true,
            queues: {},
            instances: [
              {
                instance_id: 'jev-fixture',
                name: 'TypeSafe review',
                engine: 'typesafe',
                keys: [{ slot: 1, result: 'ok' }],
              },
            ],
          }
        : { items: [], next_before_id: 0 },
    },
  }))
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: {
        node: 'fixture',
        config_version: 7,
        engine: 'typesafe',
        status: 'no_auditable_text',
        image_count: 1,
        skipped_images: 1,
        input_truncated: false,
      },
    },
  })
  renderAudit()
  const user = userEvent.setup()
  await user.click(
    await screen.findByRole('button', {
      name: 'Test saved audit settings: TypeSafe review',
    })
  )
  const dialog = screen.getByRole('dialog', {
    name: 'Test saved audit settings',
  })
  await user.upload(
    within(dialog).getByLabelText('Image'),
    new File(['fixture'], 'fixture.png', { type: 'image/png' })
  )
  const run = within(dialog).getByRole('button', { name: 'Run' })
  expect(run).toBeEnabled()
  await user.click(run)
  expect(
    await within(dialog).findByText('TypeSafe requires text to audit')
  ).toBeVisible()
  expect(
    within(dialog).getByText('Image not sent to the audit provider')
  ).toBeVisible()
  expect(within(dialog).queryByText('Would allow')).not.toBeInTheDocument()
  expect(within(dialog).queryByText('Would block')).not.toBeInTheDocument()
  expect(post).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/sample',
    expect.objectContaining({
      engine: 'typesafe',
      prompt: '',
      images: ['data:image/png;base64,Zml4dHVyZQ=='],
    }),
    expect.anything()
  )
})

test('Prompt Guard job history filters durable tasks and opens a linked audit', async () => {
  const sibling = {
    ...auditPaginationRow,
    id: 53,
    engine: 'prompt_guard',
    request_id: 'sql-review-fixture',
    input_excerpt: 'Another audit for this request',
  }
  const get = vi.spyOn(api, 'get').mockImplementation(async (url) => {
    if (url.endsWith('/status')) {
      return {
        data: {
          success: true,
          data: { node: 'local', queues: {}, instances: [] },
        },
      }
    }
    if (url.endsWith('/prompt_guard/jobs')) {
      return {
        data: {
          success: true,
          data: {
            items: [
              {
                id: 81,
                request_id: 'sql-review-fixture',
                instance_name: 'Guard',
                guard_protocol: 'typesafe_systemone',
                state: 'retry',
                attempts: 2,
                last_error_code: 'prompt_guard_unavailable',
                created_at: 1_795_181_000,
                next_attempt_at: 1_795_181_030,
                audit_id: 52,
              },
            ],
            next_before_id: 0,
          },
        },
      }
    }
    if (url.endsWith('/audits/52')) {
      return {
        data: {
          success: true,
          data: {
            ...sibling,
            id: 52,
            guard_job_id: 81,
            input_excerpt: 'The selected job’s audit evidence',
          },
        },
      }
    }
    return {
      data: { success: true, data: { items: [sibling], next_before_id: 0 } },
    }
  })
  renderAudit(true)
  const user = userEvent.setup()
  await user.click(
    await screen.findByRole('button', { name: 'Prompt Guard jobs' })
  )
  const dialog = await screen.findByRole('dialog', {
    name: 'Prompt Guard jobs',
  })
  const table = await within(dialog).findByRole('table', {
    name: 'Prompt Guard jobs',
  })
  expect(
    within(table).getByRole('cell', { name: 'Waiting to retry' })
  ).toBeVisible()
  expect(
    within(table).getByRole('cell', { name: 'prompt_guard_unavailable' })
  ).toBeVisible()
  expect(
    within(table).getByRole('cell', { name: 'typesafe_systemone' })
  ).toBeVisible()
  await user.selectOptions(
    within(dialog).getByRole('combobox', { name: 'Status' }),
    'retry'
  )
  await waitFor(() =>
    expect(get).toHaveBeenCalledWith(
      '/api/request_plugin/moderation/prompt_guard/jobs',
      expect.objectContaining({
        params: expect.objectContaining({ state: 'retry' }),
      })
    )
  )
  await user.click(
    await within(dialog).findByRole('button', { name: 'Details' })
  )
  const detail = await screen.findByRole('dialog', {
    name: 'Content audit details',
  })
  expect(
    await within(detail).findByText('The selected job’s audit evidence')
  ).toBeVisible()
  expect(within(detail).queryByText(sibling.input_excerpt)).toBeNull()
  expect(get).toHaveBeenCalledWith('/api/request_plugin/moderation/audits/52', {
    signal: expect.any(AbortSignal),
  })
})

test.each([false, true])(
  'does not substitute a sibling audit when the linked event is missing (legacy receiver: %s)',
  async (legacy) => {
    const target = {
      id: 52,
      request_id: 'shared-request',
      engine: 'prompt_guard',
    }
    const get = vi.spyOn(api, 'get').mockImplementation(async (url) => {
      if (url.endsWith('/audits/52')) {
        throw Object.assign(new Error('Audit not found'), {
          isAxiosError: true,
          response: {
            status: 404,
            data: legacy
              ? { error: {} }
              : { success: false, message: 'No content audit records' },
          },
        })
      }
      return {
        data: {
          success: true,
          data: {
            items: [{ ...auditPaginationRow, ...target, id: 53 }],
            next_before_id: 0,
          },
        },
      }
    })
    await expect(
      getModerationAudit(target, new AbortController().signal)
    ).rejects.toThrow()
    expect(get.mock.calls.map(([url]) => url)).toEqual(
      legacy
        ? [
            '/api/request_plugin/moderation/audits/52',
            '/api/request_plugin/moderation/audits',
          ]
        : ['/api/request_plugin/moderation/audits/52']
    )
  }
)

test('the audit page shows node counters and submits the caller filters', async () => {
  const get = vi.spyOn(api, 'get').mockImplementation(async (url) => {
    if (url === '/api/request_plugin/moderation/status') {
      return {
        data: {
          success: true,
          data: {
            node: 'fixture',
            version: '1.4.0',
            expected_config_version: 5,
            active_config_version: 4,
            config_load_error: 'invalid_config',
            prompt_guard_runtime: {
              status: 'degraded',
              redis: 'unavailable',
              effective_mode: 'mixed',
              active_config_version: 5,
              health_reason: 'payload_store_unavailable',
              worker_total: 4,
              worker_active: 1,
              queue_capacity: 32768,
              outstanding: 3,
              enqueued_total: 26,
              dropped_total: 2,
              processed_total: 21,
              failed_total: 4,
              last_processed_at: 1795350000,
              last_error_at: 1795350010,
              last_error_code: 'prompt_guard_unavailable',
              last_error_kind: 'http_error',
              last_error_http_status: 429,
              active: 0,
              allowed: 5,
              flagged: 3,
              blocked: 2,
              unavailable: 1,
              invalid: 1,
              timeouts: 1,
              failovers: 2,
              bulkhead: 0,
              avg_latency_ms: 42,
            },
            synchronous: {
              active: 2,
              checked: 24,
              allowed: 20,
              blocked: 3,
              errors: 1,
              avg_latency_ms: 37,
            },
            failures: {
              total: 4,
              last: {
                instance_id: 'fixture',
                stage: 'ingress',
                engine: 'typesafe',
                class: 'http_error',
                http_status: 503,
                at: 1_795_350_010_000,
              },
            },
            queues: {
              observations: {
                active: 1,
                pending: 0,
                dropped: 5,
                enqueued: 16,
                processed: 15,
                errors: 1,
              },
            },
            instances: [
              {
                instance_id: 'fixture',
                name: 'Fixture',
                engine: 'typesafe',
                automatic_suspension: {
                  enabled: false,
                  threshold: 23,
                  window_hours: 720,
                },
                keys: [
                  {
                    slot: 1,
                    result: 'ok',
                    status_code: 200,
                    calls: 24,
                    active: 1,
                    errors: 1,
                    latency_ms: 31,
                    avg_latency_ms: 42,
                  },
                ],
              },
            ],
          },
        },
      }
    }
    if (url === '/api/request_plugin/moderation/audits') {
      return { data: { success: true, data: { items: [], next_before_id: 0 } } }
    }
    throw new Error(`Unexpected GET ${url}`)
  })
  renderAudit()
  const health = await screen.findByRole('region', {
    name: 'Audit service status',
  })
  expect(
    within(health).getByText(/Checked: 24.*Average latency: 37 ms/)
  ).toBeVisible()
  expect(
    within(health).getByText(
      /Active configuration: 4.*expected 5.*Configuration not synchronized/
    )
  ).toBeVisible()
  expect(within(health).getByText('Redis: Unavailable')).toBeVisible()
  expect(within(health).getByText('Audit failures: 4')).toBeVisible()
  expect(
    within(health).getByText(/Last error: HTTP error \(503\).*typesafe/)
  ).toBeVisible()
  expect(within(health).getByText(/Auto Ban: Off.*Threshold: 23/)).toBeVisible()
  const guard = within(health).getByRole('region', {
    name: 'Prompt Guard audits',
  })
  expect(within(guard).getByText('Effective mode: Mixed modes')).toBeVisible()
  expect(within(guard).getByText('Configuration version: 5')).toBeVisible()
  expect(
    within(guard).getByText('Reason: payload_store_unavailable')
  ).toBeVisible()
  expect(
    within(guard).getByText(
      /Worker slots: 1 \/ 4.*Outstanding jobs: 3.*Queue capacity: 32,768/
    )
  ).toBeVisible()
  expect(
    within(guard).getByText(
      /Jobs on this node.*Enqueued: 26.*Dropped: 2.*Processed: 21.*Failed attempts: 4/
    )
  ).toBeVisible()
  expect(within(guard).getByText(/Last processed: (?!Never)/)).toBeVisible()
  expect(
    within(guard).getByText(
      /Last error: prompt_guard_unavailable.*http_error \(429\)/
    )
  ).toBeVisible()
  expect(
    within(health).getByText('Configuration load error: invalid_config')
  ).toBeVisible()
  expect(
    within(health).getByText(/Enqueued: 16.*Processed: 15.*Failed: 1/)
  ).toBeVisible()
  expect(
    within(health).getByText(
      /Key 1: Available \(200\).*Calls: 24.*Average latency: 42 ms/
    )
  ).toBeVisible()

  const user = userEvent.setup()
  await user.type(screen.getByRole('textbox', { name: 'Group' }), 'pro review')
  await user.type(
    screen.getByRole('textbox', { name: 'Endpoint' }),
    '/v1/responses'
  )
  await user.type(screen.getByRole('spinbutton', { name: 'Token ID' }), '42')
  await user.type(
    screen.getByRole('textbox', { name: 'Primary match' }),
    'violence'
  )
  await user.click(screen.getByRole('combobox', { name: 'Stage' }))
  expect(await screen.findByRole('option', { name: 'Request' })).toBeVisible()
  expect(
    await screen.findByRole('option', { name: 'First WebSocket turn' })
  ).toBeVisible()
  await user.click(
    screen.getByRole('option', { name: 'Subsequent WebSocket turn' })
  )
  await user.click(screen.getByRole('button', { name: 'Search' }))
  await waitFor(() =>
    expect(get).toHaveBeenCalledWith(
      '/api/request_plugin/moderation/audits',
      expect.objectContaining({
        params: expect.objectContaining({
          group_name: 'pro review',
          endpoint: '/v1/responses',
          api_key_id: 42,
          category: 'violence',
          stage: 'subsequent_turn',
        }),
      })
    )
  )
})

test('tests the selected saved Prompt Guard node and shows its reply status', async () => {
  const node = {
    name: 'Local classifier',
    status: 'not_checked',
    enabled: true,
    calls: 0,
    success: 0,
    errors: 0,
    model: 'local-guard',
    url: 'https://review.example.invalid/v1/chat/completions',
  }
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data:
        url === '/api/request_plugin/moderation/status'
          ? {
              node: 'local',
              queues: {},
              instances: [
                {
                  instance_id: 'guard-fixture',
                  name: 'Fixture',
                  engine: 'openai',
                  keys: [],
                  prompt_guard: [node],
                },
              ],
            }
          : { items: [], next_before_id: 0 },
    },
  }))
  const probe = vi.spyOn(api, 'post').mockResolvedValue({
    data: {
      success: true,
      data: { ...node, status: 'ok', http_status: 200, latency_ms: 11 },
    },
  })
  renderAudit()
  const user = userEvent.setup()
  await user.click(
    await screen.findByRole('button', { name: 'Test Local classifier' })
  )
  expect(
    await screen.findByText(/Local classifier: Available \(200\).*11 ms/)
  ).toBeVisible()
  expect(probe).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/prompt_guard/probe',
    { instance_id: 'guard-fixture', endpoint: node.name }
  )
})

test('searches combined fields and opens the exact audit on a legacy receiver', async () => {
  const record: ModerationAuditRow = {
    id: 8,
    request_id: 'combined-search-request',
    user_id: 15,
    user_email: 'saved.fixture@example.test',
    user_status: 'enabled',
    instance_id: 'fixture',
    instance_name: 'Fixture',
    model: 'fixture-model',
    engine: 'typesafe',
    engine_model: 'fixture-scanner',
    stage: 'ingress',
    mode: 'enforce',
    decision: 'blocked',
    created_at: 1795180000,
    expires_at: 1795266400,
    auto_disabled: true,
  }
  const get = vi.spyOn(api, 'get').mockImplementation(async (url, config) => {
    if (url.endsWith('/audits/8')) {
      throw Object.assign(new Error('Unknown route'), {
        isAxiosError: true,
        response: {
          status: 404,
          data: { error: { type: 'invalid_request_error' } },
        },
      })
    }
    const params = config?.params as { request_id?: string } | undefined
    const matchesRequest = params?.request_id === record.request_id
    return {
      data: {
        success: true,
        data: url.endsWith('/status')
          ? {
              node: 'local',
              queues: {},
              instances: [],
              can_search_audits: true,
            }
          : {
              items: matchesRequest
                ? [
                    { ...record, id: 9, user_email: 'sibling@example.test' },
                    record,
                  ]
                : [],
              next_before_id: 0,
            },
      },
    }
  })
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: { success: true, data: { items: [record], next_before_id: 0 } },
  })
  renderAudit()
  const user = userEvent.setup()
  const search = await screen.findByRole('searchbox', {
    name: 'Search audit records',
  })
  await user.type(search, '  Saved.Fixture  ')
  await user.click(screen.getByRole('button', { name: 'Search' }))
  expect(
    await screen.findByRole('cell', { name: 'fixture-model' })
  ).toBeVisible()
  expect(
    screen.queryByRole('button', { name: 'Release suspension' })
  ).not.toBeInTheDocument()
  expect(post).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/audits/search',
    { search: 'Saved.Fixture', page: 1, page_size: 20 },
    expect.objectContaining({ signal: expect.any(AbortSignal) })
  )
  expect(
    JSON.stringify(
      get.mock.calls.map(([url, options]) => ({ url, params: options?.params }))
    )
  ).not.toContain('Saved.Fixture')
  await user.click(screen.getByRole('button', { name: 'Details' }))
  const details = await screen.findByRole('dialog', {
    name: 'Content audit details',
  })
  expect(
    await within(details).findByText('saved.fixture@example.test')
  ).toBeVisible()
  expect(within(details).queryByText('sibling@example.test')).toBeNull()
  expect(within(details).getByText('Current account status')).toBeVisible()
  expect(within(details).getByText('Enabled')).toBeVisible()
  expect(get).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/audits',
    expect.objectContaining({
      params: {
        request_id: record.request_id,
        engine: record.engine,
        limit: 100,
      },
    })
  )
})

test.each([{ search: 'saved.fixture' }, { decision: 'local_block' }])(
  'rejects a deletion preview from a server that omitted a requested filter: %j',
  async (filter) => {
    vi.spyOn(api, 'post').mockResolvedValue({
      data: {
        success: true,
        data: {
          matched_count: 10,
          confirmation_token: 'old-preview',
          filter_summary: { start: 100, end: 200 },
        },
      },
    })
    await expect(
      previewModerationAuditDelete({
        ...filter,
        start: 100,
        end: 200,
      })
    ).rejects.toThrow()
  }
)

test('grouped result deletion requires an applied filter and its matching server preview', async () => {
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? { node: 'local', queues: {}, instances: [], can_delete_audits: true }
        : { items: [], next_before_id: 0 },
    },
  }))
  const post = vi.spyOn(api, 'post').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/delete-preview')
        ? {
            matched_count: 2,
            snapshot_max_id: 77,
            filter_hash: 'fixture-hash',
            confirmation_token: 'fixture-proof',
            expires_at: 1_900_000_000,
            filter_summary: { decision: 'local_block' },
          }
        : { deleted_events: 2, complete: true },
    },
  }))
  renderAudit()
  const user = userEvent.setup()
  const preview = await screen.findByRole('button', {
    name: 'Preview filtered deletion',
  })
  expect(preview).toBeDisabled()
  fireEvent.change(screen.getByLabelText('Start Time'), {
    target: { value: '2026-11-20T10:00' },
  })
  fireEvent.change(screen.getByLabelText('End Time'), {
    target: { value: '2026-11-20T11:00' },
  })
  expect(preview).toBeDisabled()
  await user.click(screen.getByRole('button', { name: 'Search' }))
  await waitFor(() => expect(preview).toBeEnabled())
  const result = screen.getByRole('combobox', { name: 'Audit result' })
  await user.click(result)
  expect(await screen.findByRole('option', { name: 'All hits' })).toBeVisible()
  expect(screen.getByRole('option', { name: 'All errors' })).toBeVisible()
  expect(screen.getByRole('option', { name: 'Blocked' })).toBeVisible()
  await user.click(screen.getByRole('option', { name: 'All local blocks' }))
  expect(preview).toBeDisabled()
  await user.click(screen.getByRole('button', { name: 'Search' }))
  await waitFor(() => expect(preview).toBeEnabled())
  await user.click(preview)
  const confirmation = await screen.findByRole('alertdialog', {
    name: 'Delete 2 audit record(s)?',
  })
  expect(post).toHaveBeenCalledOnce()
  expect(within(confirmation).getByText('All local blocks')).toBeVisible()
  const filter = {
    decision: 'local_block',
    start: Date.parse('2026-11-20T10:00') / 1000,
    end: Date.parse('2026-11-20T11:00') / 1000,
  }
  expect(post).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/audits/delete-preview',
    filter
  )
  await user.click(within(confirmation).getByRole('button', { name: 'Delete' }))
  await waitFor(() =>
    expect(post).toHaveBeenCalledWith(
      '/api/request_plugin/moderation/audits/delete-by-filter',
      {
        filter,
        snapshot_max_id: 77,
        filter_hash: 'fixture-hash',
        confirmation_token: 'fixture-proof',
        confirm: true,
      }
    )
  )
})

test('bulk record removal excludes the row needed to release an active suspension', async () => {
  const row: ModerationAuditRow = {
    id: 41,
    request_id: 'fixture',
    user_id: 19,
    instance_id: 'guard',
    instance_name: 'Guard',
    model: 'fixture',
    engine: 'openai',
    engine_model: 'review',
    stage: 'ingress',
    mode: 'enforce',
    decision: 'blocked',
    created_at: 1_795_181_000,
    expires_at: 1_795_267_400,
    auto_disabled: false,
  }
  vi.spyOn(api, 'get').mockImplementation(async (url) => ({
    data: {
      success: true,
      data: url.endsWith('/status')
        ? { node: 'local', queues: {}, instances: [], can_delete_audits: true }
        : {
            items: [
              row,
              { ...row, id: 42 },
              { ...row, id: 43, auto_disabled: true },
            ],
            next_before_id: 0,
          },
    },
  }))
  const post = vi.spyOn(api, 'post').mockResolvedValue({
    data: { success: true, data: { deleted_events: 2, complete: true } },
  })
  renderAudit()
  const user = userEvent.setup()
  expect(
    await screen.findByRole('checkbox', { name: 'Select row 43' })
  ).toHaveAttribute('aria-disabled', 'true')
  await user.click(screen.getByRole('checkbox', { name: 'Select all' }))
  await user.click(
    screen.getByRole('button', { name: 'Delete selected records (2)' })
  )
  const confirmation = await screen.findByRole('alertdialog', {
    name: 'Delete 2 audit record(s)?',
  })
  await user.click(within(confirmation).getByRole('button', { name: 'Delete' }))
  await waitFor(() =>
    expect(post).toHaveBeenCalledWith(
      '/api/request_plugin/moderation/audits/batch-delete',
      { ids: [41, 42] }
    )
  )
})
