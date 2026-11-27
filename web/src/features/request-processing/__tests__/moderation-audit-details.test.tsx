import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'

import { api } from '@/lib/api'

import { ModerationAuditDetails } from '../components/moderation-audit-details'
import type { ModerationAuditRow } from '../moderation-audit-api'

const record: ModerationAuditRow = {
  id: 1,
  request_id: 'fixture-audit-request',
  user_id: 15,
  instance_id: 'rp_moderation_fixture',
  instance_name: 'Fixture',
  model: 'synthetic-model',
  engine: 'typesafe',
  engine_model: 'jev-fixture',
  stage: 'ingress',
  mode: 'enforce',
  decision: 'blocked',
  category: 'violence',
  auto_disabled: false,
  created_at: 1795180000,
  expires_at: 1795266400,
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

test('does not imply that unsaved input exists', () => {
  render(<ModerationAuditDetails item={record} onClose={vi.fn()} />)
  const dialog = screen.getByRole('dialog', { name: 'Content audit details' })
  expect(within(dialog).getByText('No excerpt was stored.')).toBeVisible()
  expect(within(dialog).queryByRole('table')).not.toBeInTheDocument()
  expect(within(dialog).queryByText('Violations in window')).toBeNull()
  expect(within(dialog).queryByText('Audit rules version')).toBeNull()
  expect(within(dialog).queryByText('Image samples skipped')).toBeNull()
  expect(within(dialog).queryByText('Provider')).toBeNull()
  expect(
    within(dialog).queryByRole('button', { name: 'Show full prompt' })
  ).not.toBeInTheDocument()
})

test('shows the TypeSafe rules version and preserves a recorded zero skipped samples', () => {
  render(
    <ModerationAuditDetails
      item={{
        ...record,
        rules_version: 'content-audit-13-zh-v1',
        skipped_images: 0,
      }}
      onClose={vi.fn()}
    />
  )
  const dialog = screen.getByRole('dialog', { name: 'Content audit details' })
  expect(within(dialog).getByText('content-audit-13-zh-v1')).toBeVisible()
  expect(within(dialog).getByText('Image samples skipped')).toBeVisible()
  expect(within(dialog).getByText('0')).toBeVisible()
})

test('a recorded zero violation count is distinct from a missing historical count', () => {
  const item = { ...record, violation_count: 0 }
  render(<ModerationAuditDetails item={item} onClose={vi.fn()} />)
  const dialog = screen.getByRole('dialog', { name: 'Content audit details' })
  expect(within(dialog).getByText('Violations in window')).toBeVisible()
  expect(within(dialog).getByText('0')).toBeVisible()
})

test('shows incomplete coverage alongside a copyable risk fingerprint', async () => {
  const user = userEvent.setup()
  const fingerprint = 'ab'.repeat(32)
  render(
    <ModerationAuditDetails
      item={{
        ...record,
        risk_fingerprint: fingerprint,
        coverage_incomplete: true,
      }}
      onClose={vi.fn()}
    />
  )
  const dialog = screen.getByRole('dialog', { name: 'Content audit details' })
  expect(within(dialog).getByText('Incomplete audit coverage')).toBeVisible()
  expect(within(dialog).getByText(fingerprint)).toBeVisible()
  await user.click(
    within(dialog).getByRole('button', { name: 'Copy risk fingerprint' })
  )
  expect(await navigator.clipboard.readText()).toBe(fingerprint)
})

test('reveals the stored prompt only after verifying the selected audit and can hide it again', async () => {
  const user = userEvent.setup()
  const scope = 'prompt_audit.input.read'
  const input = '<b>Review fixture, not markup</b>'
  const item = { ...record, engine: 'prompt_guard', has_full_prompt: true }
  vi.spyOn(api, 'get').mockResolvedValue({
    data: {
      success: true,
      data: {
        scope,
        methods: [{ method: '2fa', available: true }],
        oauth_providers: [],
        password_encryption_enabled: false,
      },
    },
  })
  const post = vi.spyOn(api, 'post').mockImplementation(async (url) => {
    if (url === '/api/verify') {
      return {
        data: {
          success: true,
          data: {
            scope,
            method: '2fa',
            proof_token: 'fixture-proof',
            expires_at: Math.floor(Date.now() / 1000) + 60,
          },
        },
      }
    }
    if (url === '/api/request_plugin/moderation/audits/1/full_prompt') {
      return { data: { success: true, data: { full_prompt: input } } }
    }
    throw new Error(`Unexpected POST ${url}`)
  })
  render(<ModerationAuditDetails item={item} onClose={vi.fn()} />)
  expect(post).not.toHaveBeenCalled()
  await user.click(screen.getByRole('button', { name: 'Show full prompt' }))
  await user.type(
    await screen.findByLabelText('Authenticator code or backup code'),
    '123456'
  )
  expect(post).not.toHaveBeenCalled()
  await user.click(screen.getByRole('button', { name: 'Verify' }))
  expect(await screen.findByText(input)).toBeVisible()
  expect(post).toHaveBeenCalledWith(
    '/api/request_plugin/moderation/audits/1/full_prompt',
    undefined,
    expect.objectContaining({
      headers: { 'X-Security-Proof': 'fixture-proof' },
    })
  )
  await user.click(screen.getByRole('button', { name: 'Hide full prompt' }))
  expect(screen.queryByText(input)).not.toBeInTheDocument()
})

test('distinguishes an upstream refusal from a local content decision', () => {
  const evidence =
    '{"code":"cyber_policy","event":"response.failed","input_tokens":7,"output_tokens":0}'
  render(
    <ModerationAuditDetails
      item={{
        ...record,
        decision: 'cyber_policy',
        stage: 'upstream',
        mode: 'post_upstream',
        category: 'cyber_policy',
        upstream_status: 200,
        upstream_evidence: evidence,
        input_excerpt: 'Upstream denied the request',
      }}
      onClose={vi.fn()}
    />
  )
  const dialog = screen.getByRole('dialog', { name: 'Content audit details' })
  expect(within(dialog).getByText('Upstream HTTP status')).toBeVisible()
  expect(within(dialog).getByText('200')).toBeVisible()
  expect(within(dialog).getByText('Redacted upstream message')).toBeVisible()
  expect(within(dialog).getByText('Upstream denied the request')).toBeVisible()
  expect(within(dialog).getByText('Upstream response')).toBeVisible()
  expect(within(dialog).getByText(evidence)).toBeVisible()
  expect(within(dialog).queryByText('Redacted input excerpt')).toBeNull()
})

test('shows the stored excerpt as text and separates scores from thresholds', () => {
  const item = {
    ...record,
    scores: '{"violence":0.9432}',
    thresholds: '{"violence":0.8}',
    input_excerpt: '<b>fixture [redacted]</b>',
  }
  render(<ModerationAuditDetails item={item} onClose={vi.fn()} />)
  const dialog = screen.getByRole('dialog', { name: 'Content audit details' })
  expect(within(dialog).getByText(item.input_excerpt)).toBeVisible()
  const table = within(dialog).getByRole('table', {
    name: 'Category scores and thresholds',
  })
  expect(
    within(table).getByRole('columnheader', { name: 'Score' })
  ).toBeVisible()
  expect(within(table).getByRole('cell', { name: '0.9432' })).toBeVisible()
  expect(within(table).getByRole('cell', { name: '0.8' })).toBeVisible()
})

test('shows the highest score separately from the matched categories and partial coverage', () => {
  const item = {
    ...record,
    highest_category: 'harassment',
    highest_score: 0.97,
    matched_categories: ['violence', 'violence/graphic'],
    coverage_incomplete: true,
    scores: '{"harassment":0.97,"violence":0.95,"violence/graphic":0.96}',
    thresholds: '{"harassment":0.98,"violence":0.95,"violence/graphic":0.95}',
  }
  render(<ModerationAuditDetails item={item} onClose={vi.fn()} />)
  const dialog = screen.getByRole('dialog', { name: 'Content audit details' })
  expect(within(dialog).getByText('Highest score')).toBeVisible()
  expect(within(dialog).getByText('harassment · 0.97')).toBeVisible()
  expect(within(dialog).getByText('Matched categories')).toBeVisible()
  expect(within(dialog).getByText('violence, violence/graphic')).toBeVisible()
  expect(within(dialog).getByText('Incomplete audit coverage')).toBeVisible()
})

test('shows caller metadata and separates provider duration from queue wait', () => {
  render(
    <ModerationAuditDetails
      item={{
        ...record,
        provider: 'Anthropic',
        group_name: 'Pro review',
        endpoint: '/v1/responses',
        api_key_id: 42,
        api_key_name: 'Review token',
        actual_engine_model: 'jev-resolved',
        matched_keyword: 'Review phrase',
        upstream_latency_ms: 17,
        queue_delay_ms: 0,
      }}
      onClose={vi.fn()}
    />
  )
  const dialog = screen.getByRole('dialog', { name: 'Content audit details' })
  for (const text of [
    'Pro review',
    '/v1/responses',
    '42 · Review token',
    'jev-resolved',
    'Provider',
    'Anthropic',
    'Review phrase',
    '17 ms',
    '0 ms',
  ]) {
    expect(within(dialog).getByText(text)).toBeVisible()
  }
})

test('shows the original Guard request snapshot and separates scanner verdict from enforcement', () => {
  render(
    <ModerationAuditDetails
      item={{
        ...record,
        engine: 'prompt_guard',
        mode: 'observe',
        decision: 'observed_hit',
        guard_protocol: 'openai_responses',
        guard_transport: 'websocket',
        guard_provider: 'OpenAI',
        guard_username: 'original-reviewer',
        guard_user_email: 'reviewer@example.test',
        guard_prompt_length: 1350,
        guard_message_count: 7,
        guard_job_id: 42,
        guard_scanner: 'qwen3guard-openai',
        guard_policy: 'priority/v1',
        guard_action: 'block',
      }}
      onClose={vi.fn()}
    />
  )
  const dialog = within(
    screen.getByRole('dialog', { name: 'Content audit details' })
  )
  for (const value of [
    'openai_responses',
    'WebSocket',
    'OpenAI',
    'original-reviewer',
    'reviewer@example.test',
    '1,350',
    '7',
    '42',
    'qwen3guard-openai',
    'priority/v1',
    'Block',
    'Observe in the background',
  ]) {
    expect(dialog.getByText(value)).toBeVisible()
  }
})

test('explains scanner categories without treating disabled categories as hits', () => {
  render(
    <ModerationAuditDetails
      item={{
        ...record,
        engine: 'prompt_guard',
        decision: 'observed_hit',
        scores: '{"pii":0}',
        issue_summaries: [
          {
            category: 'pii',
            scanner_id: 'pii',
            title: 'Personal identifying information',
            description: 'Personal identifying information',
            status: 'matched',
            severity: 'low',
            action: 'allow',
            score: 0,
            code: 'prompt_audit_pii',
            evidence: 'Personal identifying information',
            evidence_hash: 'a'.repeat(64),
          },
          {
            category: 'violent',
            scanner_id: 'violent',
            title: 'Violence',
            description: 'Violence or threats of violence',
            status: 'disabled',
            severity: 'high',
            action: 'warn',
            code: 'prompt_audit_violent',
            evidence: 'Violence',
            evidence_hash: 'b'.repeat(64),
          },
          {
            category: 'unknown:0123456789abcdef',
            scanner_id: 'unknown_unsafe',
            title: 'Unknown scanner category',
            description:
              'The scanner reported a category outside the known catalog.',
            status: 'unknown',
            severity: 'critical',
            action: 'block',
            code: 'prompt_audit_unknown_unsafe',
            evidence: 'Unknown scanner category',
            evidence_hash: 'c'.repeat(64),
          },
        ],
      }}
      onClose={vi.fn()}
    />
  )
  const findings = screen.getByRole('table', { name: 'Scanner findings' })
  const enabled = within(findings).getByRole('row', {
    name: /Personal identifying information/,
  })
  expect(within(enabled).getByRole('cell', { name: '0' })).toBeVisible()
  expect(within(enabled).getByRole('cell', { name: 'Allow' })).toBeVisible()
  const disabled = within(findings).getByRole('row', { name: /Violence/ })
  expect(within(disabled).getByText('Disabled')).toBeVisible()
  expect(within(disabled).getByRole('cell', { name: '—' })).toBeVisible()
  const unknown = within(findings).getByRole('row', {
    name: /Unknown scanner category/,
  })
  expect(within(unknown).getByText('unknown:0123456789abcdef')).toBeVisible()
  expect(within(unknown).getByRole('cell', { name: 'Block' })).toBeVisible()
  expect(
    screen.queryByRole('table', { name: 'Category scores and thresholds' })
  ).toBeNull()
})

test('shows an explicit empty verdict without using the legacy score table', () => {
  render(
    <ModerationAuditDetails
      item={{ ...record, engine: 'prompt_guard', issue_summaries: [] }}
      onClose={vi.fn()}
    />
  )
  const findings = screen.getByRole('table', { name: 'Scanner findings' })
  expect(
    within(findings).getByText('No scanner categories reported.')
  ).toBeVisible()
})
