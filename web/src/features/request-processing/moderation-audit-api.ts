import { isAxiosError } from 'axios'

import type { ApiResponse } from '@/features/profile/types'
import type { ModerationKeyStatus } from '@/features/task-plugins/types'
import { api } from '@/lib/api'
import {
  createServerError,
  requireServerSuccess,
} from '@/lib/server-error-message'

type PromptGuardRequestMetadata = {
  guard_protocol?: string
  guard_transport?: 'http' | 'websocket'
  guard_provider?: string
  guard_username?: string
  guard_user_email?: string
  guard_prompt_length?: number
  guard_message_count?: number
}

export type PromptGuardIssueSummary = {
  category: string
  scanner_id: string
  status: 'matched' | 'disabled' | 'unknown'
  title: string
  description: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  action: 'allow' | 'warn' | 'block'
  code: string
  score?: number
  evidence: string
  evidence_hash: string
}

export type ModerationAuditRow = PromptGuardRequestMetadata & {
  id: number
  request_id: string
  user_id: number
  user_email?: string
  user_status?: '' | 'enabled' | 'disabled'
  instance_id: string
  instance_name: string
  model: string
  engine: string
  engine_model: string
  actual_engine_model?: string
  rules_version?: string
  skipped_images?: number
  api_key_id?: number
  api_key_name?: string
  group_name?: string
  endpoint?: string
  provider?: string
  matched_keyword?: string
  upstream_latency_ms?: number
  upstream_status?: number
  prompt_hash?: string
  guard_safety?: string
  guard_risk_level?: string
  guard_endpoint?: string
  guard_chunk_count?: number
  guard_config_version?: number
  guard_job_id?: number
  guard_scanner?: string
  guard_policy?: string
  guard_action?: 'allow' | 'warn' | 'block'
  issue_summaries?: PromptGuardIssueSummary[]
  has_full_prompt?: boolean
  queue_delay_ms?: number
  stage: string
  mode: string
  decision: string
  category?: string
  highest_category?: string
  highest_score?: number
  matched_categories?: string[]
  coverage_incomplete?: boolean
  violation_count?: number
  has_risk_hash?: boolean
  risk_fingerprint?: string
  scores?: string
  thresholds?: string
  input_excerpt?: string
  upstream_evidence?: string
  failure_class?: string
  hit_email?: string
  ban_email?: string
  auto_disabled: boolean
  released_at?: number
  created_at: number
  expires_at: number
}

export type ModerationAuditFilters = {
  request_id?: string
  instance_id?: string
  user_id?: number
  api_key_id?: number
  group_name?: string
  endpoint?: string
  decision?: string
  stage?: string
  engine?: string
  model?: string
  category?: string
  prompt_hash?: string
  risk_level?: string
  keyword?: string
  search?: string
  start?: number
  end?: number
  before_id?: number
}

export type ModerationAuditReference = Pick<
  ModerationAuditRow,
  'id' | 'request_id' | 'engine'
>

export type PromptGuardEndpointStatus = {
  name: string
  url: string
  model: string
  enabled: boolean
  status: string
  http_status?: number
  calls: number
  success: number
  errors: number
  latency_ms?: number
  checked_at?: string
  retryable?: boolean
  probe_method?: 'models' | 'sample'
  error_code?: string
}

export type PromptGuardProbeResult = PromptGuardEndpointStatus & {
  ok: boolean
  token_applied: boolean
}

export type PromptGuardProbeDraft = {
  name: string
  url: string
  urlMode?: 'endpoint' | 'base'
  model?: string
  key?: string
  timeoutMs?: number
  inputLimit?: number
  clearKey?: boolean
}

type PromptGuardMetrics = {
  total: number
  allowed: number
  flagged: number
  blocked: number
  unavailable: number
  invalid: number
  timeouts: number
  failovers: number
  bulkhead_full: number
  record_failed: number
  latency_count: number
  latency_avg_ms: number
  latency_p50_ms: number
  latency_p95_ms: number
  latency_p99_ms: number
  latency_max_ms: number
}

type PromptGuardTelemetry = {
  active_config_version?: number
  worker_active?: number
  enqueued_total?: number
  dropped_total?: number
  processed_total?: number
  failed_total?: number
  last_processed_at?: number
  last_error_at?: number
  last_error_code?: string
  last_error_kind?: string
  last_error_http_status?: number
  heartbeat_at?: number
  active: number
  allowed: number
  flagged: number
  blocked: number
  unavailable: number
  invalid: number
  timeouts: number
  failovers: number
  bulkhead: number
  avg_latency_ms: number
  guard_metrics?: PromptGuardMetrics
}

export type PromptGuardRuntimeStatus = PromptGuardTelemetry & {
  status: string
  effective_mode?: 'off' | 'async_audit' | 'blocking' | 'mixed'
  health_reason?: string
  worker_total?: number
  queue_capacity?: number
  redis: string
  database?: string
  jobs?: Record<PromptGuardJobState, number>
  outstanding?: number
}

export type ModerationObservationStatus = {
  accepting: boolean
  worker_limit: number
  active_workers: number
  idle_workers: number
  pending: number
  queue_capacity: number
}

export type ModerationAuditMode = 'enforce' | 'observe' | 'off' | 'unavailable'

export type ModerationStatus = {
  node: string
  version: string
  can_probe_keys?: boolean
  can_probe_sample?: boolean
  can_manage_hashes?: boolean
  can_manage_all_hashes?: boolean
  flagged_hash_count?: number
  can_delete_audits?: boolean
  can_search_audits?: boolean
  can_poll_runtime?: boolean
  expected_config_version?: number
  active_config_version?: number
  config_loaded_at?: number
  config_read_failed?: boolean
  config_load_error?: string
  last_cleanup_at?: string
  last_cleanup_deleted_hit?: number
  last_cleanup_deleted_non_hit?: number
  prompt_guard_runtime?: PromptGuardRuntimeStatus
  queues: Record<
    string,
    {
      active: number
      pending: number
      dropped: number
      enqueued?: number
      processed?: number
      errors?: number
    }
  >
  synchronous?: {
    active: number
    checked: number
    allowed: number
    blocked: number
    errors: number
    avg_latency_ms: number
  }
  failures?: {
    total: number
    last?: {
      instance_id: string
      stage: string
      engine: string
      class: string
      http_status?: number
      at: number
    }
  }
  instances: {
    instance_id: string
    name: string
    engine: string
    enabled?: boolean
    audit_mode?: ModerationAuditMode
    effective_audit_mode?: ModerationAuditMode
    keys: ModerationKeyStatus[] | null
    available_key_count?: number
    observation?: ModerationObservationStatus
    automatic_suspension?: {
      enabled: boolean
      threshold: number
      window_hours: number
    }
    prompt_guard?: PromptGuardEndpointStatus[]
    prompt_guard_mode?: string
  }[]
}

export type PromptGuardJobState =
  | 'staging'
  | 'queued'
  | 'processing'
  | 'retry'
  | 'done'
  | 'failed'

export type PromptGuardJob = PromptGuardRequestMetadata & {
  id: number
  request_id: string
  instance_name: string
  state: PromptGuardJobState
  attempts: number
  audit_id?: number
  next_attempt_at?: number
  last_error_code?: string
  created_at: number
}

export async function listPromptGuardJobs(
  filters: {
    state?: PromptGuardJobState
    request_id?: string
    before_id?: number
  },
  signal?: AbortSignal
): Promise<{ items: PromptGuardJob[]; next_before_id: number }> {
  const response = await api.get<
    ApiResponse<{ items: PromptGuardJob[]; next_before_id: number }>
  >('/api/request_plugin/moderation/prompt_guard/jobs', {
    params: filters,
    signal,
  })
  const result = requireServerSuccess(response.data).data
  if (!result) throw createServerError(response.data, 'Invalid response')
  return result
}

export type ModerationRiskHashTarget =
  | { auditId: number; name: string }
  | { instanceId: string; name: string }
  | { fingerprint: string }
  | { all: true }

type ModerationRiskHashRemoval = {
  updated_rows: number
  removed_hashes: number
}

export type ModerationDeletePreview = {
  matched_count: number
  snapshot_max_id: number
  filter_hash: string
  confirmation_token: string
  expires_at: number
  filter_summary?: ModerationAuditFilters
}

export type ModerationDeleteTarget =
  | { ids: number[] }
  | { filter: ModerationAuditFilters; preview: ModerationDeletePreview }

type ModerationDeleteResult = { deleted_events: number; complete: boolean }

type ModerationAuditPage = {
  items: ModerationAuditRow[]
  next_before_id: number
  page?: number
  page_size?: number
  total?: number
}

export async function listModerationAudits(
  filters: ModerationAuditFilters & {
    page?: number
    page_size?: number
    limit?: number
  },
  signal?: AbortSignal
): Promise<ModerationAuditPage> {
  const { search, ...exactFilters } = filters
  const term = search?.trim()
  const path = '/api/request_plugin/moderation/audits'
  const response = term
    ? await api.post<ApiResponse<ModerationAuditPage>>(
        `${path}/search`,
        { ...exactFilters, search: term },
        { signal }
      )
    : await api.get<ApiResponse<ModerationAuditPage>>(path, {
        params: exactFilters,
        signal,
      })
  const data = requireServerSuccess(response.data).data
  if (!data) throw createServerError(response.data, 'Invalid response')
  return data
}

export async function getModerationAudit(
  target: ModerationAuditReference,
  signal: AbortSignal
): Promise<ModerationAuditRow> {
  let item: ModerationAuditRow | undefined
  try {
    const response = await api.get<ApiResponse<ModerationAuditRow>>(
      `/api/request_plugin/moderation/audits/${target.id}`,
      { signal }
    )
    item = requireServerSuccess(response.data).data
  } catch (error) {
    if (
      !isAxiosError<ApiResponse>(error) ||
      error.response?.status !== 404 ||
      error.response.data?.success === false
    ) {
      throw error
    }
    const legacy = await listModerationAudits(
      { request_id: target.request_id, engine: target.engine, limit: 100 },
      signal
    )
    item = legacy.items.find((row) => row.id === target.id)
  }
  if (
    !item ||
    item.id !== target.id ||
    item.request_id !== target.request_id ||
    item.engine !== target.engine
  ) {
    throw createServerError({ message_key: 'No content audit records' })
  }
  return item
}

export async function readPromptGuardAuditInput(
  id: number,
  proof: string,
  signal: AbortSignal
): Promise<string> {
  const response = await api.post<ApiResponse<{ full_prompt: string }>>(
    `/api/request_plugin/moderation/audits/${id}/full_prompt`,
    undefined,
    { headers: { 'X-Security-Proof': proof }, signal }
  )
  const input = requireServerSuccess(response.data).data?.full_prompt
  if (!input) throw createServerError(response.data, 'Invalid response')
  return input
}

export async function getModerationStatus(
  signal?: AbortSignal
): Promise<ModerationStatus> {
  const response = await api.get<ApiResponse<ModerationStatus>>(
    '/api/request_plugin/moderation/status',
    { signal }
  )
  const data = requireServerSuccess(response.data).data
  if (!data) throw createServerError(response.data, 'Invalid response')
  return data
}

type ModerationRuntimeSnapshot = Pick<
  ModerationStatus,
  | 'node'
  | 'version'
  | 'active_config_version'
  | 'config_loaded_at'
  | 'config_load_error'
  | 'instances'
  | 'queues'
  | 'synchronous'
  | 'failures'
> & { runtime_only: true; prompt_guard_telemetry?: PromptGuardTelemetry }

export async function getModerationRuntime(
  signal?: AbortSignal
): Promise<ModerationRuntimeSnapshot> {
  const response = await api.get<ApiResponse<ModerationRuntimeSnapshot>>(
    '/api/request_plugin/moderation/status',
    {
      params: { runtime_only: 1 },
      signal,
    }
  )
  const data = requireServerSuccess(response.data).data
  if (!data?.runtime_only) {
    throw createServerError(response.data, 'Invalid response')
  }
  return data
}

export type ModerationKeyProbeRequest = {
  instance_id: string
  engine: string
  expected_config_version: number
  expected_node: string
}

export type ModerationDraftSampleTarget = Pick<
  ModerationKeyProbeRequest,
  'instance_id' | 'engine'
> & { draft_config: Record<string, unknown> }

export type ModerationSampleTarget =
  | ModerationKeyProbeRequest
  | ModerationDraftSampleTarget

export type ModerationSampleResult = {
  node: string
  config_version: number
  engine: string
  status: string
  key?: ModerationKeyStatus
  keys?: ModerationKeyStatus[]
  image_count: number
  skipped_images: number
  rules_version?: string
  input_truncated: boolean
  audit_result?: {
    flagged: boolean
    actual_engine_model?: string
    highest_category?: string
    highest_score: number
    composite_score: number
    category_scores: Record<string, number>
    thresholds: Record<string, number>
    matched_categories: string[]
  }
}

export async function testModerationSample(
  request: ModerationSampleTarget & { prompt: string; images: string[] },
  signal: AbortSignal
): Promise<ModerationSampleResult> {
  let target
  if ('draft_config' in request) {
    const runtime = await getModerationRuntime(signal)
    if (!runtime.active_config_version) {
      throw new Error('Configuration not synchronized')
    }
    target = {
      ...request,
      expected_config_version: runtime.active_config_version,
      expected_node: runtime.node,
    }
  } else {
    target = request
  }
  const response = await api.post<ApiResponse<ModerationSampleResult>>(
    '/api/request_plugin/moderation/sample',
    target,
    { signal }
  )
  const result = requireServerSuccess(response.data).data
  if (
    !result ||
    result.node !== target.expected_node ||
    result.config_version !== target.expected_config_version ||
    result.engine !== request.engine
  ) {
    throw createServerError(response.data, 'Invalid response')
  }
  return result
}

export async function probeModerationKeys(
  request: ModerationKeyProbeRequest,
  signal: AbortSignal
): Promise<ModerationKeyStatus[]> {
  const keys: ModerationKeyStatus[] = []
  let afterSlot = 0
  do {
    const response = await api.post<
      ApiResponse<{
        node: string
        config_version: number
        engine: string
        keys: ModerationKeyStatus[]
        next_after_slot: number
      }>
    >(
      '/api/request_plugin/moderation/keys/probe',
      { ...request, after_slot: afterSlot },
      { signal }
    )
    const batch = requireServerSuccess(response.data).data
    if (
      !batch ||
      batch.node !== request.expected_node ||
      batch.config_version !== request.expected_config_version ||
      batch.engine !== request.engine ||
      !Array.isArray(batch.keys) ||
      (batch.next_after_slot !== 0 &&
        (!Number.isInteger(batch.next_after_slot) ||
          batch.next_after_slot !== afterSlot + batch.keys.length ||
          batch.next_after_slot <= afterSlot ||
          batch.next_after_slot > 100))
    ) {
      throw createServerError(response.data, 'Invalid response')
    }
    keys.push(...batch.keys)
    afterSlot = batch.next_after_slot
  } while (afterSlot > 0)
  return keys
}

export async function probeModerationPromptGuard(request: {
  instance_id: string
  endpoint: string
}): Promise<PromptGuardProbeResult> {
  const response = await api.post<ApiResponse<PromptGuardProbeResult>>(
    '/api/request_plugin/moderation/prompt_guard/probe',
    request
  )
  const result = requireServerSuccess(response.data).data
  if (!result) throw createServerError(response.data, 'Invalid response')
  return result
}

export async function probeModerationPromptGuardDraft(
  request: { instance_id?: string; draft: PromptGuardProbeDraft },
  signal: AbortSignal
): Promise<PromptGuardProbeResult> {
  const response = await api.post<ApiResponse<PromptGuardProbeResult>>(
    '/api/request_plugin/moderation/prompt_guard/probe',
    request,
    { signal }
  )
  const result = requireServerSuccess(response.data).data
  if (!result) throw createServerError(response.data, 'Invalid response')
  return result
}

export async function releaseModerationSuspension(
  id: number,
  proof: string
): Promise<void> {
  const response = await api.post<ApiResponse<null>>(
    `/api/request_plugin/moderation/audits/${id}/release`,
    null,
    { headers: { 'X-Security-Proof': proof } }
  )
  requireServerSuccess(response.data)
}

export async function removeModerationRiskHashes(request: {
  target: ModerationRiskHashTarget
  proof?: string
}): Promise<ModerationRiskHashRemoval | null | undefined> {
  const target = request.target
  const base = '/api/request_plugin/moderation'
  if ('all' in target) {
    const response = await api.delete<ApiResponse<ModerationRiskHashRemoval>>(
      `${base}/risk_hashes/all`,
      {
        data: { confirm: true },
        headers: { 'X-Security-Proof': request.proof },
      }
    )
    return requireServerSuccess(response.data).data
  }
  if ('fingerprint' in target) {
    const response = await api.delete<ApiResponse<ModerationRiskHashRemoval>>(
      `${base}/risk_hashes/by_fingerprint`,
      { data: { fingerprint: target.fingerprint.trim().toLowerCase() } }
    )
    return requireServerSuccess(response.data).data
  }
  if ('auditId' in target) {
    const response = await api.delete<ApiResponse<null>>(
      `${base}/audits/${target.auditId}/risk_hash`
    )
    return requireServerSuccess(response.data).data
  }
  const response = await api.delete<ApiResponse<null>>(`${base}/risk_hashes`, {
    params: { instance_id: target.instanceId },
  })
  return requireServerSuccess(response.data).data
}

export async function previewModerationAuditDelete(
  filter: ModerationAuditFilters
): Promise<ModerationDeletePreview> {
  const response = await api.post<ApiResponse<ModerationDeletePreview>>(
    '/api/request_plugin/moderation/audits/delete-preview',
    filter
  )
  const result = requireServerSuccess(response.data).data
  if (!result) throw createServerError(response.data, 'Invalid response')
  const term = filter.search?.trim()
  if (
    (term && result.filter_summary?.search !== term) ||
    (filter.decision && result.filter_summary?.decision !== filter.decision)
  ) {
    throw createServerError(response.data, 'Configuration not synchronized')
  }
  return result
}

export async function deleteModerationAuditRecords(
  target: ModerationDeleteTarget
): Promise<ModerationDeleteResult> {
  const base = '/api/request_plugin/moderation/audits'
  let response
  if ('filter' in target) {
    response = await api.post<ApiResponse<ModerationDeleteResult>>(
      `${base}/delete-by-filter`,
      {
        filter: target.filter,
        snapshot_max_id: target.preview.snapshot_max_id,
        filter_hash: target.preview.filter_hash,
        confirmation_token: target.preview.confirmation_token,
        confirm: true,
      }
    )
  } else if (target.ids.length === 1) {
    response = await api.delete<ApiResponse<ModerationDeleteResult>>(
      `${base}/${target.ids[0]}`
    )
  } else {
    response = await api.post<ApiResponse<ModerationDeleteResult>>(
      `${base}/batch-delete`,
      target
    )
  }
  const result = requireServerSuccess(response.data).data
  if (!result) throw createServerError(response.data, 'Invalid response')
  return result
}
