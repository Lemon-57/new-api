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
import type { TaskPluginOption } from '@/features/channels/api'
import { api, type ApiRequestConfig } from '@/lib/api'
import { createServerError } from '@/lib/server-error-message'

import type {
  ApiResponse,
  MarketplaceSource,
  RequestPluginDryRunRequest,
  RequestPluginDryRunResult,
  RequestPluginInstance,
  TaskPluginDetail,
  TaskPluginListItem,
  TaskPluginPricingNotice,
  TaskPluginRecord,
  TaskPluginUsage,
  TaskPluginDryRunRequest,
} from './types'

const mutationConfig: ApiRequestConfig = {
  skipBusinessError: true,
  skipErrorHandler: true,
}

export async function dryRunTaskPlugin(
  key: string,
  request: TaskPluginDryRunRequest
) {
  const response = await api.post<ApiResponse<unknown>>(
    `/api/plugin/task/${encodeURIComponent(key)}/dryrun`,
    request,
    mutationConfig
  )
  return requireSuccess(response.data)
}

export class TaskPluginUsageError extends Error {
  constructor(
    message: string,
    public usage: TaskPluginUsage
  ) {
    super(message)
  }
}

function requireSuccess<T>(response: ApiResponse<T>): T {
  if (!response.success) {
    const data = response.data as TaskPluginUsage | undefined
    if (data?.channels && typeof data.in_flight_count === 'number') {
      throw new TaskPluginUsageError(response.message, data)
    }
    throw createServerError(response)
  }
  return response.data
}

export async function listTaskPlugins() {
  const response =
    await api.get<ApiResponse<TaskPluginListItem[]>>('/api/plugin/task')
  return requireSuccess(response.data)
}

export async function getTaskPlugin(key: string, version?: string) {
  const response = await api.get<ApiResponse<TaskPluginDetail>>(
    `/api/plugin/task/${encodeURIComponent(key)}`,
    { params: version ? { version } : undefined }
  )
  return requireSuccess(response.data)
}

export async function getTaskPluginVersions(key: string) {
  const response = await api.get<ApiResponse<TaskPluginRecord[]>>(
    `/api/plugin/task/${encodeURIComponent(key)}/versions`
  )
  return requireSuccess(response.data)
}

/**
 * `icon` is the sidecar icon.svg / icon.png as a data URI. It is stored apart
 * from the source, so the JavaScript stays readable in diffs and reviews.
 */
export async function uploadTaskPlugin(
  source: string,
  remark: string,
  icon?: string
) {
  const response = await api.post<ApiResponse<TaskPluginDetail>>(
    '/api/plugin/task',
    { source, remark, icon: icon || undefined },
    mutationConfig
  )
  return requireSuccess(response.data)
}

/**
 * Installs a plugin fetched from a marketplace source. `sourceSha256` lets the
 * server re-verify the bytes it received against the index hash, and `force` is
 * deliberately never sent: a routing conflict must reject so the administrator
 * resolves it on the task plugins page instead of being silently overridden.
 */
export async function installMarketplacePlugin(request: {
  source: string
  sourceSha256?: string
  remark: string
  icon?: string
  /** The marketplace source the plugin came from; the gateway checks its key rules. */
  marketplaceIndexUrl: string
}) {
  const response = await api.post<ApiResponse<TaskPluginDetail>>(
    '/api/plugin/task',
    {
      source: request.source,
      sourceSha256: request.sourceSha256,
      enabled: true,
      remark: request.remark,
      icon: request.icon || undefined,
      marketplaceIndexUrl: request.marketplaceIndexUrl,
    },
    mutationConfig
  )
  return requireSuccess(response.data)
}

export async function listMarketplaceSources() {
  const response = await api.get<ApiResponse<MarketplaceSource[]>>(
    '/api/plugin/task/marketplace/sources'
  )
  return requireSuccess(response.data) ?? []
}

export async function updateMarketplaceSources(sources: MarketplaceSource[]) {
  const response = await api.put<ApiResponse<MarketplaceSource[]>>(
    '/api/plugin/task/marketplace/sources',
    sources,
    mutationConfig
  )
  return requireSuccess(response.data) ?? []
}

export async function activateTaskPlugin(key: string, version: string) {
  const response = await api.post<ApiResponse<TaskPluginPricingNotice>>(
    `/api/plugin/task/${encodeURIComponent(key)}/activate`,
    { version },
    mutationConfig
  )
  return requireSuccess(response.data)
}

export async function setTaskPluginStatus(
  key: string,
  enabled: boolean,
  options?: { cascade?: boolean; force?: boolean }
) {
  const response = await api.post<ApiResponse<TaskPluginPricingNotice>>(
    `/api/plugin/task/${encodeURIComponent(key)}/status`,
    { enabled },
    { ...mutationConfig, params: options }
  )
  return requireSuccess(response.data)
}

export async function deleteTaskPluginVersion(
  key: string,
  version: string,
  force = false
) {
  const response = await api.delete<ApiResponse<TaskPluginPricingNotice>>(
    `/api/plugin/task/${encodeURIComponent(key)}/versions/${encodeURIComponent(version)}`,
    { ...mutationConfig, params: force ? { force: true } : undefined }
  )
  return requireSuccess(response.data)
}

export async function getTaskPluginEnabledOption() {
  const response =
    await api.get<ApiResponse<Array<{ key: string; value: string }>>>(
      '/api/option/'
    )
  const options = requireSuccess(response.data)
  return (
    options.find((option) => option.key === 'TaskPluginEnabled')?.value ===
    'true'
  )
}

export async function setTaskPluginEnabledOption(enabled: boolean) {
  const response = await api.put<ApiResponse<null>>(
    '/api/option/',
    { key: 'TaskPluginEnabled', value: String(enabled) },
    mutationConfig
  )
  requireSuccess(response.data)
}

/** The request processing plugins an instance can use. */
export async function listRequestPluginOptions() {
  const response = await api.get<ApiResponse<TaskPluginOption[]>>(
    '/api/task_plugin_options'
  )
  return requireSuccess(response.data).filter((option) => option.transform)
}

export type RequestPluginConfig = {
  instances: RequestPluginInstance[]
  config_version?: number
  risk_control_enabled?: boolean
  site_prompt_guard_configured?: boolean
}

export async function listRequestPluginInstances(): Promise<RequestPluginConfig> {
  const response = await api.get<ApiResponse<RequestPluginConfig>>(
    '/api/request_plugin/instances'
  )
  const config = requireSuccess(response.data)
  return { ...config, instances: config.instances ?? [] }
}

export type ModerationProxyOption = {
  id: string
  name: string
  in_use: boolean
}

export type ModerationProxyCatalog = {
  proxies: ModerationProxyOption[]
  config_version: number
}

export const MODERATION_PROXY_QUERY_KEY = ['moderation-proxies'] as const

export async function listModerationProxies(signal?: AbortSignal) {
  const response = await api.get<ApiResponse<ModerationProxyCatalog>>(
    '/api/request_plugin/moderation/proxies',
    { signal }
  )
  return requireSuccess(response.data)
}

export async function saveModerationProxies(request: {
  expected_config_version: number
  proxies: {
    id?: string
    name: string
    url?: string
  }[]
}) {
  const response = await api.put<ApiResponse<ModerationProxyCatalog>>(
    '/api/request_plugin/moderation/proxies',
    request,
    mutationConfig
  )
  return requireSuccess(response.data)
}

export type RequestPluginConfigUpdate = {
  instances: RequestPluginInstance[]
  expected_config_version: number
  confirm_prompt_guard_blocking?: boolean
}

export async function saveRequestPluginInstances(
  request: RequestPluginConfigUpdate
): Promise<RequestPluginConfig> {
  const response = await api.put<ApiResponse<RequestPluginConfig>>(
    '/api/request_plugin/instances',
    request,
    mutationConfig
  )
  return requireSuccess(response.data)
}

export type ModerationRiskControlUpdate = {
  risk_control_enabled: boolean
  expected_config_version: number
  confirm_prompt_guard_blocking?: boolean
}

export async function saveModerationRiskControl(
  request: ModerationRiskControlUpdate
): Promise<{ config_version: number; risk_control_enabled: boolean }> {
  const response = await api.put<
    ApiResponse<{ config_version: number; risk_control_enabled: boolean }>
  >('/api/request_plugin/moderation/risk-control', request, mutationConfig)
  return requireSuccess(response.data)
}

export type ModerationAllowlistUpdate = {
  expected_config_version: number
  risk_control_log_only_user_ids: number[]
}

export type ModerationProviderEngine = 'openai' | 'typesafe'

export type ModerationProviderKeyUpdate = {
  instance_id: string
  expected_config_version: number
  engine: ModerationProviderEngine
  mode: 'append' | 'replace' | 'clear'
  keys: string[]
  delete_hashes: string[]
}

export type ModerationProviderKeyDirectory = {
  config_version: number
  engines: Record<
    ModerationProviderEngine,
    {
      keys: { fingerprint: string; masked: string }[]
      locked: boolean
    }
  >
}

export async function listModerationProviderKeys(
  instanceId: string,
  signal?: AbortSignal
): Promise<ModerationProviderKeyDirectory> {
  const response = await api.get<ApiResponse<ModerationProviderKeyDirectory>>(
    '/api/request_plugin/moderation/keys',
    { params: { instance_id: instanceId }, signal }
  )
  return requireSuccess(response.data)
}

export async function saveModerationProviderKeys(
  request: ModerationProviderKeyUpdate,
  proof: string
): Promise<ModerationProviderKeyDirectory> {
  const response = await api.put<ApiResponse<ModerationProviderKeyDirectory>>(
    '/api/request_plugin/moderation/keys',
    request,
    {
      ...mutationConfig,
      headers: { 'X-Security-Proof': proof },
      singleUseAuthorization: true,
    }
  )
  return requireSuccess(response.data)
}

export type CyberSessionPolicyUpdate = {
  expected_config_version: number
  enabled: boolean
  ttl_seconds: number
}

type SavedCyberSessionPolicy = {
  config_version: number
  enabled: boolean
  ttl_seconds: number
}

export type CyberSessionPolicy = SavedCyberSessionPolicy & {
  max_ttl_seconds: number
  legacy_instance_settings: boolean
  cache_configured: boolean
}

export async function getCyberSessionPolicy(
  signal?: AbortSignal
): Promise<CyberSessionPolicy> {
  const response = await api.get<ApiResponse<CyberSessionPolicy>>(
    '/api/request_plugin/moderation/cyber-session',
    { signal }
  )
  return requireSuccess(response.data)
}

export async function saveCyberSessionPolicy(
  request: CyberSessionPolicyUpdate,
  proof: string
): Promise<SavedCyberSessionPolicy> {
  const response = await api.put<ApiResponse<SavedCyberSessionPolicy>>(
    '/api/request_plugin/moderation/cyber-session',
    request,
    {
      ...mutationConfig,
      headers: { 'X-Security-Proof': proof },
      singleUseAuthorization: true,
    }
  )
  return requireSuccess(response.data)
}

type ModerationAllowlistSaved = {
  config_version: number
  risk_control_log_only_user_ids: number[]
}

export type ModerationAllowlist = ModerationAllowlistSaved & {
  users: { id: number; email?: string; username: string }[]
}

export async function listModerationAllowlist(
  signal?: AbortSignal
): Promise<ModerationAllowlist> {
  const response = await api.get<ApiResponse<ModerationAllowlist>>(
    '/api/request_plugin/moderation/allowlist',
    { signal }
  )
  return requireSuccess(response.data)
}

export async function saveModerationAllowlist(
  request: ModerationAllowlistUpdate,
  proof: string
): Promise<ModerationAllowlistSaved> {
  const response = await api.put<ApiResponse<ModerationAllowlistSaved>>(
    '/api/request_plugin/moderation/allowlist',
    request,
    {
      ...mutationConfig,
      headers: { 'X-Security-Proof': proof },
      singleUseAuthorization: true,
    }
  )
  return requireSuccess(response.data)
}

export async function dryRunRequestPlugins(
  request: RequestPluginDryRunRequest,
  signal?: AbortSignal
) {
  const response = await api.post<ApiResponse<RequestPluginDryRunResult>>(
    '/api/request_plugin/dry_run',
    request,
    { ...mutationConfig, signal }
  )
  return requireSuccess(response.data)
}
