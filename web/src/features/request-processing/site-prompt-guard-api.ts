import type {
  ApiResponse,
  RequestPluginConfigSchema,
} from '@/features/task-plugins/types'
import { api } from '@/lib/api'
import {
  createServerError,
  requireServerSuccess,
} from '@/lib/server-error-message'

export type SitePromptGuardPolicy = {
  all_groups: boolean
  groups: string[]
  config: Record<string, unknown>
}
export type SitePromptGuardView = {
  instance_id: string
  config_version: number
  configured: boolean
  risk_control_enabled: boolean
  policy_load_error?: string
  schema: RequestPluginConfigSchema
  policy: SitePromptGuardPolicy
}

const path = '/api/request_plugin/moderation/prompt_guard/config'

function view(response: ApiResponse<SitePromptGuardView>): SitePromptGuardView {
  const checked = requireServerSuccess(response)
  if (!checked.data) throw createServerError(checked, 'Invalid response')
  return checked.data
}

export async function getSitePromptGuard(
  signal?: AbortSignal
): Promise<SitePromptGuardView> {
  const response = await api.get<ApiResponse<SitePromptGuardView>>(path, {
    signal,
  })
  return view(response.data)
}

export async function saveSitePromptGuard(
  request: {
    expected_config_version: number
    policy_json: string
    confirm_prompt_guard_blocking: boolean
  },
  proof: string
): Promise<SitePromptGuardView> {
  const response = await api.put<ApiResponse<SitePromptGuardView>>(
    path,
    request,
    {
      skipBusinessError: true,
      skipErrorHandler: true,
      singleUseAuthorization: true,
      headers: { 'X-Security-Proof': proof },
    }
  )
  return view(response.data)
}
