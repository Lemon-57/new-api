import type { ApiResponse } from '@/features/task-plugins/types'
import { api } from '@/lib/api'
import {
  createServerError,
  requireServerSuccess,
} from '@/lib/server-error-message'

export type ModerationMailEvent =
  | 'content_moderation.violation_notice'
  | 'content_moderation.account_disabled'
  | 'content_moderation.cyber_policy_notice'

export type ModerationMailLocale = 'en' | 'zh-CN' | 'zh-TW'

export type ModerationMailTarget = {
  event: ModerationMailEvent
  locale: ModerationMailLocale
}
export type ModerationMailTemplate = { subject: string; html: string }
export type ModerationMailTemplateView = {
  config_version: number
  template: ModerationMailTemplate
  default_template: ModerationMailTemplate
  is_custom: boolean
  placeholders: string[]
  max_subject: number
  max_html: number
  preview?: ModerationMailTemplate
}

export type ModerationMailUpdate = ModerationMailTarget & {
  expected_config_version: number
  template: ModerationMailTemplate | null
}

const templatePath = '/api/request_plugin/moderation/mail-template'

function responseData<Value>(response: ApiResponse<Value>): Value {
  const checked = requireServerSuccess(response)
  if (!checked.data) throw createServerError(checked, 'Invalid response')
  return checked.data
}

export async function readModerationMailTemplate(
  target: ModerationMailTarget,
  signal?: AbortSignal
): Promise<ModerationMailTemplateView> {
  const response = await api.get<ApiResponse<ModerationMailTemplateView>>(
    templatePath,
    { params: target, signal }
  )
  return responseData(response.data)
}

export async function previewModerationMailTemplate(
  target: ModerationMailTarget,
  template: ModerationMailTemplate
): Promise<ModerationMailTemplate> {
  const response = await api.post<ApiResponse<ModerationMailTemplate>>(
    `${templatePath}/preview`,
    { ...target, template },
    {
      skipBusinessError: true,
      skipErrorHandler: true,
    }
  )
  return responseData(response.data)
}

export async function saveModerationMailTemplate(
  update: ModerationMailUpdate,
  proof: string
): Promise<ModerationMailTemplateView> {
  const response = await api.put<ApiResponse<ModerationMailTemplateView>>(
    templatePath,
    update,
    {
      skipBusinessError: true,
      skipErrorHandler: true,
      singleUseAuthorization: true,
      headers: { 'X-Security-Proof': proof },
    }
  )
  return responseData(response.data)
}
