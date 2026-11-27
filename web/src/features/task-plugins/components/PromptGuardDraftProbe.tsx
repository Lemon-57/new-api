import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import {
  probeModerationPromptGuardDraft,
  type PromptGuardProbeDraft,
  type PromptGuardProbeResult,
} from '@/features/request-processing/moderation-audit-api'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'

import {
  fromRequestPluginConfigDraft,
  type RequestPluginConfigDraft,
} from '../lib/request-plugins'
import type { RequestPluginConfigField } from '../types'

type ProbeView = {
  id: symbol
  phase: 'pending' | 'failed' | 'complete'
  result?: PromptGuardProbeResult
}

export function PromptGuardDraftProbe(props: {
  instanceId?: string
  values: RequestPluginConfigDraft
  schema?: RequestPluginConfigField
  disabled?: boolean
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const [view, setView] = useState<ProbeView>()
  const active = useRef<{ id: symbol; controller: AbortController } | null>(
    null
  )
  const target = useMemo(() => {
    const parsed = fromRequestPluginConfigDraft(props.schema, props.values)
    const values = parsed.config
    let draft: PromptGuardProbeDraft | undefined
    if (
      !Object.keys(parsed.errors).length &&
      typeof values.name === 'string' &&
      typeof values.url === 'string'
    ) {
      draft = {
        name: values.name,
        url: values.url,
        urlMode: values.urlMode === 'base' ? 'base' : undefined,
        model: typeof values.model === 'string' ? values.model : undefined,
        key: typeof values.key === 'string' ? values.key : undefined,
        timeoutMs:
          typeof values.timeoutMs === 'number' ? values.timeoutMs : undefined,
        inputLimit:
          typeof values.inputLimit === 'number' ? values.inputLimit : undefined,
        clearKey: values.clearKey === true || undefined,
      }
    }
    return { id: Symbol(), draft, instanceId: props.instanceId }
  }, [props.schema, props.values, props.instanceId])

  useEffect(() => {
    const id = target.id
    return () => {
      if (active.current?.id === id) active.current.controller.abort()
    }
  }, [target.id])

  const runProbe = async () => {
    if (!target.draft || active.current?.id === target.id) return
    const controller = new AbortController()
    active.current = { id: target.id, controller }
    setView({ id: target.id, phase: 'pending' })
    try {
      const result = await probeModerationPromptGuardDraft(
        { instance_id: target.instanceId || undefined, draft: target.draft },
        controller.signal
      )
      if (!controller.signal.aborted) {
        setView({ id: target.id, phase: 'complete', result })
      }
    } catch {
      if (!controller.signal.aborted) {
        setView({ id: target.id, phase: 'failed' })
      }
    } finally {
      if (active.current?.controller === controller) active.current = null
    }
  }

  const reported = view?.id === target.id ? view : undefined
  const pending = reported?.phase === 'pending'
  const result = reported?.result
  return (
    <div className='flex flex-wrap items-center gap-2'>
      <Button
        type='button'
        size='sm'
        variant='outline'
        disabled={props.disabled || !target.draft || pending}
        onClick={() => void runProbe()}
      >
        {pending && <Spinner aria-hidden='true' />}
        {t('Test connection')}
      </Button>
      <div role='status' className='text-muted-foreground text-xs'>
        {reported?.phase === 'failed' && t('Probe failed')}
        {result && (
          <>
            <Badge variant={result.ok ? 'secondary' : 'outline'}>
              {result.ok ? t('Available') : t('Probe failed')}
            </Badge>
            {result.error_code && ` · ${result.error_code}`}
            {result.http_status ? ` (${result.http_status})` : ''}
            {result.probe_method === 'models' && ` · ${t('Model list')}`}
            {result.probe_method === 'sample' && ` · ${t('Sample request')}`}
            {result.latency_ms !== undefined &&
              ` · ${t('{{ms}} ms', { ms: formatNumber(result.latency_ms, locale) })}`}
            {result.retryable && ` · ${t('Retryable')}`}
            {result.probe_method &&
              ` · ${t('API key')}: ${result.token_applied ? t('Yes') : t('No')}`}
            {result.error_code === 'stored_key_destination_changed' &&
              ` · ${t('Re-enter the API key for this address')}`}
          </>
        )}
      </div>
    </div>
  )
}
