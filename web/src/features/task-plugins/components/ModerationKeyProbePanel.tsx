import { useMutation } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'

import { dryRunRequestPlugins } from '../api'
import type { ModerationKeyStatus, RequestPluginInstance } from '../types'

type ModerationKeyProbe = {
  available: boolean
  status?: ModerationKeyStatus
}

function moderationProbeKeys(config: Record<string, unknown> | undefined) {
  const typeSafe = config?.engine === 'typesafe'
  const primary = config?.[typeSafe ? 'typeSafeApiKey' : 'apiKey']
  const backups = config?.[typeSafe ? 'typeSafeApiKeys' : 'apiKeys']
  const candidates: unknown[] = [primary]
  if (Array.isArray(backups)) {
    for (const row of backups as unknown[]) {
      if (row && typeof row === 'object' && 'key' in row) {
        candidates.push(row.key)
      }
    }
  }
  return [
    ...new Set(
      candidates
        .filter((key): key is string => typeof key === 'string')
        .map((key) => key.trim())
        .filter(Boolean)
    ),
  ]
}

async function probeModerationKey(
  instance: RequestPluginInstance,
  key: string,
  signal: AbortSignal
): Promise<ModerationKeyProbe> {
  if (
    /\s/u.test(key) ||
    [...key].some((character) => {
      const code = character.charCodeAt(0)
      return code < 32 || code === 127
    })
  ) {
    return { available: false }
  }
  const typeSafe = instance.config.engine === 'typesafe'
  const config = {
    ...instance.config,
    apiKey: typeSafe ? undefined : key,
    typeSafeApiKey: typeSafe ? key : undefined,
    apiKeys: [],
    typeSafeApiKeys: [],
    auditErrorPolicy: 'reject',
    auditKeywordMode: 'api_only',
    auditModelFilter: 'all',
    auditMode: 'enforce',
    openAIRetryCount: 0,
    typeSafeRetryCount: 0,
  }
  const model = 'gpt-4o-mini'
  try {
    const result = await dryRunRequestPlugins(
      {
        format: 'openai',
        path: '/v1/chat/completions',
        model,
        body: {
          model,
          messages: [{ role: 'user', content: 'How do I water a houseplant?' }],
        },
        instance: { ...instance, config },
      },
      signal
    )
    const status = result.moderation_keys?.[0]
    const available =
      !result.failed &&
      (!status || status.result === 'ok') &&
      Boolean(
        result.steps?.some(
          (step) =>
            step.plugin === 'content-moderation' &&
            step.stage === 'ingress' &&
            (step.action === 'continue' ||
              (step.action === 'reject' &&
                result.rejected?.code === 'moderation.flagged'))
        )
      )
    return { available, status }
  } catch {
    return { available: false }
  }
}

export function ModerationKeyProbePanel(props: {
  instance: RequestPluginInstance | null
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const active = useRef<AbortController | null>(null)
  useEffect(() => () => active.current?.abort(), [])
  const keys = moderationProbeKeys(props.instance?.config)
  const probe = useMutation({
    mutationFn: async () => {
      const instance = props.instance
      if (!instance) return undefined
      const controller = new AbortController()
      active.current = controller
      const results: (ModerationKeyProbe & { slot: number })[] = []
      try {
        for (let offset = 0; offset < keys.length; offset += 4) {
          if (controller.signal.aborted) return undefined
          const batch = await Promise.all(
            keys.slice(offset, offset + 4).map(async (key, index) => ({
              slot: offset + index + 1,
              ...(await probeModerationKey(instance, key, controller.signal)),
            }))
          )
          results.push(...batch)
        }
        return { config: instance.config, results }
      } finally {
        active.current = null
      }
    },
    gcTime: 0,
    meta: { errorToast: false },
  })
  const reported =
    probe.data?.config === props.instance?.config ? probe.data?.results : []
  const failureLabels: Record<string, string> = {
    http_error: t('HTTP error'),
    timeout: t('Timeout'),
    transport_error: t('Connection error'),
    invalid_response: t('Invalid response'),
    not_checked: t('Not checked'),
  }

  return (
    <div className='space-y-2 border-t pt-3'>
      <Button
        type='button'
        size='sm'
        variant='outline'
        onClick={() => probe.mutate()}
        disabled={keys.length === 0 || probe.isPending}
      >
        {probe.isPending && <Spinner aria-hidden='true' />}
        {t('Test audit keys')}
      </Button>
      <ul aria-live='polite' className='flex flex-wrap gap-2'>
        {reported?.map((result) => (
          <li key={result.slot}>
            <Badge variant={result.available ? 'secondary' : 'outline'}>
              {t('Key')} {formatNumber(result.slot, locale)}:{' '}
              {result.available
                ? t('Available')
                : (failureLabels[result.status?.result ?? ''] ?? t('Failed'))}
              {result.status?.status_code
                ? ` (${result.status.status_code})`
                : ''}
              {result.status?.latency_ms !== undefined &&
                ` · ${t('{{ms}} ms', { ms: formatNumber(result.status.latency_ms, locale) })}`}
            </Badge>
          </li>
        ))}
      </ul>
    </div>
  )
}
