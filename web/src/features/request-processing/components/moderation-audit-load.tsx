import { useTranslation } from 'react-i18next'

import { Progress } from '@/components/ui/progress'
import type { ModerationKeyTraffic } from '@/features/task-plugins/types'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'

import type { ModerationObservationStatus } from '../moderation-audit-api'

export function ModerationObservationMeter(props: {
  name: string
  status: ModerationObservationStatus
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const count = (value: number) => formatNumber(value, locale)
  const usage =
    props.status.queue_capacity > 0
      ? Math.max(
          0,
          Math.min(
            100,
            (props.status.pending * 100) / props.status.queue_capacity
          )
        )
      : 0
  const percent = new Intl.NumberFormat(locale, {
    style: 'percent',
    maximumFractionDigits: 1,
  })
  return (
    <div className='text-muted-foreground basis-full space-y-1 tabular-nums'>
      <p>
        {t('Worker slots')}: {count(props.status.active_workers)} /{' '}
        {count(props.status.worker_limit)}
        {' · '}
        {t('Idle workers')}: {count(props.status.idle_workers)}
        {props.status.accepting === false && ` · ${t('Off')}`}
      </p>
      <p>
        {t('Queued')}: {count(props.status.pending)} /{' '}
        {count(props.status.queue_capacity)} · {percent.format(usage / 100)}
      </p>
      <Progress
        value={usage}
        aria-label={t('Background queue usage: {{name}}', { name: props.name })}
      />
    </div>
  )
}

export function ModerationKeyLoadBreakdown(props: {
  traffic: ModerationKeyTraffic
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const count = (value: number) => formatNumber(value, locale)
  const scopes = [
    { key: 'synchronous_ingress', name: t('Synchronous ingress') },
    { key: 'background', name: t('Background audits') },
    { key: 'reply', name: t('Reply audits') },
  ] as const
  return (
    <div className='text-muted-foreground space-y-1 text-xs tabular-nums'>
      {scopes.map((scope) => {
        const load = props.traffic[scope.key]
        return (
          <p key={scope.key}>
            {scope.name} · {t('Active')}: {count(load.active)} ·{' '}
            {t('Completed attempts')}: {count(load.total)}
            {' · '}
            {t('Success')}: {count(load.success)} · {t('Failed')}:{' '}
            {count(load.errors)}
            {load.avg_latency_ms !== undefined &&
              ` · ${t('Average latency')}: ${t('{{ms}} ms', { ms: count(load.avg_latency_ms) })}`}
          </p>
        )
      })}
    </div>
  )
}
