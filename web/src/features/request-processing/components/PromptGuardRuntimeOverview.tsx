import { useTranslation } from 'react-i18next'

import { Badge } from '@/components/ui/badge'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'

import type {
  PromptGuardJobState,
  PromptGuardRuntimeStatus,
} from '../moderation-audit-api'
import { usePromptGuardJobLabels } from '../moderation-audit-labels'

export function PromptGuardRuntimeOverview(props: {
  runtime: PromptGuardRuntimeStatus
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const time = new Intl.DateTimeFormat(locale, {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
  const jobLabels = usePromptGuardJobLabels()
  const runtime = props.runtime
  const activeVersion = runtime.active_config_version ?? 0
  const modes = {
    off: t('Off'),
    async_audit: t('Observe in the background'),
    blocking: t('Enforce synchronously'),
    mixed: t('Mixed modes'),
  }
  const format = (value: number | undefined) =>
    value === undefined ? '—' : formatNumber(value, locale)
  const metrics = runtime.guard_metrics
  const formatLatency = (value: number) => {
    if (!metrics?.latency_count) return '—'
    return t('{{ms}} ms', { ms: format(value) })
  }

  return (
    <section
      className='space-y-1 text-sm'
      aria-label={t('Prompt Guard audits')}
    >
      <div className='flex flex-wrap items-center gap-2 font-medium'>
        {t('Prompt Guard audits')}
        <Badge variant='outline'>
          {runtime.status === 'running' ? t('Running') : t('Degraded')}
        </Badge>
      </div>
      {runtime.health_reason && (
        <p className='text-muted-foreground break-words'>
          {t('Reason')}: {runtime.health_reason}
        </p>
      )}
      {runtime.effective_mode && (
        <p className='text-muted-foreground'>
          {t('Effective mode')}: {modes[runtime.effective_mode]}
        </p>
      )}
      {activeVersion > 0 ? (
        <p className='text-muted-foreground tabular-nums'>
          {t('Configuration version')}: {format(activeVersion)}
        </p>
      ) : null}
      {runtime.database && (
        <p className='text-muted-foreground'>
          {t('Database')}:{' '}
          {runtime.database === 'ok' ? t('Available') : t('Unavailable')}
        </p>
      )}
      {runtime.redis !== 'not_required' && (
        <p className='text-muted-foreground'>
          Redis: {runtime.redis === 'ok' ? t('Available') : t('Unavailable')}
          {runtime.heartbeat_at
            ? ` · ${t('Worker heartbeat')}: ${time.format(runtime.heartbeat_at * 1000)}`
            : null}
        </p>
      )}
      {(runtime.worker_total !== undefined ||
        runtime.outstanding !== undefined) && (
        <p className='text-muted-foreground tabular-nums'>
          {runtime.worker_total !== undefined && (
            <>
              {t('Worker slots')}: {format(runtime.worker_active)} /{' '}
              {format(runtime.worker_total)} ·{' '}
            </>
          )}
          {t('Outstanding jobs')}: {format(runtime.outstanding)}
          {runtime.queue_capacity !== undefined && (
            <>
              {' '}
              · {t('Queue capacity')}: {format(runtime.queue_capacity)}
            </>
          )}
        </p>
      )}
      {runtime.jobs && (
        <p className='text-muted-foreground'>
          {Object.entries(runtime.jobs)
            .map(
              ([state, count]) =>
                `${jobLabels[state as PromptGuardJobState] ?? state}: ${format(count)}`
            )
            .join(' · ')}
        </p>
      )}
      {runtime.processed_total !== undefined && (
        <p className='text-muted-foreground'>
          {t('Jobs on this node')} · {t('Enqueued')}:{' '}
          {format(runtime.enqueued_total)} · {t('Dropped')}:{' '}
          {format(runtime.dropped_total)} · {t('Processed')}:{' '}
          {format(runtime.processed_total)} · {t('Failed attempts')}:{' '}
          {format(runtime.failed_total)}
        </p>
      )}
      {runtime.processed_total !== undefined && (
        <p className='text-muted-foreground'>
          {t('Last processed')}:{' '}
          {runtime.last_processed_at
            ? time.format(runtime.last_processed_at * 1000)
            : t('Never')}
        </p>
      )}
      {runtime.last_error_code && (
        <p className='text-muted-foreground break-words'>
          {t('Last error')}: {runtime.last_error_code}
          {runtime.last_error_kind ? ` · ${runtime.last_error_kind}` : ''}
          {runtime.last_error_http_status
            ? ` (${runtime.last_error_http_status})`
            : ''}
          {runtime.last_error_at
            ? ` · ${time.format(runtime.last_error_at * 1000)}`
            : ''}
        </p>
      )}
      <p className='text-muted-foreground'>
        {t('Synchronous audits')} · {t('Active')}: {format(runtime.active)} ·{' '}
        {t('Average latency')}:{' '}
        {t('{{ms}} ms', { ms: format(runtime.avg_latency_ms) })}
      </p>
      <p className='text-muted-foreground tabular-nums'>
        {metrics && `${t('Total')}: ${format(metrics.total)} · `}
        {t('Allowed')}: {format(metrics?.allowed ?? runtime.allowed)} ·{' '}
        {t('Flagged')}: {format(metrics?.flagged ?? runtime.flagged)} ·{' '}
        {t('Blocked')}: {format(metrics?.blocked ?? runtime.blocked)} ·{' '}
        {t('Unavailable')}:{' '}
        {format(metrics?.unavailable ?? runtime.unavailable)} ·{' '}
        {t('Invalid response')}: {format(metrics?.invalid ?? runtime.invalid)} ·{' '}
        {t('Timeout')}: {format(metrics?.timeouts ?? runtime.timeouts)} ·{' '}
        {t('Failovers')}: {format(metrics?.failovers ?? runtime.failovers)} ·{' '}
        {t('Concurrency limit reached')}:{' '}
        {format(metrics?.bulkhead_full ?? runtime.bulkhead)}
        {metrics &&
          ` · ${t('Audit record write failures')}: ${format(metrics.record_failed)}`}
      </p>
      {metrics && (
        <p className='text-muted-foreground tabular-nums'>
          {t('Average latency')}: {formatLatency(metrics.latency_avg_ms)} · P50:{' '}
          {formatLatency(metrics.latency_p50_ms)} · P95:{' '}
          {formatLatency(metrics.latency_p95_ms)} · P99:{' '}
          {formatLatency(metrics.latency_p99_ms)} · {t('Max')}:{' '}
          {formatLatency(metrics.latency_max_ms)}
        </p>
      )}
    </section>
  )
}
