import { useTranslation } from 'react-i18next'

import { StatusBadge } from '@/components/status-badge'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import type { ModerationKeyStatus } from '@/features/task-plugins/types'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'

import type {
  ModerationAuditMode,
  ModerationRiskHashTarget,
  ModerationStatus,
} from '../moderation-audit-api'
import {
  ModerationKeyLoadBreakdown,
  ModerationObservationMeter,
} from './moderation-audit-load'
import { PromptGuardRuntimeOverview } from './PromptGuardRuntimeOverview'

function useModerationResultNames(): Record<string, string> {
  const { t } = useTranslation()
  return {
    not_checked: t('Not checked'),
    ok: t('Available'),
    http_error: t('HTTP error'),
    timeout: t('Timeout'),
    transport_error: t('Connection error'),
    invalid_response: t('Invalid response'),
    configuration_error: t('Invalid parameters'),
    no_usable_key: t('No usable audit key'),
    audit_failed: t('Failed'),
    invalid_key: t('Unauthorized'),
    bulkhead_full: t('Concurrency limit reached'),
  }
}

export function ModerationKeyStatuses(props: {
  keys: ModerationKeyStatus[] | null | undefined
  showTraffic?: boolean
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const resultNames = useModerationResultNames()
  const time = new Intl.DateTimeFormat(locale, {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
  const now = Date.now()
  const duration = (ms: number) =>
    t('{{ms}} ms', { ms: formatNumber(ms, locale) })
  return (props.keys ?? []).map((key) => {
    const retryAt = key.retry_at ? Date.parse(key.retry_at) : 0
    const cooling = retryAt > now
    const result = resultNames[key.result] ?? key.result
    const checkedAt = key.checked_at ? Date.parse(key.checked_at) : Number.NaN
    return (
      <div key={key.slot} className='space-y-1'>
        <Badge
          variant={key.result === 'ok' ? 'secondary' : 'outline'}
          title={
            Number.isFinite(checkedAt)
              ? `${t('Last checked')}: ${time.format(checkedAt)}`
              : undefined
          }
        >
          {t('Key')} {formatNumber(key.slot, locale)}:{' '}
          {cooling ? t('Cooling down') : result}
          {key.status_code ? ` (${key.status_code})` : ''}
          {cooling && ` · ${result}`}
          {key.latency_ms !== undefined && ` · ${duration(key.latency_ms)}`}
          {props.showTraffic && key.calls !== undefined && (
            <>
              {' · '}
              {t('Calls')}: {formatNumber(key.calls, locale)}
              {' · '}
              {t('Active')}: {formatNumber(key.active ?? 0, locale)}
              {' · '}
              {t('Success')}: {formatNumber(key.success ?? 0, locale)}
              {' · '}
              {t('Failed')}: {formatNumber(key.errors ?? 0, locale)}
            </>
          )}
          {props.showTraffic &&
            key.avg_latency_ms !== undefined &&
            ` · ${t('Average latency')}: ${duration(key.avg_latency_ms)}`}
        </Badge>
        {key.failure_count !== undefined && (
          <p className='text-muted-foreground text-xs tabular-nums'>
            {t('Consecutive key failures')}:{' '}
            {formatNumber(key.failure_count, locale)}
          </p>
        )}
        {cooling && (
          <p className='text-muted-foreground text-xs'>
            {t('Cooling down until')}: {time.format(retryAt)}
          </p>
        )}
        {props.showTraffic && key.traffic && (
          <ModerationKeyLoadBreakdown traffic={key.traffic} />
        )}
      </div>
    )
  })
}

export function ModerationAuditHealth(props: {
  status: ModerationStatus
  runtimeRevisionPending: boolean
  onClearHashes: (target: ModerationRiskHashTarget) => void
  managingHashes: boolean
  onProbeGuard: (instanceId: string, endpoint: string) => void
  probingGuard: boolean
  onProbeKeys: (instanceId: string, engine: string) => void
  probingKeysFor: string | undefined
  onTestSample: (instanceId: string, engine: string) => void
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const time = new Intl.DateTimeFormat(locale, {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
  const resultNames = useModerationResultNames()
  const queueNames: Record<string, string> = {
    observations: t('Background audits'),
    prompt_guard: t('Prompt Guard audits'),
    records: t('Audit records'),
    notifications: t('Email notifications'),
  }
  const guardModes: Record<string, string> = {
    off: t('Off'),
    async_audit: t('Observe in the background'),
    blocking: t('Enforce synchronously'),
  }
  const auditModes: Record<ModerationAuditMode, string> = {
    enforce: t('Enforce synchronously'),
    observe: t('Observe in the background'),
    off: t('Off'),
    unavailable: t('Unavailable'),
  }
  const sync = props.status.synchronous
  const failures = props.status.failures
  const lastFailure = failures?.last
  const guardRuntime = props.status.prompt_guard_runtime
  const cleanupDate = props.status.last_cleanup_at
  const cleanupTime = cleanupDate ? Date.parse(cleanupDate) : Number.NaN
  const savedHashes = props.status.flagged_hash_count
  const duration = (ms: number) =>
    t('{{ms}} ms', { ms: formatNumber(ms, locale) })
  return (
    <section
      className='space-y-3 rounded-md border p-4'
      aria-label={t('Audit service status')}
    >
      <h2 className='text-sm font-semibold'>
        {t('Audit service status')} · {props.status.node || '—'}
        {props.status.version && ` · ${props.status.version}`}
      </h2>
      {props.status.config_read_failed && (
        <p role='status' className='text-muted-foreground text-sm'>
          {t('Configuration status is unavailable.')}
        </p>
      )}
      {props.status.config_load_error && (
        <p role='status' className='text-muted-foreground text-sm break-words'>
          {t('Configuration load error')}: {props.status.config_load_error}
        </p>
      )}
      {props.runtimeRevisionPending && (
        <p role='status' className='text-muted-foreground text-sm'>
          {t('Configuration not synchronized')}
        </p>
      )}
      {!props.runtimeRevisionPending &&
        Boolean(props.status.expected_config_version) && (
          <p role='status' className='text-muted-foreground text-sm'>
            {t('Active configuration: {{active}} / expected {{expected}}', {
              active: props.status.active_config_version
                ? formatNumber(props.status.active_config_version, locale)
                : '—',
              expected: formatNumber(
                props.status.expected_config_version ?? 0,
                locale
              ),
            })}
            {props.status.active_config_version !==
              props.status.expected_config_version &&
              ` · ${t('Configuration not synchronized')}`}
            {props.status.config_loaded_at
              ? ` · ${time.format(props.status.config_loaded_at * 1000)}`
              : ''}
          </p>
        )}
      {sync && (
        <div className='text-sm'>
          <div className='font-medium'>{t('Synchronous audits')}</div>
          <div className='text-muted-foreground'>
            {t('Active')}: {formatNumber(sync.active, locale)} · {t('Checked')}:{' '}
            {formatNumber(sync.checked, locale)} · {t('Allowed')}:{' '}
            {formatNumber(sync.allowed, locale)} · {t('Blocked')}:{' '}
            {formatNumber(sync.blocked, locale)} · {t('Failed')}:{' '}
            {formatNumber(sync.errors, locale)} · {t('Average latency')}:{' '}
            {sync.checked > 0 ? duration(sync.avg_latency_ms) : '—'}
          </div>
        </div>
      )}
      {failures && lastFailure && (
        <div className='text-sm'>
          <div className='font-medium'>
            {t('Audit failures')}: {formatNumber(failures.total, locale)}
          </div>
          <div className='text-muted-foreground break-words'>
            {t('Last error')}:{' '}
            {resultNames[lastFailure.class] ?? lastFailure.class}
            {lastFailure.http_status ? ` (${lastFailure.http_status})` : ''}
            {' · '}
            {lastFailure.engine} · {lastFailure.stage} ·{' '}
            {lastFailure.instance_id} · {time.format(lastFailure.at)}
          </div>
        </div>
      )}
      {Number.isFinite(cleanupTime) && (
        <div className='text-muted-foreground text-sm'>
          <p>
            {t('Last audit cleanup')}:{' '}
            <time dateTime={cleanupDate}>{time.format(cleanupTime)}</time>
          </p>
          <p>
            {t('Deleted hits: {{hits}} · Deleted non-hits: {{nonHits}}', {
              hits: formatNumber(
                props.status.last_cleanup_deleted_hit ?? 0,
                locale
              ),
              nonHits: formatNumber(
                props.status.last_cleanup_deleted_non_hit ?? 0,
                locale
              ),
            })}
          </p>
        </div>
      )}
      {props.status.can_manage_all_hashes && (
        <div className='flex flex-wrap items-center gap-x-3 gap-y-1 text-sm'>
          <p className='text-muted-foreground'>
            {savedHashes === undefined
              ? t('Risk hash count is unavailable')
              : t('Saved risk hashes: {{total}}', {
                  total: formatNumber(savedHashes, locale),
                })}
          </p>
          <Button
            type='button'
            variant='outline'
            size='sm'
            disabled={props.managingHashes}
            onClick={() => props.onClearHashes({ fingerprint: '' })}
          >
            {t('Remove by fingerprint')}
          </Button>
          <Button
            type='button'
            variant='outline'
            size='sm'
            disabled={props.managingHashes || !savedHashes}
            onClick={() => props.onClearHashes({ all: true })}
          >
            {t('Clear all risk hashes')}
          </Button>
        </div>
      )}
      {guardRuntime && guardRuntime.status !== 'off' && (
        <PromptGuardRuntimeOverview runtime={guardRuntime} />
      )}
      <div className='grid gap-3 sm:grid-cols-3'>
        {Object.entries(props.status.queues)
          .filter(
            ([name]) =>
              name !== 'prompt_guard' ||
              guardRuntime?.worker_total === undefined
          )
          .map(([name, queue]) => (
            <div key={name} className='text-sm'>
              <div className='font-medium'>{queueNames[name] ?? name}</div>
              <div className='text-muted-foreground'>
                {t('Active')}: {formatNumber(queue.active, locale)} ·{' '}
                {t('Queued')}: {formatNumber(queue.pending, locale)} ·{' '}
                {t('Dropped')}: {formatNumber(queue.dropped, locale)}
              </div>
              {queue.processed !== undefined && (
                <div className='text-muted-foreground'>
                  {t('Enqueued')}: {formatNumber(queue.enqueued ?? 0, locale)} ·{' '}
                  {t('Processed')}: {formatNumber(queue.processed, locale)} ·{' '}
                  {t('Failed')}: {formatNumber(queue.errors ?? 0, locale)}
                </div>
              )}
            </div>
          ))}
      </div>
      <div className='space-y-2'>
        {props.status.instances.map((item) => (
          <div
            key={item.instance_id}
            className='flex flex-wrap items-center gap-2 text-sm'
          >
            <span className='font-medium'>
              {item.name} · {item.engine}
            </span>
            {!props.runtimeRevisionPending && item.effective_audit_mode && (
              <>
                <StatusBadge
                  label={`${t('Audit mode')}: ${auditModes[item.effective_audit_mode]}`}
                  variant={
                    item.effective_audit_mode === 'unavailable'
                      ? 'warning'
                      : 'neutral'
                  }
                  copyable={false}
                />
                {item.audit_mode &&
                  item.audit_mode !== item.effective_audit_mode && (
                    <span className='text-muted-foreground'>
                      {t('Configured')}: {auditModes[item.audit_mode]}
                    </span>
                  )}
              </>
            )}
            {item.available_key_count !== undefined && (
              <span className='text-muted-foreground'>
                {t('Available audit keys')}:{' '}
                {formatNumber(item.available_key_count, locale)}
              </span>
            )}
            {item.automatic_suspension && (
              <Badge variant='outline'>
                {t('Auto Ban')}:{' '}
                {item.automatic_suspension.enabled ? t('Enabled') : t('Off')}
                {' · '}
                {t('Threshold')}:{' '}
                {formatNumber(item.automatic_suspension.threshold, locale)}
              </Badge>
            )}
            {props.status.can_probe_keys &&
              item.keys?.some((key) => !key.anonymous) && (
                <Button
                  type='button'
                  variant='ghost'
                  size='sm'
                  disabled={props.probingKeysFor !== undefined}
                  aria-busy={props.probingKeysFor === item.instance_id}
                  aria-label={`${t('Test audit keys')}: ${item.name}`}
                  onClick={() =>
                    props.onProbeKeys(item.instance_id, item.engine)
                  }
                >
                  {props.probingKeysFor === item.instance_id && (
                    <Spinner aria-hidden='true' />
                  )}
                  {t('Test audit keys')}
                </Button>
              )}
            {props.status.can_probe_sample &&
              item.keys?.some((key) => !key.anonymous) && (
                <Button
                  type='button'
                  variant='ghost'
                  size='sm'
                  disabled={props.probingKeysFor !== undefined}
                  aria-label={`${t('Test saved audit settings')}: ${item.name}`}
                  onClick={() =>
                    props.onTestSample(item.instance_id, item.engine)
                  }
                >
                  {t('Test saved audit settings')}
                </Button>
              )}
            {item.prompt_guard_mode && item.prompt_guard_mode !== 'off' && (
              <Badge variant='outline'>
                Prompt Guard: {guardModes[item.prompt_guard_mode]}
              </Badge>
            )}
            <ModerationKeyStatuses keys={item.keys} showTraffic />
            {item.observation && (
              <ModerationObservationMeter
                name={item.name}
                status={item.observation}
              />
            )}
            {(item.prompt_guard ?? []).map((endpoint) => (
              <div key={endpoint.name} className='flex items-center gap-1'>
                <Badge
                  variant={endpoint.status === 'ok' ? 'secondary' : 'outline'}
                  title={
                    endpoint.checked_at
                      ? `${t('Last checked')}: ${time.format(Date.parse(endpoint.checked_at))}`
                      : undefined
                  }
                >
                  {endpoint.name}:{' '}
                  {resultNames[endpoint.status] ?? endpoint.status}
                  {!endpoint.enabled ? ` · ${t('Disabled')}` : ''}
                  {endpoint.http_status ? ` (${endpoint.http_status})` : ''}
                  {endpoint.error_code ? ` · ${endpoint.error_code}` : ''}
                  {endpoint.probe_method === 'models' &&
                    ` · ${t('Model list')}`}
                  {endpoint.probe_method === 'sample' &&
                    ` · ${t('Sample request')}`}
                  {endpoint.latency_ms !== undefined
                    ? ` · ${duration(endpoint.latency_ms)}`
                    : ''}
                </Badge>
                <Button
                  type='button'
                  variant='ghost'
                  size='sm'
                  disabled={props.probingGuard}
                  aria-label={`${t('Test')} ${endpoint.name}`}
                  onClick={() =>
                    props.onProbeGuard(item.instance_id, endpoint.name)
                  }
                >
                  {t('Test')}
                </Button>
              </div>
            ))}
            {props.status.can_manage_hashes && (
              <Button
                variant='ghost'
                size='sm'
                disabled={props.managingHashes}
                aria-label={`${t('Clear risk hashes')}: ${item.name}`}
                onClick={() =>
                  props.onClearHashes({
                    instanceId: item.instance_id,
                    name: item.name,
                  })
                }
              >
                {t('Clear risk hashes')}
              </Button>
            )}
          </div>
        ))}
      </div>
    </section>
  )
}
