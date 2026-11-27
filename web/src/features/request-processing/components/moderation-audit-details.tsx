import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'

import { CopyButton } from '@/components/copy-button'
import { StaticDataTable } from '@/components/data-table'
import { Dialog } from '@/components/dialog'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'
import { getServerErrorMessage } from '@/lib/server-error-message'
import { useAuthStore } from '@/stores/auth-store'

import {
  getModerationAudit,
  type ModerationAuditReference,
  type ModerationAuditRow,
} from '../moderation-audit-api'
import { PromptGuardInputDisclosure } from './prompt-guard-input-disclosure'
import { PromptGuardFindings } from './PromptGuardFindings'

function scoreValues(source?: string): Record<string, number> {
  if (!source) return {}
  try {
    return JSON.parse(source) as Record<string, number>
  } catch {
    return {}
  }
}

export function ModerationAuditDetails(
  props: (
    | { item: ModerationAuditRow }
    | { target: ModerationAuditReference }
  ) & {
    onClose: () => void
  }
) {
  const { t } = useTranslation()
  const reference = 'item' in props ? props.item : props.target
  return (
    <Dialog
      open
      title={t('Content audit details')}
      description={reference.request_id}
      contentClassName='max-h-[85vh] sm:max-w-2xl'
      bodyClassName='space-y-4'
      onOpenChange={(open) => {
        if (!open) props.onClose()
      }}
    >
      {'item' in props ? (
        <ModerationAuditDetailBody item={props.item} />
      ) : (
        <ModerationAuditDetailLookup target={props.target} />
      )}
    </Dialog>
  )
}

function ModerationAuditDetailLookup(props: {
  target: ModerationAuditReference
}) {
  const { t } = useTranslation()
  const actorId = useAuthStore((state) => state.auth.user?.id)
  const detail = useQuery({
    queryKey: ['content-moderation-audit-detail', actorId, props.target],
    queryFn: ({ signal }) => getModerationAudit(props.target, signal),
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
    meta: { errorToast: false },
  })
  if (detail.isPending) return <LoadingState />
  if (detail.isError) {
    return (
      <ErrorState
        title={t('Failed to load audit records')}
        description={getServerErrorMessage(detail.error)}
        onRetry={() => void detail.refetch()}
      />
    )
  }
  return <ModerationAuditDetailBody item={detail.data} />
}

function ModerationAuditDetailBody(props: { item: ModerationAuditRow }) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const scores = scoreValues(props.item.scores)
  const thresholds = scoreValues(props.item.thresholds)
  const categories = [
    ...new Set([...Object.keys(scores), ...Object.keys(thresholds)]),
  ]
  const guardFindings =
    props.item.engine === 'prompt_guard'
      ? props.item.issue_summaries
      : undefined
  const labels: Record<string, string> = {
    queued: t('Queued'),
    accepted: t('Accepted by mail service'),
    failed: t('Failed'),
    not_sent: t('Not sent'),
    enforce: t('Enforce synchronously'),
    observe: t('Observe in the background'),
    only_record: t('Log only'),
    post_upstream: t('Upstream'),
  }
  const time = new Intl.DateTimeFormat(locale, {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
  const scoreNumber = new Intl.NumberFormat(locale, {
    maximumFractionDigits: 6,
  })
  const guardRisk: Record<string, string> = {
    low: t('Low'),
    medium: t('Medium'),
    high: t('High'),
    critical: t('Critical'),
  }
  const guardActions = { allow: t('Allow'), warn: t('Warn'), block: t('Block') }
  const guardTransports = { http: 'HTTP', websocket: 'WebSocket' }
  const number = (value: number | undefined) =>
    value === undefined ? undefined : formatNumber(value, locale)
  const guardMetadata = [
    { label: t('Request format'), value: props.item.guard_protocol },
    {
      label: t('Request transport'),
      value:
        props.item.guard_transport &&
        guardTransports[props.item.guard_transport],
    },
    { label: t('Provider'), value: props.item.guard_provider },
    { label: t('Username'), value: props.item.guard_username },
    { label: t('Email'), value: props.item.guard_user_email },
    {
      label: t('Prompt characters'),
      value: number(props.item.guard_prompt_length),
    },
    {
      label: t('Audit text segments'),
      value: number(props.item.guard_message_count),
    },
    { label: t('Task ID'), value: number(props.item.guard_job_id) },
    { label: t('Scanner backend'), value: props.item.guard_scanner },
    { label: t('Guard policy'), value: props.item.guard_policy },
    {
      label: t('Scanner verdict'),
      value: props.item.guard_action && guardActions[props.item.guard_action],
    },
  ].filter((field) => field.value)
  const duration = (ms: number | undefined) =>
    ms === undefined
      ? undefined
      : t('{{ms}} ms', { ms: formatNumber(ms, locale) })
  const accountStatuses = { enabled: t('Enabled'), disabled: t('Disabled') }
  return (
    <>
      <dl className='grid gap-3 text-sm sm:grid-cols-2'>
        {[
          { label: t('Instance ID'), value: props.item.instance_id },
          {
            label: t('Audit mode'),
            value: labels[props.item.mode] ?? props.item.mode,
          },
          {
            label: t('Engine'),
            value: [props.item.engine, props.item.engine_model]
              .filter(Boolean)
              .join(' / '),
          },
          {
            label: t('Actual audit model'),
            value: props.item.actual_engine_model,
          },
          ...(props.item.user_email
            ? [{ label: t('Email'), value: props.item.user_email }]
            : []),
          ...(props.item.user_status
            ? [
                {
                  label: t('Current account status'),
                  value: accountStatuses[props.item.user_status],
                },
              ]
            : []),
          ...(props.item.rules_version
            ? [
                {
                  label: t('Audit rules version'),
                  value: props.item.rules_version,
                },
              ]
            : []),
          ...(props.item.skipped_images !== undefined
            ? [
                {
                  label: t('Image samples skipped'),
                  value: number(props.item.skipped_images),
                },
              ]
            : []),
          { label: t('Group'), value: props.item.group_name },
          { label: t('Endpoint'), value: props.item.endpoint },
          ...(props.item.provider
            ? [{ label: t('Provider'), value: props.item.provider }]
            : []),
          {
            label: t('Token ID'),
            value:
              props.item.api_key_id === undefined
                ? undefined
                : [
                    formatNumber(props.item.api_key_id, locale),
                    props.item.api_key_name,
                  ]
                    .filter(Boolean)
                    .join(' · '),
          },
          { label: t('Matched keyword'), value: props.item.matched_keyword },
          {
            label: t('Audit API latency'),
            value: duration(props.item.upstream_latency_ms),
          },
          {
            label: t('Queue delay'),
            value: duration(props.item.queue_delay_ms),
          },
          ...(props.item.upstream_status
            ? [
                {
                  label: t('Upstream HTTP status'),
                  value: String(props.item.upstream_status),
                },
              ]
            : []),
          ...(props.item.engine === 'prompt_guard'
            ? [
                ...guardMetadata,
                {
                  label: t('Prompt fingerprint'),
                  value: props.item.prompt_hash,
                },
                {
                  label: t('Risk level'),
                  value: guardRisk[props.item.guard_risk_level ?? ''],
                },
                {
                  label: t('Prompt Guard node'),
                  value: props.item.guard_endpoint,
                },
                {
                  label: t('Planned chunks'),
                  value: number(props.item.guard_chunk_count),
                },
                {
                  label: t('Configuration version'),
                  value: number(props.item.guard_config_version),
                },
              ]
            : []),
          { label: t('Primary match'), value: props.item.category },
          ...(props.item.matched_categories?.length
            ? [
                {
                  label: t('Matched categories'),
                  value: props.item.matched_categories.join(', '),
                },
              ]
            : []),
          ...(props.item.highest_score !== undefined
            ? [
                {
                  label: t('Highest score'),
                  value: [
                    props.item.highest_category,
                    scoreNumber.format(props.item.highest_score),
                  ]
                    .filter(Boolean)
                    .join(' · '),
                },
              ]
            : []),
          ...(props.item.violation_count !== undefined
            ? [
                {
                  label: t('Violations in window'),
                  value: number(props.item.violation_count),
                },
              ]
            : []),
          {
            label: t('Hit email'),
            value: labels[props.item.hit_email ?? ''],
          },
          {
            label: t('Suspension email'),
            value: labels[props.item.ban_email ?? ''],
          },
          {
            label: t('Expires At'),
            value: time.format(props.item.expires_at * 1000),
          },
          {
            label: t('Error'),
            value:
              props.item.failure_class === 'no_auditable_text'
                ? t('TypeSafe requires text to audit')
                : props.item.failure_class,
          },
        ].map((item) => (
          <div key={item.label}>
            <dt className='text-muted-foreground'>{item.label}</dt>
            <dd className='break-all'>{item.value || '—'}</dd>
          </div>
        ))}
      </dl>
      {props.item.risk_fingerprint && (
        <div className='space-y-1 text-sm'>
          <h3 className='text-muted-foreground'>{t('Risk fingerprint')}</h3>
          <div className='flex items-center gap-2'>
            <code className='min-w-0 break-all'>
              {props.item.risk_fingerprint}
            </code>
            <CopyButton
              value={props.item.risk_fingerprint}
              aria-label={t('Copy risk fingerprint')}
            />
          </div>
        </div>
      )}
      {props.item.coverage_incomplete && (
        <p className='text-muted-foreground text-sm'>
          {t('Incomplete audit coverage')}
        </p>
      )}
      {guardFindings && <PromptGuardFindings items={guardFindings} />}
      {!guardFindings && categories.length > 0 && (
        <StaticDataTable
          tableProps={{ 'aria-label': t('Category scores and thresholds') }}
          data={categories}
          getRowKey={(category) => category}
          columns={[
            {
              id: 'category',
              header: t('Category'),
              cell: (category) => category,
            },
            {
              id: 'score',
              header: t('Score'),
              cell: (category) =>
                scores[category] === undefined
                  ? '—'
                  : scoreNumber.format(scores[category]),
            },
            {
              id: 'threshold',
              header: t('Threshold'),
              cell: (category) =>
                thresholds[category] === undefined
                  ? '—'
                  : scoreNumber.format(thresholds[category]),
            },
          ]}
        />
      )}
      <div className='space-y-2'>
        <h3 className='text-sm font-medium'>
          {props.item.decision === 'cyber_policy'
            ? t('Redacted upstream message')
            : t('Redacted input excerpt')}
        </h3>
        <p className='bg-muted rounded-md p-3 text-sm break-words whitespace-pre-wrap'>
          {props.item.input_excerpt || t('No excerpt was stored.')}
        </p>
      </div>
      {props.item.decision === 'cyber_policy' &&
        props.item.upstream_evidence && (
          <div className='space-y-2'>
            <h3 className='text-sm font-medium'>{t('Upstream response')}</h3>
            <pre className='bg-muted rounded-md p-3 text-sm break-words whitespace-pre-wrap'>
              {props.item.upstream_evidence}
            </pre>
          </div>
        )}
      {props.item.engine === 'prompt_guard' && props.item.has_full_prompt && (
        <PromptGuardInputDisclosure key={props.item.id} id={props.item.id} />
      )}
    </>
  )
}
