import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import { StaticDataTable } from '@/components/data-table'
import { Dialog } from '@/components/dialog'
import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Field, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { NativeSelect, NativeSelectOption } from '@/components/ui/native-select'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'
import { useAuthStore } from '@/stores/auth-store'

import {
  listPromptGuardJobs,
  type ModerationAuditReference,
  type PromptGuardJobState,
} from '../moderation-audit-api'
import { usePromptGuardJobLabels } from '../moderation-audit-labels'

export function PromptGuardJobsDialog(props: {
  onClose: () => void
  onOpenAudit: (target: ModerationAuditReference) => void
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const time = new Intl.DateTimeFormat(locale, {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
  const actorId = useAuthStore((state) => state.auth.user?.id)
  const labels = usePromptGuardJobLabels()
  const [state, setState] = useState<PromptGuardJobState | undefined>()
  const [draft, setDraft] = useState('')
  const [requestId, setRequestId] = useState('')
  const [cursors, setCursors] = useState([0])
  const filters = {
    state,
    request_id: requestId || undefined,
    before_id: cursors.at(-1) || undefined,
  }
  const query = useQuery({
    queryKey: ['prompt-guard-jobs', actorId, filters],
    queryFn: ({ signal }) => listPromptGuardJobs(filters, signal),
    gcTime: 0,
    meta: { errorToast: false },
  })

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) props.onClose()
      }}
      title={t('Prompt Guard jobs')}
      description={t(
        'Only task metadata is shown. Prompt payloads are not available here.'
      )}
      contentClassName='max-h-[85vh] sm:max-w-4xl'
      footer={
        <>
          <Button
            variant='outline'
            disabled={query.isFetching}
            onClick={() => void query.refetch()}
          >
            {t('Refresh')}
          </Button>
          <Button
            variant='outline'
            disabled={cursors.length === 1 || query.isFetching}
            onClick={() => setCursors((current) => current.slice(0, -1))}
          >
            {t('Previous')}
          </Button>
          <Button
            variant='outline'
            disabled={!query.data?.next_before_id || query.isFetching}
            onClick={() => {
              if (query.data?.next_before_id) {
                setCursors([...cursors, query.data.next_before_id])
              }
            }}
          >
            {t('Next')}
          </Button>
        </>
      }
    >
      <form
        className='mb-4 flex flex-wrap items-end gap-3'
        onSubmit={(event) => {
          event.preventDefault()
          setRequestId(draft.trim())
          setCursors([0])
        }}
      >
        <Field>
          <FieldLabel htmlFor='prompt-guard-job-state'>
            {t('Status')}
          </FieldLabel>
          <NativeSelect
            id='prompt-guard-job-state'
            value={state ?? ''}
            onChange={(event) => {
              const value = event.target.value
              setState(value ? (value as PromptGuardJobState) : undefined)
              setCursors([0])
            }}
          >
            <NativeSelectOption value=''>{t('All')}</NativeSelectOption>
            {Object.entries(labels).map(([value, label]) => (
              <NativeSelectOption key={value} value={value}>
                {label}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Field>
        <Field className='min-w-40 flex-1'>
          <FieldLabel htmlFor='prompt-guard-job-request'>
            {t('Request ID')}
          </FieldLabel>
          <Input
            id='prompt-guard-job-request'
            maxLength={128}
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
          />
        </Field>
        <Button type='submit'>{t('Search')}</Button>
      </form>
      {query.isPending && <LoadingState />}
      {query.isError && (
        <ErrorState
          title={t('Could not load Prompt Guard jobs.')}
          onRetry={() => void query.refetch()}
        />
      )}
      {query.data?.items.length === 0 && <EmptyState title={t('No records')} />}
      {query.data && query.data.items.length > 0 && (
        <StaticDataTable
          data={query.data.items}
          getRowKey={(job) => job.id}
          tableProps={{ 'aria-label': t('Prompt Guard jobs') }}
          columns={[
            { id: 'task', header: t('Task ID'), cell: (job) => String(job.id) },
            {
              id: 'request',
              header: t('Request ID'),
              cell: (job) => job.request_id,
            },
            {
              id: 'instance',
              header: t('Instance'),
              cell: (job) => job.instance_name,
            },
            {
              id: 'protocol',
              header: t('Request format'),
              cell: (job) => job.guard_protocol || '—',
            },
            {
              id: 'state',
              header: t('Status'),
              cell: (job) => (
                <Badge variant='outline'>
                  {labels[job.state] ?? job.state}
                </Badge>
              ),
            },
            {
              id: 'attempts',
              header: t('Attempts'),
              cell: (job) => formatNumber(job.attempts, locale),
            },
            {
              id: 'created',
              header: t('Time'),
              cell: (job) => time.format(job.created_at * 1000),
            },
            {
              id: 'error',
              header: t('Error'),
              cell: (job) => job.last_error_code || '—',
            },
            {
              id: 'retry',
              header: t('Next attempt'),
              cell: (job) =>
                job.next_attempt_at
                  ? time.format(job.next_attempt_at * 1000)
                  : '—',
            },
            {
              id: 'audit',
              header: t('Audit result'),
              cell: (job) => {
                const auditId = job.audit_id
                if (!auditId) return '—'
                return (
                  <Button
                    variant='ghost'
                    size='sm'
                    onClick={() =>
                      props.onOpenAudit({
                        id: auditId,
                        request_id: job.request_id,
                        engine: 'prompt_guard',
                      })
                    }
                  >
                    {t('Details')}
                  </Button>
                )
              },
            },
          ]}
        />
      )}
    </Dialog>
  )
}
