import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import {
  functionalUpdate,
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
} from '@tanstack/react-table'
import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { DataTablePagination, StaticDataTable } from '@/components/data-table'
import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { SectionPageLayout } from '@/components/layout'
import { LoadingState } from '@/components/loading-state'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import {
  SecureVerificationDialog,
  useSecureVerification,
} from '@/features/auth/secure-verification'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'
import { handleServerError } from '@/lib/handle-server-error'
import { getServerErrorMessage } from '@/lib/server-error-message'
import { useAuthStore } from '@/stores/auth-store'

import { ModerationAuditDetails } from './components/moderation-audit-details'
import { ModerationAuditFilterBar } from './components/moderation-audit-filters'
import { ModerationAuditHealth } from './components/moderation-audit-health'
import { ModerationSampleDialog } from './components/moderation-sample-dialog'
import { PromptGuardJobsDialog } from './components/prompt-guard-jobs-dialog'
import {
  getModerationRuntime,
  getModerationStatus,
  listModerationAudits,
  probeModerationKeys,
  probeModerationPromptGuard,
  releaseModerationSuspension,
  removeModerationRiskHashes,
  type ModerationAuditFilters,
  type ModerationAuditReference,
  type ModerationAuditRow,
  type ModerationKeyProbeRequest,
  type ModerationRiskHashTarget,
  type ModerationStatus,
} from './moderation-audit-api'
import {
  useModerationDecisionLabels,
  useModerationStageLabels,
} from './moderation-audit-labels'
import { useModerationAuditDeletion } from './use-moderation-audit-deletion'

type AuditListPosition =
  | { page: number; pageSize: number }
  | { cursors: number[] }

const FIRST_AUDIT_CURSOR = [0]
const AUDIT_PAGE_SIZE = 20
const EMPTY_AUDIT_ROWS: ModerationAuditRow[] = []
const AUDIT_PAGER_COLUMNS: ColumnDef<ModerationAuditRow>[] = []

export function ModerationAudit(props: { promptGuardOnly?: boolean }) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const time = new Intl.DateTimeFormat(locale, {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
  const scoreNumber = new Intl.NumberFormat(locale, {
    maximumFractionDigits: 6,
  })
  const decisions = useModerationDecisionLabels()
  const stages = useModerationStageLabels()
  const queryClient = useQueryClient()
  const actorId = useAuthStore((state) => state.auth.user?.id)
  const [draft, setDraft] = useState<ModerationAuditFilters>(() =>
    props.promptGuardOnly ? { engine: 'prompt_guard' } : {}
  )
  const [filters, setFilters] = useState<ModerationAuditFilters>(draft)
  const [position, setPosition] = useState<AuditListPosition>({
    page: 1,
    pageSize: AUDIT_PAGE_SIZE,
  })
  const [details, setDetails] = useState<ModerationAuditReference | null>(null)
  const [riskTarget, setRiskTarget] = useState<ModerationRiskHashTarget | null>(
    null
  )
  const fingerprintInputId = useId()
  const [jobsOpen, setJobsOpen] = useState(false)
  const [sampleTarget, setSampleTarget] = useState<ModerationKeyProbeRequest>()
  const verification = useSecureVerification()
  const scopeKey = ['content-moderation-audits', actorId]
  const cursors = 'cursors' in position ? position.cursors : FIRST_AUDIT_CURSOR
  const listParams =
    'page' in position
      ? { ...filters, page: position.page, page_size: position.pageSize }
      : { ...filters, before_id: cursors.at(-1) || undefined }
  const audits = useQuery({
    queryKey: [...scopeKey, listParams],
    queryFn: ({ signal }) => listModerationAudits(listParams, signal),
    gcTime: 0,
    meta: { errorToast: false },
  })
  const status = useQuery({
    queryKey: ['content-moderation-status', actorId],
    queryFn: ({ signal }) => getModerationStatus(signal),
    gcTime: 0,
    meta: { errorToast: false },
  })
  const runtimeKey = ['content-moderation-runtime', actorId]
  const runtime = useQuery({
    queryKey: runtimeKey,
    queryFn: ({ signal }) => getModerationRuntime(signal),
    enabled: status.data?.can_poll_runtime === true,
    refetchInterval: 15_000,
    refetchIntervalInBackground: false,
    retry: false,
    gcTime: 0,
    meta: { errorToast: false },
  })
  const baseStatus = status.data
  const currentRuntime = runtime.data
  const runtimeFromStatusNode =
    baseStatus && currentRuntime && currentRuntime.node === baseStatus.node
  const sameRuntimeRevision =
    runtimeFromStatusNode &&
    currentRuntime.version === baseStatus.version &&
    currentRuntime.active_config_version === baseStatus.active_config_version
  const runtimeIsNewer = runtime.dataUpdatedAt > status.dataUpdatedAt
  const sameRuntime = sameRuntimeRevision && runtimeIsNewer
  const remoteRevision =
    runtimeFromStatusNode && currentRuntime.node && !sameRuntimeRevision
      ? JSON.stringify([
          actorId,
          currentRuntime.node,
          currentRuntime.version,
          currentRuntime.active_config_version,
        ])
      : undefined
  const refetchedRevision = useRef<string | undefined>(undefined)
  const refetchStatus = status.refetch
  useEffect(() => {
    if (sameRuntimeRevision) refetchedRevision.current = undefined
    if (
      remoteRevision &&
      runtimeIsNewer &&
      refetchedRevision.current !== remoteRevision
    ) {
      refetchedRevision.current = remoteRevision
      void refetchStatus({ cancelRefetch: false })
    }
  }, [remoteRevision, runtimeIsNewer, sameRuntimeRevision, refetchStatus])
  const guardStatus = baseStatus?.prompt_guard_runtime
  const guardTelemetry = currentRuntime?.prompt_guard_telemetry
  const displayGuardStatus =
    guardStatus &&
    guardTelemetry &&
    guardTelemetry.active_config_version === guardStatus.active_config_version
      ? { ...guardStatus, ...guardTelemetry }
      : guardStatus
  const displayStatus = sameRuntime
    ? {
        ...baseStatus,
        ...currentRuntime,
        prompt_guard_runtime: displayGuardStatus,
      }
    : baseStatus
  const refreshAuditStatus = async () => {
    await queryClient.cancelQueries({ queryKey: runtimeKey })
    await status.refetch()
  }
  const keyProbeAbort = useRef<AbortController | null>(null)
  useEffect(() => () => keyProbeAbort.current?.abort(), [])
  const probeKeys = useMutation({
    mutationFn: async (request: ModerationKeyProbeRequest) => {
      const controller = new AbortController()
      keyProbeAbort.current = controller
      try {
        return await probeModerationKeys(request, controller.signal)
      } finally {
        if (keyProbeAbort.current === controller) keyProbeAbort.current = null
      }
    },
    onSuccess: async (keys, request) => {
      await queryClient.cancelQueries({ queryKey: runtimeKey })
      const now = Date.now()
      const available = keys.filter(
        (key) =>
          !key.anonymous &&
          key.result !== 'configuration_error' &&
          !(key.retry_at && Date.parse(key.retry_at) > now)
      ).length
      queryClient.setQueryData<ModerationStatus>(
        ['content-moderation-status', actorId],
        (current) => {
          if (
            !current ||
            current.node !== request.expected_node ||
            current.active_config_version !== request.expected_config_version ||
            current.expected_config_version !== request.expected_config_version
          ) {
            return current
          }
          return {
            ...current,
            instances: current.instances.map((instance) =>
              instance.instance_id === request.instance_id &&
              instance.engine === request.engine
                ? { ...instance, keys, available_key_count: available }
                : instance
            ),
          }
        }
      )
    },
    onError: (error) => handleServerError(error, t('Probe failed')),
    gcTime: 0,
    meta: { errorToast: false },
  })
  const probeGuard = useMutation({
    mutationFn: probeModerationPromptGuard,
    onSuccess: async (result, request) => {
      await queryClient.cancelQueries({ queryKey: runtimeKey })
      queryClient.setQueryData<ModerationStatus>(
        ['content-moderation-status', actorId],
        (current) =>
          current && {
            ...current,
            instances: current.instances.map((instance) => {
              if (instance.instance_id !== request.instance_id) return instance
              return {
                ...instance,
                prompt_guard: instance.prompt_guard?.map((node) =>
                  node.name === request.endpoint ? result : node
                ),
              }
            }),
          }
      )
    },
  })
  const release = useMutation({
    mutationFn: (request: { id: number; proof: string }) =>
      releaseModerationSuspension(request.id, request.proof),
    onSuccess: async () => {
      toast.success(t('User enabled'))
      await queryClient.invalidateQueries({ queryKey: scopeKey })
    },
  })
  const clearRisk = useMutation({
    mutationFn: removeModerationRiskHashes,
    onSuccess: async (removed, request) => {
      setRiskTarget(null)
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: scopeKey }),
        queryClient.invalidateQueries({
          queryKey: ['content-moderation-status', actorId],
        }),
      ])
      if (
        'fingerprint' in request.target &&
        removed?.updated_rows === 0 &&
        removed.removed_hashes === 0
      ) {
        toast.info(t('Risk hash not found'))
      } else {
        toast.success(t('Risk hashes removed'))
      }
    },
    gcTime: 0,
  })
  const resetPagination = () =>
    setPosition((current) => ({
      page: 1,
      pageSize: 'page' in current ? current.pageSize : AUDIT_PAGE_SIZE,
    }))
  const deletion = useModerationAuditDeletion(async () => {
    setDetails(null)
    resetPagination()
    await queryClient.invalidateQueries({ queryKey: scopeKey })
  })
  const canDelete = status.data?.can_delete_audits === true
  const selectable = (audits.data?.items ?? [])
    .filter((item) => !item.auto_disabled || item.released_at)
    .map((item) => item.id)
  const selectCount = selectable.filter((id) =>
    deletion.selected.has(id)
  ).length
  const deleteCount =
    deletion.target &&
    ('ids' in deletion.target
      ? deletion.target.ids.length
      : deletion.target.preview.matched_count)
  const deleteFilter =
    deletion.target && 'filter' in deletion.target
      ? (deletion.target.preview.filter_summary ?? deletion.target.filter)
      : undefined
  const deletionCriteria = deleteFilter
    ? [
        [
          t('Start Time'),
          deleteFilter.start && time.format(deleteFilter.start * 1000),
        ],
        [
          t('End Time'),
          deleteFilter.end && time.format(deleteFilter.end * 1000),
        ],
        [t('Request ID'), deleteFilter.request_id],
        [t('Instance ID'), deleteFilter.instance_id],
        [
          t('User ID'),
          deleteFilter.user_id && formatNumber(deleteFilter.user_id, locale),
        ],
        [
          t('Token ID'),
          deleteFilter.api_key_id &&
            formatNumber(deleteFilter.api_key_id, locale),
        ],
        [t('Group'), deleteFilter.group_name],
        [t('Endpoint'), deleteFilter.endpoint],
        [t('Model'), deleteFilter.model],
        [t('Engine'), deleteFilter.engine],
        [t('Primary match'), deleteFilter.category],
        [t('Risk level'), deleteFilter.risk_level],
        [t('Prompt fingerprint'), deleteFilter.prompt_hash],
        [t('Search redacted excerpts'), deleteFilter.keyword],
        [t('Search audit records'), deleteFilter.search],
        [
          t('Stage'),
          deleteFilter.stage &&
            (stages[deleteFilter.stage] ?? deleteFilter.stage),
        ],
        [
          t('Audit result'),
          deleteFilter.decision &&
            (decisions[deleteFilter.decision] ?? deleteFilter.decision),
        ],
      ]
    : []
  const validDeleteRange =
    (filters.start ?? 0) > 0 && (filters.end ?? 0) > (filters.start ?? 0)
  const searchApplied =
    (draft.search?.trim() ?? '') === (filters.search?.trim() ?? '')
  const resultApplied = draft.decision === filters.decision
  const fingerprint =
    riskTarget && 'fingerprint' in riskTarget
      ? riskTarget.fingerprint
      : undefined
  const fingerprintValid =
    fingerprint !== undefined && /^[0-9a-f]{64}$/i.test(fingerprint.trim())
  const clearAll = riskTarget !== null && 'all' in riskTarget
  let riskAction = t('Clear risk hashes')
  if (clearAll) riskAction = t('Clear all risk hashes')
  if (fingerprint !== undefined || (riskTarget && 'auditId' in riskTarget)) {
    riskAction = t('Remove risk hash')
  }
  let riskTitle = riskAction
  if (fingerprint !== undefined) riskTitle = t('Remove by fingerprint')
  if (riskTarget && 'name' in riskTarget) {
    riskTitle = `${riskAction}: ${riskTarget.name}`
  }
  const confirmRiskRemoval = async () => {
    if (
      !riskTarget ||
      clearRisk.isPending ||
      verification.isActive ||
      (fingerprint !== undefined && !fingerprintValid)
    ) {
      return
    }
    if (!('all' in riskTarget)) {
      clearRisk.mutate({ target: riskTarget })
      return
    }
    setRiskTarget(null)
    try {
      const proof = await verification.requestVerification({
        scope: 'moderation.risk_hashes.clear',
        title: t('Verify to clear all risk hashes'),
        description: t('Clear saved risk hashes across all audit instances.'),
      })
      if (proof) {
        clearRisk.mutate({ target: riskTarget, proof: proof.proof_token })
      }
    } catch (error) {
      handleServerError(error)
    }
  }
  const restore = async (item: ModerationAuditRow) => {
    try {
      const proof = await verification.requestVerification({
        scope: 'admin.user.manage',
        context: { user_id: item.user_id, action: 'enable' },
        title: t('Verify to enable user'),
        description: t(
          'Confirm your identity to release this moderation suspension.'
        ),
      })
      if (proof) release.mutate({ id: item.id, proof: proof.proof_token })
    } catch (error) {
      handleServerError(error)
    }
  }
  const more = audits.data?.next_before_id ?? 0
  const reportedPage = audits.data?.page
  const reportedPageSize = audits.data?.page_size
  const reportedTotal = audits.data?.total
  const numbered =
    reportedPage !== undefined &&
    reportedPageSize !== undefined &&
    reportedTotal !== undefined
  const pageState = {
    pageIndex: (reportedPage ?? 1) - 1,
    pageSize: reportedPageSize ?? AUDIT_PAGE_SIZE,
  }
  const pager = useReactTable({
    data: audits.data?.items ?? EMPTY_AUDIT_ROWS,
    columns: AUDIT_PAGER_COLUMNS,
    getCoreRowModel: getCoreRowModel(),
    manualPagination: true,
    rowCount: reportedTotal ?? 0,
    state: { pagination: pageState },
    onPaginationChange: (updater) => {
      if (audits.isFetching || deletion.busy) return
      const next = functionalUpdate(updater, pageState)
      setPosition({
        page: next.pageSize === pageState.pageSize ? next.pageIndex + 1 : 1,
        pageSize: next.pageSize,
      })
    },
  })

  return (
    <SectionPageLayout>
      <SectionPageLayout.Title>
        {props.promptGuardOnly
          ? t('Prompt Guard audits')
          : t('Content audit records')}
      </SectionPageLayout.Title>
      <SectionPageLayout.Actions>
        {props.promptGuardOnly && (
          <Button variant='outline' onClick={() => setJobsOpen(true)}>
            {t('Prompt Guard jobs')}
          </Button>
        )}
        <Button
          variant='outline'
          nativeButton={false}
          render={
            <Link
              to={
                props.promptGuardOnly
                  ? '/request-processing/audit'
                  : '/request-processing/prompt-audit'
              }
            />
          }
        >
          {props.promptGuardOnly
            ? t('Content audit records')
            : t('Prompt Guard audits')}
        </Button>
        <Button
          variant='outline'
          nativeButton={false}
          render={<Link to='/request-processing' />}
        >
          {t('Request processing')}
        </Button>
        <Button
          variant='outline'
          onClick={() => {
            void audits.refetch()
            void refreshAuditStatus()
          }}
        >
          {t('Refresh')}
        </Button>
      </SectionPageLayout.Actions>
      <SectionPageLayout.Content>
        <div className='space-y-4'>
          {!status.isError && displayStatus && (
            <ModerationAuditHealth
              status={displayStatus}
              runtimeRevisionPending={Boolean(remoteRevision && runtimeIsNewer)}
              onClearHashes={setRiskTarget}
              managingHashes={verification.isActive || clearRisk.isPending}
              onProbeKeys={(instanceId, engine) => {
                const current = status.data
                if (!current?.active_config_version) return
                probeKeys.mutate({
                  instance_id: instanceId,
                  engine,
                  expected_config_version: current.active_config_version,
                  expected_node: current.node,
                })
              }}
              probingKeysFor={
                probeKeys.isPending
                  ? probeKeys.variables.instance_id
                  : undefined
              }
              onTestSample={(instanceId, engine) => {
                const current = status.data
                if (!current?.active_config_version) return
                setSampleTarget({
                  instance_id: instanceId,
                  engine,
                  expected_config_version: current.active_config_version,
                  expected_node: current.node,
                })
              }}
              onProbeGuard={(instanceId, endpoint) =>
                probeGuard.mutate({ instance_id: instanceId, endpoint })
              }
              probingGuard={probeGuard.isPending}
            />
          )}
          {sampleTarget && (
            <ModerationSampleDialog
              target={sampleTarget}
              onClose={() => setSampleTarget(undefined)}
              onComplete={() => void refreshAuditStatus()}
            />
          )}
          <form
            className='space-y-3'
            onSubmit={(event) => {
              event.preventDefault()
              if (deletion.busy) return
              deletion.clearSelection()
              setDetails(null)
              resetPagination()
              const next = { ...draft }
              const term = next.search?.trim()
              if (term) next.search = term
              else delete next.search
              setFilters(next)
            }}
          >
            <ModerationAuditFilterBar
              value={draft}
              onChange={setDraft}
              promptGuardOnly={props.promptGuardOnly}
              canSearch={status.data?.can_search_audits}
            />
            <div className='flex flex-wrap gap-2'>
              <Button type='submit' disabled={deletion.busy}>
                {t('Search')}
              </Button>
              {canDelete && (
                <>
                  <Button
                    type='button'
                    variant='outline'
                    disabled={
                      !validDeleteRange ||
                      !searchApplied ||
                      !resultApplied ||
                      !audits.isSuccess ||
                      deletion.busy
                    }
                    onClick={() => deletion.preview(filters)}
                  >
                    {t('Preview filtered deletion')}
                  </Button>
                  <Button
                    type='button'
                    variant='outline'
                    disabled={deletion.selected.size === 0 || deletion.busy}
                    onClick={() =>
                      deletion.setTarget({ ids: [...deletion.selected] })
                    }
                  >
                    {t('Delete selected records')} (
                    {formatNumber(deletion.selected.size, locale)})
                  </Button>
                </>
              )}
            </div>
          </form>
          {audits.isPending && <LoadingState />}
          {audits.isError && (
            <ErrorState
              description={getServerErrorMessage(audits.error)}
              onRetry={() => void audits.refetch()}
            />
          )}
          {audits.isSuccess && audits.data.items.length === 0 && (
            <EmptyState title={t('No content audit records')} />
          )}
          {audits.isSuccess && audits.data.items.length > 0 && (
            <StaticDataTable
              tableProps={{ 'aria-label': t('Content audit records') }}
              data={audits.data.items}
              getRowKey={(item) => item.id}
              columns={[
                ...(canDelete
                  ? [
                      {
                        id: 'select',
                        header: (
                          <Checkbox
                            aria-label={t('Select all')}
                            checked={
                              selectCount > 0 &&
                              selectCount === selectable.length
                            }
                            indeterminate={
                              selectCount > 0 && selectCount < selectable.length
                            }
                            disabled={selectable.length === 0 || deletion.busy}
                            onCheckedChange={(checked) =>
                              deletion.select(selectable, checked)
                            }
                          />
                        ),
                        cell: (item: ModerationAuditRow) => (
                          <Checkbox
                            aria-label={`${t('Select row')} ${item.id}`}
                            checked={deletion.selected.has(item.id)}
                            disabled={
                              Boolean(
                                item.auto_disabled && !item.released_at
                              ) ||
                              deletion.busy ||
                              (deletion.atSelectionLimit &&
                                !deletion.selected.has(item.id))
                            }
                            onCheckedChange={(checked) =>
                              deletion.select([item.id], checked)
                            }
                          />
                        ),
                      },
                    ]
                  : []),
                {
                  id: 'time',
                  header: t('Time'),
                  cell: (item) => time.format(item.created_at * 1000),
                },
                {
                  id: 'user',
                  header: t('User'),
                  cell: (item) => (
                    <div>
                      {item.user_email && (
                        <div className='break-all'>{item.user_email}</div>
                      )}
                      {String(item.user_id)}
                      {item.user_status && (
                        <Badge variant='outline' className='ms-2'>
                          {item.user_status === 'enabled'
                            ? t('Enabled')
                            : t('Disabled')}
                        </Badge>
                      )}
                    </div>
                  ),
                },
                {
                  id: 'instance',
                  header: t('Instance'),
                  cell: (item) => item.instance_name,
                },
                {
                  id: 'model',
                  header: t('Model'),
                  cell: (item) => item.model || '—',
                },
                {
                  id: 'stage',
                  header: t('Stage'),
                  cell: (item) => stages[item.stage] ?? item.stage,
                },
                {
                  id: 'highest-score',
                  header: t('Highest score'),
                  cell: (item) => {
                    if (item.highest_score === undefined) return '—'
                    return (
                      <div>
                        <div>{item.highest_category || '—'}</div>
                        <div className='text-muted-foreground text-xs'>
                          {scoreNumber.format(item.highest_score)}
                        </div>
                      </div>
                    )
                  },
                },
                {
                  id: 'decision',
                  header: t('Audit result'),
                  cell: (item) => (
                    <div className='flex flex-wrap items-center gap-1'>
                      <Badge variant='outline'>
                        {decisions[item.decision] ?? item.decision}
                      </Badge>
                      {item.coverage_incomplete && (
                        <Badge variant='secondary'>
                          {t('Incomplete audit coverage')}
                        </Badge>
                      )}
                    </div>
                  ),
                },
                {
                  id: 'actions',
                  header: t('Actions'),
                  cell: (item) => (
                    <div className='flex flex-wrap gap-1'>
                      <Button
                        variant='ghost'
                        size='sm'
                        onClick={() =>
                          setDetails({
                            id: item.id,
                            request_id: item.request_id,
                            engine: item.engine,
                          })
                        }
                      >
                        {t('Details')}
                      </Button>
                      {item.auto_disabled &&
                        !item.released_at &&
                        (item.user_status === undefined ||
                          item.user_status === 'disabled') && (
                          <Button
                            variant='outline'
                            size='sm'
                            disabled={
                              verification.isActive || release.isPending
                            }
                            onClick={() => void restore(item)}
                          >
                            {t('Release suspension')}
                          </Button>
                        )}
                      {item.has_risk_hash && (
                        <Button
                          variant='ghost'
                          size='sm'
                          disabled={
                            verification.isActive || clearRisk.isPending
                          }
                          onClick={() =>
                            setRiskTarget({
                              auditId: item.id,
                              name: item.instance_name,
                            })
                          }
                        >
                          {t('Remove risk hash')}
                        </Button>
                      )}
                      {canDelete &&
                        (!item.auto_disabled || item.released_at) && (
                          <Button
                            variant='ghost'
                            size='sm'
                            disabled={deletion.busy}
                            onClick={() =>
                              deletion.setTarget({ ids: [item.id] })
                            }
                          >
                            {t('Delete')}
                          </Button>
                        )}
                    </div>
                  ),
                },
              ]}
            />
          )}
          {numbered ? (
            <DataTablePagination table={pager} />
          ) : (
            <div className='flex justify-end gap-2'>
              <Button
                variant='outline'
                disabled={cursors.length === 1 || audits.isFetching}
                onClick={() => setPosition({ cursors: cursors.slice(0, -1) })}
              >
                {t('Previous')}
              </Button>
              <Button
                variant='outline'
                disabled={!more || audits.isFetching}
                onClick={() => setPosition({ cursors: [...cursors, more] })}
              >
                {t('Next')}
              </Button>
            </div>
          )}
        </div>
        {details && (
          <ModerationAuditDetails
            key={`${actorId}:${details.id}`}
            target={details}
            onClose={() => setDetails(null)}
          />
        )}
        <SecureVerificationDialog {...verification.dialogProps} />
        {jobsOpen && (
          <PromptGuardJobsDialog
            onClose={() => setJobsOpen(false)}
            onOpenAudit={(target) => {
              setJobsOpen(false)
              setDetails(target)
            }}
          />
        )}
        <ConfirmDialog
          open={deletion.target !== null}
          onOpenChange={(open) => {
            if (!open && !deletion.removing) deletion.setTarget(null)
          }}
          title={t('Delete {{count}} audit record(s)?', {
            count: formatNumber(deleteCount || 0, locale),
          })}
          desc={`${t('This action cannot be undone.')} ${t('Active suspension records are not deleted.')}`}
          confirmText={t('Delete')}
          destructive
          isLoading={deletion.removing}
          handleConfirm={deletion.confirm}
        >
          {deleteFilter && (
            <dl className='grid gap-2 text-sm'>
              {deletionCriteria
                .filter(([, value]) => value)
                .map(([label, value]) => (
                  <div key={label} className='flex flex-wrap gap-2'>
                    <dt className='text-muted-foreground'>{label}</dt>
                    <dd className='break-all'>{value}</dd>
                  </div>
                ))}
            </dl>
          )}
        </ConfirmDialog>
        <ConfirmDialog
          open={!!riskTarget}
          onOpenChange={(open) => {
            if (!open && !clearRisk.isPending) setRiskTarget(null)
          }}
          title={riskTitle}
          desc={
            clearAll
              ? `${t('Clear saved risk hashes across all audit instances.')} ${t('Audit records are kept. New hits can create risk hashes again.')}`
              : t(
                  'Audit records are kept. New hits can create risk hashes again.'
                )
          }
          confirmText={riskAction}
          destructive
          disabled={
            verification.isActive ||
            (fingerprint !== undefined && !fingerprintValid)
          }
          isLoading={clearRisk.isPending}
          handleConfirm={() => void confirmRiskRemoval()}
        >
          {fingerprint !== undefined && (
            <Field>
              <FieldLabel htmlFor={fingerprintInputId}>
                {t('Risk fingerprint')}
              </FieldLabel>
              <Input
                id={fingerprintInputId}
                aria-describedby={`${fingerprintInputId}-hint`}
                value={fingerprint}
                className='font-mono'
                autoComplete='off'
                spellCheck={false}
                maxLength={80}
                disabled={clearRisk.isPending}
                onChange={(event) =>
                  setRiskTarget({ fingerprint: event.target.value })
                }
              />
              <FieldDescription id={`${fingerprintInputId}-hint`}>
                {t('Enter a 64-character hexadecimal fingerprint.')}
              </FieldDescription>
            </Field>
          )}
        </ConfirmDialog>
      </SectionPageLayout.Content>
    </SectionPageLayout>
  )
}
