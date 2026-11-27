import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Dialog } from '@/components/dialog'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { MultiSelect } from '@/components/multi-select'
import { Alert, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import {
  SecureVerificationDialog,
  useSecureVerification,
} from '@/features/auth/secure-verification'
import { MODERATION_PROXY_QUERY_KEY } from '@/features/task-plugins/api'
import { RequestPluginConfigForm } from '@/features/task-plugins/components/request-plugin-config-form'
import { computeSourceSha256 } from '@/features/task-plugins/lib/plugin-url'
import {
  REQUEST_PLUGIN_INSTANCES_QUERY_KEY,
  fromRequestPluginConfigDraft,
  requestPluginInstanceConfigDraft,
} from '@/features/task-plugins/lib/request-plugins'
import { handleServerError } from '@/lib/handle-server-error'
import { getServerErrorStatus } from '@/lib/server-error-message'
import { useAuthStore } from '@/stores/auth-store'

import {
  getSitePromptGuard,
  saveSitePromptGuard,
  type SitePromptGuardPolicy,
  type SitePromptGuardView,
} from '../site-prompt-guard-api'

export function SitePromptGuardDialog(props: {
  groups: string[]
  onClose: () => void
}) {
  const { t } = useTranslation()
  const actor = useAuthStore((state) => state.auth.user?.id)
  const saved = useQuery({
    queryKey: ['site-prompt-guard', actor],
    queryFn: ({ signal }) => getSitePromptGuard(signal),
    gcTime: 0,
    refetchOnWindowFocus: false,
    meta: { errorToast: false },
  })
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) props.onClose()
      }}
      title={t('Site Prompt Guard policy')}
      description={t(
        'Saving this policy takes over Prompt Guard from moderation instances without changing content moderation settings.'
      )}
      contentClassName='sm:max-w-3xl'
    >
      {saved.isPending && <LoadingState />}
      {saved.isError && <ErrorState onRetry={() => void saved.refetch()} />}
      {saved.isSuccess && (
        <SitePromptGuardEditor
          key={saved.data.config_version}
          saved={saved.data}
          groups={props.groups}
          onReload={() => void saved.refetch()}
          onClose={props.onClose}
        />
      )}
    </Dialog>
  )
}

function SitePromptGuardEditor(props: {
  saved: SitePromptGuardView
  groups: string[]
  onReload: () => void
  onClose: () => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const verification = useSecureVerification()
  const [allGroups, setAllGroups] = useState(props.saved.policy.all_groups)
  const [groups, setGroups] = useState(props.saved.policy.groups ?? [])
  const [draft, setDraft] = useState(() =>
    requestPluginInstanceConfigDraft(
      'content-moderation',
      props.saved.schema,
      props.saved.policy.config
    )
  )
  const [submitted, setSubmitted] = useState(false)
  const [stale, setStale] = useState(false)
  const [confirm, setConfirm] = useState<SitePromptGuardPolicy | null>(null)
  const parsed = fromRequestPluginConfigDraft(props.saved.schema, draft)
  const mutation = useMutation({
    mutationFn: async (policy: SitePromptGuardPolicy) => {
      const policyJSON = JSON.stringify(policy)
      const digest = await computeSourceSha256(policyJSON)
      if (digest === null) {
        throw new Error(
          t('Use a secure browser connection to change the site policy.')
        )
      }
      const expected = props.saved.config_version
      const proof = await verification.requestVerification({
        scope: 'moderation.prompt_guard.update',
        context: { expected_config_version: expected, policy_digest: digest },
        title: t('Verify to change site Prompt Guard'),
        description: t(
          'Confirm your identity before accessing this sensitive action.'
        ),
      })
      if (!proof) return undefined
      return saveSitePromptGuard(
        {
          expected_config_version: expected,
          policy_json: policyJSON,
          confirm_prompt_guard_blocking:
            policy.config.promptGuardMode === 'blocking',
        },
        proof.proof_token
      )
    },
    gcTime: 0,
    onSuccess: (response) => {
      if (!response) return
      void queryClient.invalidateQueries({
        queryKey: REQUEST_PLUGIN_INSTANCES_QUERY_KEY,
      })
      void queryClient.invalidateQueries({
        queryKey: MODERATION_PROXY_QUERY_KEY,
      })
      props.onClose()
    },
    onError: (error) => {
      if (getServerErrorStatus(error) === 409) setStale(true)
      handleServerError(error)
    },
  })
  const busy = mutation.isPending || stale
  const needsGroups =
    !allGroups && parsed.config.promptGuardMode !== 'off' && !groups.length
  const save = () => {
    setSubmitted(true)
    if (busy || Object.keys(parsed.errors).length || needsGroups) {
      return
    }
    const policy = { all_groups: allGroups, groups, config: parsed.config }
    if (parsed.config.promptGuardMode === 'blocking') setConfirm(policy)
    else mutation.mutate(policy)
  }
  return (
    <div className='space-y-4'>
      {props.saved.policy_load_error && (
        <Alert variant='destructive'>
          <AlertTitle>
            {t('Configuration load error')}: {props.saved.policy_load_error}
          </AlertTitle>
        </Alert>
      )}
      {!props.saved.risk_control_enabled && (
        <p role='status' className='text-muted-foreground text-sm'>
          {t(
            'Risk control is off. This policy will not scan requests until risk control is enabled.'
          )}
        </p>
      )}
      <div className='flex items-center justify-between gap-3'>
        <Label htmlFor='site-prompt-guard-all-groups'>{t('All Groups')}</Label>
        <Switch
          id='site-prompt-guard-all-groups'
          checked={allGroups}
          disabled={busy}
          onCheckedChange={setAllGroups}
        />
      </div>
      {!allGroups && (
        <div className='space-y-1'>
          <MultiSelect
            options={props.groups.map((group) => ({
              value: group,
              label: group,
            }))}
            selected={groups}
            onChange={setGroups}
            placeholder={t('Groups')}
            disabled={busy}
          />
          {submitted && needsGroups && (
            <p role='alert' className='text-destructive text-sm'>
              {t('Select at least one group')}
            </p>
          )}
        </div>
      )}
      <RequestPluginConfigForm
        pluginKey='content-moderation'
        instanceId={props.saved.instance_id}
        schema={props.saved.schema}
        draft={draft}
        errors={parsed.errors}
        showAllErrors={submitted}
        disabled={busy}
        onChange={setDraft}
      />
      <div className='flex justify-end gap-2'>
        <Button
          type='button'
          variant='outline'
          onClick={props.onClose}
          disabled={mutation.isPending}
        >
          {t('Cancel')}
        </Button>
        {stale ? (
          <Button type='button' onClick={props.onReload}>
            {t('Retry')}
          </Button>
        ) : (
          <Button type='button' onClick={save} disabled={busy}>
            {t('Save')}
          </Button>
        )}
      </div>
      <ConfirmDialog
        open={confirm !== null}
        onOpenChange={(open) => {
          if (!open) setConfirm(null)
        }}
        title={t('Enable synchronous Prompt Guard?')}
        desc={t(
          'Requests wait for Prompt Guard. A block or an unavailable audit service prevents the request from reaching the model.'
        )}
        confirmText={t('Enable')}
        handleConfirm={() => {
          if (!confirm) return
          mutation.mutate(confirm)
          setConfirm(null)
        }}
      />
      <SecureVerificationDialog {...verification.dialogProps} />
    </div>
  )
}
