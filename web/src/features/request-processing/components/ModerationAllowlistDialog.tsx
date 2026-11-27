import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Dialog } from '@/components/dialog'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { MultiSelect } from '@/components/multi-select'
import { Button } from '@/components/ui/button'
import {
  SecureVerificationDialog,
  useSecureVerification,
} from '@/features/auth/secure-verification'
import {
  MODERATION_PROXY_QUERY_KEY,
  listModerationAllowlist,
  saveModerationAllowlist,
  type ModerationAllowlist,
  type ModerationAllowlistUpdate,
} from '@/features/task-plugins/api'
import { REQUEST_PLUGIN_INSTANCES_QUERY_KEY } from '@/features/task-plugins/lib/request-plugins'
import { searchUsers } from '@/features/users/api'
import { useDebounce } from '@/hooks/use-debounce'
import { handleServerError } from '@/lib/handle-server-error'
import {
  getServerErrorStatus,
  requireServerSuccess,
} from '@/lib/server-error-message'
import { useAuthStore } from '@/stores/auth-store'

export function ModerationAllowlistDialog(props: { onClose: () => void }) {
  const { t } = useTranslation()
  const actor = useAuthStore((state) => state.auth.user?.id)
  const saved = useQuery({
    queryKey: ['moderation-allowlist', actor],
    queryFn: ({ signal }) => listModerationAllowlist(signal),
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
      title={t('Risk control allowlist')}
      description={t(
        'Listed users are audited without local content blocks, CyberPolicy session blocks, notifications, or automatic suspension. Prompt Guard and upstream restrictions still apply.'
      )}
    >
      {saved.isPending && <LoadingState />}
      {saved.isError && <ErrorState onRetry={() => void saved.refetch()} />}
      {saved.isSuccess && (
        <ModerationAllowlistForm
          key={saved.data.config_version}
          saved={saved.data}
          onReload={() => void saved.refetch()}
          onClose={props.onClose}
        />
      )}
    </Dialog>
  )
}

function ModerationAllowlistForm(props: {
  saved: ModerationAllowlist
  onReload: () => void
  onClose: () => void
}) {
  const { t } = useTranslation()
  const actor = useAuthStore((state) => state.auth.user?.id)
  const verification = useSecureVerification()
  const queryClient = useQueryClient()
  const [selected, setSelected] = useState(() =>
    props.saved.risk_control_log_only_user_ids.map(String)
  )
  const [selectedUsers, setSelectedUsers] = useState(
    () => new Map(props.saved.users.map((user) => [String(user.id), user]))
  )
  const [query, setQuery] = useState('')
  const [stale, setStale] = useState(false)
  const keyword = useDebounce(query.trim(), 300)
  const users = useQuery({
    queryKey: ['moderation-allowlist-user-search', actor, keyword],
    queryFn: async ({ signal }) => {
      const result = requireServerSuccess(
        await searchUsers({ keyword }, signal)
      )
      return result.data?.items.filter((user) => !user.DeletedAt) ?? []
    },
    enabled: Boolean(keyword) && keyword === query.trim(),
    gcTime: 0,
    meta: { errorToast: false },
  })
  const optionsUsers = new Map(selectedUsers)
  if (keyword === query.trim()) {
    for (const user of users.data ?? []) optionsUsers.set(String(user.id), user)
  }
  const options = [...optionsUsers].map(([id, user]) => ({
    value: id,
    label: `${user.email ? `${user.email} · ${user.username}` : user.username} (#${id})`,
  }))
  const userIDs = selected.map(Number).sort((left, right) => left - right)
  const savedIDs = props.saved.risk_control_log_only_user_ids
  const changed =
    userIDs.length !== savedIDs.length ||
    userIDs.some((id, index) => id !== savedIDs[index])
  const mutation = useMutation({
    mutationFn: async (request: ModerationAllowlistUpdate) => {
      const proof = await verification.requestVerification({
        scope: 'moderation.allowlist.update',
        context: request,
        title: t('Verify to save risk control allowlist'),
        description: t(
          'Confirm your identity before accessing this sensitive action.'
        ),
      })
      if (!proof) return false
      await saveModerationAllowlist(request, proof.proof_token)
      return true
    },
    onSuccess: (saved) => {
      if (!saved) return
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
  return (
    <div className='space-y-4'>
      <MultiSelect
        options={options}
        selected={selected}
        onChange={(values) => {
          setSelected(values)
          const next = new Map<string, (typeof props.saved.users)[number]>()
          for (const id of values) {
            const user = optionsUsers.get(id)
            if (user) next.set(id, user)
          }
          setSelectedUsers(next)
        }}
        onSearchChange={setQuery}
        placeholder={t('Search by email, username or user ID')}
        emptyText={users.isFetching ? t('Loading...') : t('No matches found')}
        disabled={mutation.isPending || stale}
        maxVisibleChips={8}
      />
      {users.isError && keyword === query.trim() && (
        <p role='alert' className='text-destructive text-sm'>
          {t('Please try again later.')}{' '}
          <Button variant='link' size='sm' onClick={() => void users.refetch()}>
            {t('Retry')}
          </Button>
        </p>
      )}
      <div className='flex justify-end gap-2'>
        <Button
          variant='outline'
          disabled={mutation.isPending}
          onClick={props.onClose}
        >
          {t('Cancel')}
        </Button>
        {stale ? (
          <Button onClick={props.onReload}>{t('Reload allowlist')}</Button>
        ) : (
          <Button
            disabled={!changed || mutation.isPending}
            onClick={() =>
              mutation.mutate({
                expected_config_version: props.saved.config_version,
                risk_control_log_only_user_ids: userIDs,
              })
            }
          >
            {t('Save')}
          </Button>
        )}
      </div>
      <SecureVerificationDialog {...verification.dialogProps} />
    </div>
  )
}
