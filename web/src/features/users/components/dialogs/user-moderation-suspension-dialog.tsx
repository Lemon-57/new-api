import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { handleServerError } from '@/lib/handle-server-error'
import {
  getServerErrorMessage,
  getServerErrorStatus,
} from '@/lib/server-error-message'
import { useAuthStore } from '@/stores/auth-store'

import {
  getUserModerationSuspension,
  releaseUserModerationSuspension,
} from '../../api'
import type { User } from '../../types'
import { useUsers } from '../users-provider'

type UserModerationSuspensionDialogProps = {
  user: Pick<User, 'id' | 'username'>
  onClose: () => void
}

export function UserModerationSuspensionDialog(
  props: UserModerationSuspensionDialogProps
) {
  const { t } = useTranslation()
  const actor = useAuthStore((state) => state.auth.user?.id)
  const { requestVerification, verificationActive, triggerRefresh } = useUsers()
  const queryClient = useQueryClient()
  const queryKey = ['user-moderation-suspension', actor, props.user.id]
  const suspension = useQuery({
    queryKey,
    queryFn: ({ signal }) => getUserModerationSuspension(props.user.id, signal),
    retry: false,
    gcTime: 0,
    meta: { errorToast: false },
  })
  const release = useMutation({
    mutationFn: async (auditId: number) => {
      const proof = await requestVerification({
        scope: 'moderation.suspension.release',
        context: { user_id: props.user.id, audit_id: auditId },
        title: t('Verify to enable user'),
        description: t(
          'Confirm your identity to release this moderation suspension.'
        ),
      })
      if (!proof) {
        return false
      }
      await releaseUserModerationSuspension(
        props.user.id,
        auditId,
        proof.proof_token
      )
      return true
    },
    onSuccess: (released) => {
      if (!released) {
        return
      }
      toast.success(t('User enabled'))
      triggerRefresh()
      props.onClose()
      void queryClient.invalidateQueries({
        queryKey: ['content-moderation-audits', actor],
      })
    },
    onError: async (error) => {
      handleServerError(error)
      if (getServerErrorStatus(error) === 409) {
        await queryClient.invalidateQueries({ queryKey })
      }
    },
    retry: false,
    meta: { errorToast: false },
  })

  return (
    <ConfirmDialog
      open={!verificationActive}
      onOpenChange={(open) => {
        if (!open && !release.isPending) {
          props.onClose()
        }
      }}
      title={t('Release moderation suspension')}
      desc={t(
        'Only the current moderation suspension for {{username}} will be released.',
        {
          username: props.user.username,
        }
      )}
      confirmText={t('Release suspension')}
      disabled={!suspension.data || suspension.isError || suspension.isFetching}
      isLoading={release.isPending}
      handleConfirm={() => {
        if (
          suspension.data &&
          !suspension.isError &&
          !suspension.isFetching &&
          !release.isPending
        ) {
          release.mutate(suspension.data.audit_id)
        }
      }}
    >
      {suspension.isPending && <LoadingState />}
      {suspension.isError && (
        <ErrorState
          description={getServerErrorMessage(suspension.error)}
          onRetry={() => void suspension.refetch()}
        />
      )}
      {suspension.isSuccess && !suspension.data && (
        <EmptyState title={t('No active moderation suspension')} />
      )}
    </ConfirmDialog>
  )
}
