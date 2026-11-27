import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'

import { Dialog } from '@/components/dialog'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Button } from '@/components/ui/button'
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import {
  SecureVerificationDialog,
  useSecureVerification,
} from '@/features/auth/secure-verification'
import {
  MODERATION_PROXY_QUERY_KEY,
  getCyberSessionPolicy,
  saveCyberSessionPolicy,
  type CyberSessionPolicy,
  type CyberSessionPolicyUpdate,
} from '@/features/task-plugins/api'
import { REQUEST_PLUGIN_INSTANCES_QUERY_KEY } from '@/features/task-plugins/lib/request-plugins'
import { handleServerError } from '@/lib/handle-server-error'
import { getServerErrorStatus } from '@/lib/server-error-message'
import { useAuthStore } from '@/stores/auth-store'

export function CyberSessionPolicyDialog(props: { onClose: () => void }) {
  const { t } = useTranslation()
  const actor = useAuthStore((state) => state.auth.user?.id)
  const saved = useQuery({
    queryKey: ['cyber-session-policy', actor],
    queryFn: ({ signal }) => getCyberSessionPolicy(signal),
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
      title={t('CyberPolicy session blocking')}
      description={t(
        'Cached session blocks are independent of content auditing. An upstream refusal can still end the current Responses WebSocket on the next turn.'
      )}
    >
      {saved.isPending && <LoadingState />}
      {saved.isError && <ErrorState onRetry={() => void saved.refetch()} />}
      {saved.isSuccess && (
        <CyberSessionPolicyForm
          key={saved.data.config_version}
          saved={saved.data}
          onReload={() => void saved.refetch()}
          onClose={props.onClose}
        />
      )}
    </Dialog>
  )
}

function CyberSessionPolicyForm(props: {
  saved: CyberSessionPolicy
  onReload: () => void
  onClose: () => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const verification = useSecureVerification()
  const [stale, setStale] = useState(false)
  const invalidTTL = t('Enter a positive integer')
  const form = useForm({
    mode: 'onChange',
    resolver: zodResolver(
      z.object({
        enabled: z.boolean(),
        ttl_seconds: z
          .number({ error: invalidTTL })
          .int(invalidTTL)
          .min(1, invalidTTL)
          .max(props.saved.max_ttl_seconds, invalidTTL),
      })
    ),
    defaultValues: {
      enabled: props.saved.enabled,
      ttl_seconds: props.saved.ttl_seconds,
    },
  })
  const mutation = useMutation({
    mutationFn: async (request: CyberSessionPolicyUpdate) => {
      const proof = await verification.requestVerification({
        scope: 'moderation.cyber_session.update',
        context: request,
        title: t('Verify to save CyberPolicy session settings'),
        description: t(
          'Confirm your identity before accessing this sensitive action.'
        ),
      })
      if (!proof) return false
      await saveCyberSessionPolicy(request, proof.proof_token)
      return true
    },
    onSuccess: (completed) => {
      if (!completed) return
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
  const disabled = mutation.isPending || stale
  return (
    <Form {...form}>
      <form
        noValidate
        className='space-y-4'
        onSubmit={form.handleSubmit((policy) => {
          mutation.mutate({
            ...policy,
            expected_config_version: props.saved.config_version,
          })
        })}
      >
        {props.saved.legacy_instance_settings && (
          <p className='text-muted-foreground text-sm'>
            {t(
              'Saving a site policy replaces legacy instance settings. Instance-scoped blocks are not migrated.'
            )}
          </p>
        )}
        {!props.saved.cache_configured && (
          <p role='status' className='text-muted-foreground text-sm'>
            {t(
              'Cached session blocking requires shared Redis and an encryption secret.'
            )}
          </p>
        )}
        <FormField
          control={form.control}
          name='enabled'
          render={({ field }) => (
            <FormItem className='flex items-center justify-between gap-4'>
              <FormLabel>{t('Block sessions across requests')}</FormLabel>
              <FormControl>
                <Switch
                  checked={field.value}
                  onCheckedChange={field.onChange}
                  disabled={disabled}
                />
              </FormControl>
            </FormItem>
          )}
        />
        <FormField
          control={form.control}
          name='ttl_seconds'
          render={({ field }) => (
            <FormItem>
              <FormLabel>{t('Session block duration (seconds)')}</FormLabel>
              <FormControl>
                <Input
                  {...field}
                  type='number'
                  min={1}
                  max={props.saved.max_ttl_seconds}
                  step={1}
                  value={Number.isNaN(field.value) ? '' : field.value}
                  onChange={(event) =>
                    field.onChange(event.currentTarget.valueAsNumber)
                  }
                  disabled={disabled}
                />
              </FormControl>
              <FormMessage />
            </FormItem>
          )}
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
            <Button
              type='submit'
              disabled={
                disabled ||
                !form.formState.isValid ||
                (!form.formState.isDirty &&
                  !props.saved.legacy_instance_settings)
              }
            >
              {t('Save')}
            </Button>
          )}
        </div>
      </form>
      <SecureVerificationDialog {...verification.dialogProps} />
    </Form>
  )
}
