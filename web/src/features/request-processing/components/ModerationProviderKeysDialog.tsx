import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useForm, useWatch } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'

import { Dialog } from '@/components/dialog'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Textarea } from '@/components/ui/textarea'
import {
  SecureVerificationDialog,
  useSecureVerification,
} from '@/features/auth/secure-verification'
import {
  MODERATION_PROXY_QUERY_KEY,
  listModerationProviderKeys,
  saveModerationProviderKeys,
  type ModerationProviderEngine,
  type ModerationProviderKeyDirectory,
  type ModerationProviderKeyUpdate,
} from '@/features/task-plugins/api'
import { computeSourceSha256 } from '@/features/task-plugins/lib/plugin-url'
import { REQUEST_PLUGIN_INSTANCES_QUERY_KEY } from '@/features/task-plugins/lib/request-plugins'
import type { RequestPluginInstance } from '@/features/task-plugins/types'
import { handleServerError } from '@/lib/handle-server-error'
import { getServerErrorStatus } from '@/lib/server-error-message'
import { useAuthStore } from '@/stores/auth-store'

const emptyDigest =
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

function enteredKeys(value: string): string[] {
  return [
    ...new Set(
      value
        .split(/\r\n?|\n/u)
        .map((key) => key.trim())
        .filter(Boolean)
    ),
  ]
}

export function ModerationProviderKeysDialog(props: {
  instance: RequestPluginInstance
  onClose: () => void
}) {
  const { t } = useTranslation()
  const actor = useAuthStore((state) => state.auth.user?.id)
  const [engine, setEngine] = useState<ModerationProviderEngine>(
    props.instance.config?.engine === 'typesafe' ? 'typesafe' : 'openai'
  )
  const saved = useQuery({
    queryKey: ['moderation-provider-keys', actor, props.instance.id],
    queryFn: ({ signal }) =>
      listModerationProviderKeys(props.instance.id, signal),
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
      title={t('Manage Keys')}
      description={props.instance.name}
    >
      {saved.isPending && <LoadingState />}
      {saved.isError && <ErrorState onRetry={() => void saved.refetch()} />}
      {saved.isSuccess && (
        <KeyEditor
          key={`${engine}:${saved.data.config_version}`}
          instanceId={props.instance.id}
          engine={engine}
          saved={saved.data}
          onEngineChange={setEngine}
          onReload={() => void saved.refetch()}
          onClose={props.onClose}
        />
      )}
    </Dialog>
  )
}

function KeyEditor(props: {
  instanceId: string
  engine: ModerationProviderEngine
  saved: ModerationProviderKeyDirectory
  onEngineChange: (engine: ModerationProviderEngine) => void
  onReload: () => void
  onClose: () => void
}) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const verification = useSecureVerification()
  const [stale, setStale] = useState(false)
  const [deleteHashes, setDeleteHashes] = useState<string[]>([])
  const profile = props.saved.engines[props.engine]
  const form = useForm({
    mode: 'onChange',
    resolver: zodResolver(
      z.object({
        mode: z.enum(['append', 'replace', 'clear']),
        keys: z.string().refine((value) => {
          const keys = enteredKeys(value)
          return (
            keys.length <= 100 &&
            keys.every((key) => key.length <= 1024 && /^[!-~]+$/u.test(key))
          )
        }, t('Invalid parameters')),
      })
    ),
    defaultValues: { mode: 'append' as const, keys: '' },
  })
  const mode = useWatch({ control: form.control, name: 'mode' })
  const hasKeys =
    enteredKeys(useWatch({ control: form.control, name: 'keys' })).length > 0
  const mutation = useMutation({
    mutationFn: async (request: ModerationProviderKeyUpdate) => {
      const { keys, ...intent } = request
      const digest = keys.length
        ? await computeSourceSha256(keys.join('\0'))
        : emptyDigest
      if (digest === null) {
        throw new Error(t('Use a secure browser connection to save new keys.'))
      }
      const proof = await verification.requestVerification({
        scope: 'moderation.provider_keys.update',
        context: { ...intent, key_digest: digest },
        title: t('Verify to change audit keys'),
        description: t(
          'Confirm your identity before accessing this sensitive action.'
        ),
      })
      if (!proof) return false
      await saveModerationProviderKeys(request, proof.proof_token)
      return true
    },
    gcTime: 0,
    onSuccess: (completed) => {
      if (!completed) return
      form.reset()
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
  const disabled = stale || mutation.isPending
  let hasChange = !profile.locked && (hasKeys || deleteHashes.length > 0)
  if (mode === 'clear') hasChange = profile.keys.length > 0 || profile.locked
  if (mode === 'replace') hasChange = hasKeys
  const canSave = !disabled && form.formState.isValid && hasChange
  return (
    <Form {...form}>
      <form
        className='space-y-4'
        onSubmit={form.handleSubmit((values) => {
          if (!canSave) return
          mutation.mutate({
            expected_config_version: props.saved.config_version,
            instance_id: props.instanceId,
            engine: props.engine,
            mode: values.mode,
            keys: values.mode === 'clear' ? [] : enteredKeys(values.keys),
            delete_hashes:
              values.mode === 'append' ? [...deleteHashes].sort() : [],
          })
        })}
      >
        <Tabs
          value={props.engine}
          onValueChange={(value) => {
            if (!disabled && (value === 'openai' || value === 'typesafe')) {
              props.onEngineChange(value)
            }
          }}
        >
          <TabsList aria-label={t('Engine')}>
            <TabsTrigger value='openai' disabled={disabled}>
              OpenAI
            </TabsTrigger>
            <TabsTrigger value='typesafe' disabled={disabled}>
              TypeSafe
            </TabsTrigger>
          </TabsList>
        </Tabs>
        {profile.locked ? (
          <p role='status' className='text-muted-foreground text-sm'>
            {t('Saved keys cannot be read. Replace or clear them to proceed.')}
          </p>
        ) : null}
        {!profile.locked && profile.keys.length === 0 && (
          <p className='text-muted-foreground text-sm'>{t('No Data')}</p>
        )}
        {!profile.locked && profile.keys.length > 0 && (
          <ul className='max-h-40 space-y-2 overflow-y-auto'>
            {profile.keys.map((key) => (
              <li key={key.fingerprint}>
                <div className='flex items-center gap-2 text-sm'>
                  <Checkbox
                    id={`moderation-key-${key.fingerprint}`}
                    checked={
                      mode === 'append' &&
                      deleteHashes.includes(key.fingerprint)
                    }
                    disabled={disabled || mode !== 'append'}
                    onCheckedChange={(checked) =>
                      setDeleteHashes((current) =>
                        checked
                          ? [...current, key.fingerprint]
                          : current.filter((value) => value !== key.fingerprint)
                      )
                    }
                  />
                  <Label
                    htmlFor={`moderation-key-${key.fingerprint}`}
                    className='font-mono'
                  >
                    {t('Remove key {{key}}', { key: key.masked })}
                  </Label>
                </div>
              </li>
            ))}
          </ul>
        )}
        <FormField
          control={form.control}
          name='mode'
          render={({ field }) => (
            <FormItem>
              <FormLabel>{t('Action')}</FormLabel>
              <Select
                value={field.value}
                onValueChange={(value) => {
                  field.onChange(value)
                  if (value === 'clear') {
                    form.setValue('keys', '', { shouldValidate: true })
                  }
                }}
                disabled={disabled}
              >
                <FormControl>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                </FormControl>
                <SelectContent>
                  <SelectItem value='append' disabled={profile.locked}>
                    {t('Add or remove selected keys')}
                  </SelectItem>
                  <SelectItem value='replace'>
                    {t('Replace all keys')}
                  </SelectItem>
                  <SelectItem value='clear'>{t('Clear all keys')}</SelectItem>
                </SelectContent>
              </Select>
            </FormItem>
          )}
        />
        {mode !== 'clear' && (
          <FormField
            control={form.control}
            name='keys'
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('New API keys (one per line)')}</FormLabel>
                <FormControl>
                  <Textarea
                    {...field}
                    autoComplete='off'
                    spellCheck={false}
                    maxLength={102500}
                    disabled={disabled}
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
        )}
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
              disabled={!canSave}
              variant={mode === 'clear' ? 'destructive' : 'default'}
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
