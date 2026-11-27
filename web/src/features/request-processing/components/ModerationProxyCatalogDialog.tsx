import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Dialog } from '@/components/dialog'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Button } from '@/components/ui/button'
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import {
  MODERATION_PROXY_QUERY_KEY,
  listModerationProxies,
  saveModerationProxies,
  type ModerationProxyCatalog,
} from '@/features/task-plugins/api'
import { REQUEST_PLUGIN_INSTANCES_QUERY_KEY } from '@/features/task-plugins/lib/request-plugins'
import { handleServerError } from '@/lib/handle-server-error'
import { useAuthStore } from '@/stores/auth-store'

type ProxyDraft = {
  key: string
  id?: string
  name: string
  in_use: boolean
  url: string
}

export function ModerationProxyCatalogDialog(props: { onClose: () => void }) {
  const { t } = useTranslation()
  const actor = useAuthStore((state) => state.auth.user?.id)
  const queryClient = useQueryClient()
  const queryKey = [...MODERATION_PROXY_QUERY_KEY, actor]
  const catalog = useQuery({
    queryKey,
    queryFn: ({ signal }) => listModerationProxies(signal),
    gcTime: 0,
    meta: { errorToast: false },
  })
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) props.onClose()
      }}
      title={t('Saved audit proxies')}
      description={t(
        'Select saved proxies independently for each audit engine'
      )}
    >
      {catalog.isPending && <LoadingState />}
      {catalog.isError && <ErrorState onRetry={() => void catalog.refetch()} />}
      {catalog.isSuccess && (
        <ModerationProxyCatalogForm
          catalog={catalog.data}
          onClose={props.onClose}
          onSaved={(saved) => {
            queryClient.setQueryData(queryKey, saved)
            void queryClient.invalidateQueries({
              queryKey: REQUEST_PLUGIN_INSTANCES_QUERY_KEY,
            })
            props.onClose()
          }}
        />
      )}
    </Dialog>
  )
}

function ModerationProxyCatalogForm(props: {
  catalog: ModerationProxyCatalog
  onClose: () => void
  onSaved: (catalog: ModerationProxyCatalog) => void
}) {
  const { t } = useTranslation()
  const formId = useId()
  const nextKey = useRef(0)
  const [version] = useState(props.catalog.config_version)
  const [drafts, setDrafts] = useState<ProxyDraft[]>(() =>
    props.catalog.proxies.map((proxy) => ({
      ...proxy,
      key: proxy.id,
      url: '',
    }))
  )
  const save = useMutation({
    mutationFn: saveModerationProxies,
    onSuccess: props.onSaved,
    onError: (error) => handleServerError(error),
    gcTime: 0,
    meta: { errorToast: false },
  })
  const valid = drafts.every(
    (draft) => draft.name.trim() && (draft.id || draft.url.trim())
  )
  const change = (
    key: string,
    values: Partial<Pick<ProxyDraft, 'name' | 'url'>>
  ) => {
    setDrafts((current) =>
      current.map((draft) =>
        draft.key === key ? { ...draft, ...values } : draft
      )
    )
  }
  return (
    <form
      className='space-y-3'
      onSubmit={(event) => {
        event.preventDefault()
        if (valid && !save.isPending) {
          save.mutate({
            expected_config_version: version,
            proxies: drafts.map((draft) => ({
              id: draft.id,
              name: draft.name.trim(),
              url: draft.url.trim() || undefined,
            })),
          })
        }
      }}
    >
      {drafts.map((draft) => {
        return (
          <FieldGroup
            key={draft.key}
            role='group'
            aria-label={draft.name || undefined}
            className='gap-3 rounded-md border p-3'
          >
            <Field>
              <FieldLabel htmlFor={`${formId}-${draft.key}-name`}>
                {t('Name')}
              </FieldLabel>
              <Input
                id={`${formId}-${draft.key}-name`}
                value={draft.name}
                maxLength={64}
                disabled={save.isPending}
                onChange={(event) =>
                  change(draft.key, { name: event.target.value })
                }
              />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${formId}-${draft.key}-url`}>
                {t('Proxy URL')}
              </FieldLabel>
              <Input
                id={`${formId}-${draft.key}-url`}
                type='password'
                autoComplete='off'
                value={draft.url}
                maxLength={2048}
                disabled={save.isPending}
                placeholder={
                  draft.id
                    ? t('Leave blank to keep the current proxy URL')
                    : undefined
                }
                onChange={(event) =>
                  change(draft.key, { url: event.target.value })
                }
              />
            </Field>
            {draft.in_use && (
              <FieldDescription>
                {t(
                  'Disconnect this proxy from all audit engines before deleting it'
                )}
              </FieldDescription>
            )}
            <div className='flex flex-wrap gap-2'>
              <Button
                type='button'
                variant='outline'
                size='sm'
                aria-label={
                  draft.name
                    ? t('Delete {{name}}', { name: draft.name })
                    : t('Remove')
                }
                disabled={draft.in_use || save.isPending}
                onClick={() =>
                  setDrafts((current) =>
                    current.filter((item) => item.key !== draft.key)
                  )
                }
              >
                {t('Remove')}
              </Button>
            </div>
          </FieldGroup>
        )
      })}
      <div className='flex flex-wrap justify-end gap-2'>
        <Button
          type='button'
          variant='outline'
          className='me-auto'
          disabled={save.isPending || drafts.length >= 64}
          onClick={() => {
            nextKey.current++
            const draft = {
              key: `new-${nextKey.current}`,
              name: '',
              in_use: false,
              url: '',
            }
            setDrafts((current) => [...current, draft])
          }}
        >
          {t('Add proxy')}
        </Button>
        <Button
          type='button'
          variant='outline'
          disabled={save.isPending}
          onClick={props.onClose}
        >
          {t('Cancel')}
        </Button>
        <Button type='submit' disabled={!valid || save.isPending}>
          {t('Save')}
        </Button>
      </div>
    </form>
  )
}
