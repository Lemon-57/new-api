import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Dialog } from '@/components/dialog'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { MODERATION_PROXY_QUERY_KEY } from '@/features/task-plugins/api'
import { REQUEST_PLUGIN_INSTANCES_QUERY_KEY } from '@/features/task-plugins/lib/request-plugins'
import { toIntlLocale } from '@/i18n/languages'
import { useAuthStore } from '@/stores/auth-store'

import {
  readModerationMailTemplate,
  type ModerationMailEvent,
  type ModerationMailLocale,
} from '../moderation-mail-api'
import { ModerationMailEditor } from './ModerationMailEditor'

export function ModerationMailDialog(props: { onClose: () => void }) {
  const { t, i18n } = useTranslation()
  const actor = useAuthStore((state) => state.auth.user?.id)
  const queryClient = useQueryClient()
  const [event, setEvent] = useState<ModerationMailEvent>(
    'content_moderation.violation_notice'
  )
  const [locale, setLocale] = useState<ModerationMailLocale>(() => {
    const current = toIntlLocale(i18n.resolvedLanguage || i18n.language)
    if (current === 'zh-CN' || current === 'zh-TW') return current
    return 'en'
  })
  const queryKey = ['moderation-mail-template', actor, event, locale]
  const saved = useQuery({
    queryKey,
    queryFn: ({ signal }) =>
      readModerationMailTemplate({ event, locale }, signal),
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
      title={t('Moderation email templates')}
      description={t(
        'Site templates apply by event and language. Previews use sample data and never send email.'
      )}
      contentClassName='sm:max-w-4xl'
    >
      <div className='mb-4 grid gap-3 sm:grid-cols-2'>
        <div className='grid gap-2'>
          <Label htmlFor='moderation-mail-event'>
            {t('Notification event')}
          </Label>
          <Select
            value={event}
            onValueChange={(value) => {
              if (value) setEvent(value)
            }}
          >
            <SelectTrigger id='moderation-mail-event' className='w-full'>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='content_moderation.violation_notice'>
                {t('Content audit notice')}
              </SelectItem>
              <SelectItem value='content_moderation.account_disabled'>
                {t('Account suspended by content moderation')}
              </SelectItem>
              <SelectItem value='content_moderation.cyber_policy_notice'>
                {t('Upstream cyber policy block')}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className='grid gap-2'>
          <Label htmlFor='moderation-mail-locale'>{t('Language')}</Label>
          <Select
            value={locale}
            onValueChange={(value) => {
              if (value) setLocale(value)
            }}
          >
            <SelectTrigger id='moderation-mail-locale' className='w-full'>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='en'>{t('English')}</SelectItem>
              <SelectItem value='zh-CN'>{t('Chinese')}</SelectItem>
              <SelectItem value='zh-TW'>{t('Traditional Chinese')}</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
      {saved.isPending && <LoadingState />}
      {saved.isError && <ErrorState onRetry={() => void saved.refetch()} />}
      {saved.isSuccess && (
        <ModerationMailEditor
          key={`${event}:${locale}:${saved.data.config_version}`}
          target={{ event, locale }}
          saved={saved.data}
          onReload={() => void saved.refetch()}
          onSaved={(response) => {
            queryClient.setQueryData(queryKey, response)
            void queryClient.invalidateQueries({
              queryKey: REQUEST_PLUGIN_INSTANCES_QUERY_KEY,
            })
            void queryClient.invalidateQueries({
              queryKey: MODERATION_PROXY_QUERY_KEY,
            })
          }}
        />
      )}
    </Dialog>
  )
}
