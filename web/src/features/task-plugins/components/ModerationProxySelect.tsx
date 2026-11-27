import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'

import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { NativeSelect, NativeSelectOption } from '@/components/ui/native-select'
import { useAuthStore } from '@/stores/auth-store'

import { MODERATION_PROXY_QUERY_KEY, listModerationProxies } from '../api'

export function ModerationProxySelect(props: {
  id: string
  label: string
  value: string
  disabled?: boolean
  onChange: (value: string) => void
}) {
  const { t } = useTranslation()
  const actor = useAuthStore((state) => state.auth.user?.id)
  const catalog = useQuery({
    queryKey: [...MODERATION_PROXY_QUERY_KEY, actor],
    queryFn: ({ signal }) => listModerationProxies(signal),
    gcTime: 0,
    meta: { errorToast: false },
  })
  const proxies = catalog.data?.proxies ?? []
  const missing =
    props.value !== '' && !proxies.some((proxy) => proxy.id === props.value)
  const descriptionId = `${props.id}-description`
  return (
    <Field>
      <FieldLabel htmlFor={props.id}>{props.label}</FieldLabel>
      <NativeSelect
        id={props.id}
        className='w-full'
        value={props.value}
        disabled={props.disabled || catalog.isPending || catalog.isError}
        aria-describedby={descriptionId}
        onChange={(event) => props.onChange(event.target.value)}
      >
        <NativeSelectOption value=''>
          {t('Custom URL or direct connection')}
        </NativeSelectOption>
        {missing && (
          <NativeSelectOption value={props.value} disabled>
            {catalog.isPending
              ? t('Loading')
              : t('Saved audit proxy unavailable')}
          </NativeSelectOption>
        )}
        {proxies.map((proxy) => (
          <NativeSelectOption key={proxy.id} value={proxy.id}>
            {proxy.name}
          </NativeSelectOption>
        ))}
      </NativeSelect>
      <FieldDescription id={descriptionId}>
        {catalog.isError
          ? t('Saved audit proxy unavailable')
          : t('Manage audit proxies from Request processing')}
      </FieldDescription>
    </Field>
  )
}
