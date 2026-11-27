import { useTranslation } from 'react-i18next'

import { Field, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'

import type { ModerationAuditFilters } from '../moderation-audit-api'
import {
  useModerationDecisionLabels,
  useModerationStageLabels,
} from '../moderation-audit-labels'

export function ModerationAuditFilterBar(props: {
  value: ModerationAuditFilters
  onChange: (value: ModerationAuditFilters) => void
  promptGuardOnly?: boolean
  canSearch?: boolean
}) {
  const { t } = useTranslation()
  const decisions = useModerationDecisionLabels()
  const stages = useModerationStageLabels()
  const selectOptions = [
    { key: 'decision' as const, title: t('Audit result'), items: decisions },
    {
      key: 'stage' as const,
      title: t('Stage'),
      items: stages,
    },
    {
      key: 'engine' as const,
      title: t('Engine'),
      items: {
        openai: 'OpenAI',
        typesafe: 'TypeSafe',
        prompt_guard: 'Prompt Guard',
      },
    },
    {
      key: 'risk_level' as const,
      title: t('Risk level'),
      items: {
        low: t('Low'),
        medium: t('Medium'),
        high: t('High'),
        critical: t('Critical'),
      },
    },
  ]
  const textFields = [
    { key: 'request_id' as const, title: t('Request ID'), maxLength: 128 },
    { key: 'instance_id' as const, title: t('Instance ID'), maxLength: 128 },
    { key: 'group_name' as const, title: t('Group'), maxLength: 64 },
    { key: 'endpoint' as const, title: t('Endpoint'), maxLength: 192 },
    { key: 'model' as const, title: t('Model'), maxLength: 128 },
    { key: 'category' as const, title: t('Primary match'), maxLength: 128 },
    {
      key: 'prompt_hash' as const,
      title: t('Prompt fingerprint'),
      maxLength: 64,
    },
    {
      key: 'keyword' as const,
      title: t('Search redacted excerpts'),
      maxLength: 128,
    },
  ]
  const numberFields = [
    { key: 'user_id' as const, title: t('User ID') },
    { key: 'api_key_id' as const, title: t('Token ID') },
  ]

  return (
    <div className='grid gap-3 sm:grid-cols-2 lg:grid-cols-4'>
      {props.canSearch && (
        <Field className='sm:col-span-2 lg:col-span-4'>
          <FieldLabel htmlFor='moderation-search'>
            {t('Search audit records')}
          </FieldLabel>
          <Input
            id='moderation-search'
            type='search'
            autoComplete='off'
            maxLength={128}
            placeholder={t('Request ID, email, token name, model or excerpt')}
            value={props.value.search ?? ''}
            onChange={(event) =>
              props.onChange({ ...props.value, search: event.target.value })
            }
          />
        </Field>
      )}
      {textFields.map((item) => (
        <Field key={item.key}>
          <FieldLabel htmlFor={`moderation-${item.key}`}>
            {item.title}
          </FieldLabel>
          <Input
            id={`moderation-${item.key}`}
            maxLength={item.maxLength}
            value={props.value[item.key] ?? ''}
            onChange={(event) =>
              props.onChange({ ...props.value, [item.key]: event.target.value })
            }
          />
        </Field>
      ))}
      {numberFields.map((item) => (
        <Field key={item.key}>
          <FieldLabel htmlFor={`moderation-${item.key}`}>
            {item.title}
          </FieldLabel>
          <Input
            id={`moderation-${item.key}`}
            type='number'
            min={1}
            step={1}
            value={props.value[item.key] ?? ''}
            onChange={(event) =>
              props.onChange({
                ...props.value,
                [item.key]: event.target.valueAsNumber || undefined,
              })
            }
          />
        </Field>
      ))}
      {selectOptions
        .filter((option) => !props.promptGuardOnly || option.key !== 'engine')
        .map((option) => (
          <Field key={option.key}>
            <FieldLabel htmlFor={`moderation-${option.key}`}>
              {option.title}
            </FieldLabel>
            <Select
              value={props.value[option.key] ?? 'all'}
              items={[
                { value: 'all', label: t('All') },
                ...Object.entries(option.items).map(([value, label]) => ({
                  value,
                  label,
                })),
              ]}
              onValueChange={(value) =>
                props.onChange({
                  ...props.value,
                  [option.key]:
                    value === 'all' ? undefined : (value ?? undefined),
                })
              }
            >
              <SelectTrigger id={`moderation-${option.key}`} className='w-full'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value='all'>{t('All')}</SelectItem>
                  {Object.entries(option.items).map(([value, label]) => (
                    <SelectItem key={value} value={value}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </Field>
        ))}
      {(
        [
          { key: 'start', title: t('Start Time') },
          { key: 'end', title: t('End Time') },
        ] as const
      ).map((item) => (
        <Field key={item.key}>
          <FieldLabel htmlFor={`moderation-${item.key}`}>
            {item.title}
          </FieldLabel>
          <Input
            id={`moderation-${item.key}`}
            type='datetime-local'
            onChange={(event) => {
              const parsed = Date.parse(event.target.value)
              props.onChange({
                ...props.value,
                [item.key]: Number.isFinite(parsed)
                  ? Math.floor(parsed / 1000)
                  : undefined,
              })
            }}
          />
        </Field>
      ))}
    </div>
  )
}
