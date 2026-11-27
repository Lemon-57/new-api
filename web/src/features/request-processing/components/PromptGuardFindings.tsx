import { useTranslation } from 'react-i18next'

import { StaticDataTable } from '@/components/data-table'
import { Badge } from '@/components/ui/badge'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'

import type { PromptGuardIssueSummary } from '../moderation-audit-api'

export function PromptGuardFindings(props: {
  items: PromptGuardIssueSummary[]
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const statuses = {
    matched: t('Enabled'),
    disabled: t('Disabled'),
    unknown: t('Unrecognized'),
  }
  const levels = {
    low: t('Low'),
    medium: t('Medium'),
    high: t('High'),
    critical: t('Critical'),
  }
  const actions = { allow: t('Allow'), warn: t('Warn'), block: t('Block') }

  return (
    <section className='min-w-0 space-y-2'>
      <h3 className='text-sm font-medium'>{t('Scanner findings')}</h3>
      <StaticDataTable
        tableProps={{ 'aria-label': t('Scanner findings') }}
        data={props.items}
        getRowKey={(item) => item.category}
        emptyContent={t('No scanner categories reported.')}
        columns={[
          {
            id: 'category',
            header: t('Category'),
            cell: (item) => (
              <div className='max-w-72 min-w-36 space-y-1 whitespace-normal'>
                <p className='font-medium'>{t(item.title)}</p>
                <p className='text-muted-foreground text-xs'>
                  {t(item.description)}
                </p>
                {item.status === 'unknown' && (
                  <code className='text-muted-foreground text-xs'>
                    {item.category}
                  </code>
                )}
              </div>
            ),
          },
          {
            id: 'status',
            header: t('Status'),
            cell: (item) => (
              <Badge variant='outline'>{statuses[item.status]}</Badge>
            ),
          },
          {
            id: 'severity',
            header: t('Risk level'),
            cell: (item) => levels[item.severity],
          },
          {
            id: 'action',
            header: t('Scanner verdict'),
            cell: (item) => actions[item.action],
          },
          {
            id: 'score',
            header: t('Score'),
            cell: (item) =>
              item.score === undefined ? '—' : formatNumber(item.score, locale),
          },
        ]}
      />
    </section>
  )
}
