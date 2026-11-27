import { useMutation } from '@tanstack/react-query'
import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Dialog } from '@/components/dialog'
import { PasswordInput } from '@/components/password-input'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'
import { handleServerError } from '@/lib/handle-server-error'

import {
  testModerationSample,
  type ModerationSampleTarget,
} from '../moderation-audit-api'
import { ModerationKeyStatuses } from './moderation-audit-health'

const maxSampleImageBytes = 8 * 1024 * 1024

function readSampleImage(file: File, signal: AbortSignal): Promise<string> {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted()
    const reader = new FileReader()
    const cancel = () => reader.abort()
    signal.addEventListener('abort', cancel, { once: true })
    reader.onloadend = () => {
      signal.removeEventListener('abort', cancel)
      if (signal.aborted) reject(signal.reason)
      else if (typeof reader.result === 'string') resolve(reader.result)
      else reject(new Error('Invalid parameters'))
    }
    reader.readAsDataURL(file)
  })
}

export function ModerationSampleDialog(props: {
  target: ModerationSampleTarget
  onClose: () => void
  onComplete?: () => void
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const score = new Intl.NumberFormat(locale, { maximumFractionDigits: 8 })
  const formId = useId()
  const [prompt, setPrompt] = useState('')
  const [temporaryKey, setTemporaryKey] = useState('')
  const [image, setImage] = useState<File>()
  const [invalidImage, setInvalidImage] = useState(false)
  const active = useRef<AbortController | null>(null)
  useEffect(() => () => active.current?.abort(), [])
  const sample = useMutation({
    mutationFn: async () => {
      const controller = new AbortController()
      active.current = controller
      try {
        const images = image
          ? [await readSampleImage(image, controller.signal)]
          : []
        let target = props.target
        if ('draft_config' in target && temporaryKey.trim()) {
          const keys =
            target.engine === 'typesafe'
              ? { typeSafeApiKey: temporaryKey.trim(), typeSafeApiKeys: [] }
              : { apiKey: temporaryKey.trim(), apiKeys: [] }
          target = {
            ...target,
            draft_config: { ...target.draft_config, ...keys },
          }
        }
        return await testModerationSample(
          { ...target, prompt, images },
          controller.signal
        )
      } finally {
        if (active.current === controller) active.current = null
      }
    },
    onSuccess: props.onComplete,
    onError: (error) => handleServerError(error, t('Probe failed')),
    gcTime: 0,
    meta: { errorToast: false },
  })
  const canRun = !invalidImage && (prompt.trim() !== '' || Boolean(image))
  const result = sample.data
  const audit = result?.audit_result
  const draft = 'draft_config' in props.target
  let noVerdict = t('Probe failed')
  if (result?.status === 'no_usable_key') noVerdict = t('No usable audit key')
  if (result?.status === 'no_auditable_text') {
    noVerdict = t('TypeSafe requires text to audit')
  }
  const categories = audit
    ? [
        ...new Set([
          ...Object.keys(audit.category_scores),
          ...Object.keys(audit.thresholds),
        ]),
      ].sort()
    : []
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) props.onClose()
      }}
      title={
        draft ? t('Test draft audit settings') : t('Test saved audit settings')
      }
      description={
        draft
          ? t(
              'Uses the current settings without saving. The gateway does not store the sample.'
            )
          : t(
              'Uses the saved engine and next available key. The gateway does not store the sample.'
            )
      }
      contentClassName='max-h-[85vh] sm:max-w-2xl'
      footer={
        <>
          <Button type='button' variant='outline' onClick={props.onClose}>
            {t('Close')}
          </Button>
          <Button
            type='submit'
            form={formId}
            disabled={!canRun || sample.isPending}
          >
            {sample.isPending && <Spinner aria-hidden='true' />}
            {t('Run')}
          </Button>
        </>
      }
    >
      <form
        id={formId}
        onSubmit={(event) => {
          event.preventDefault()
          if (canRun && !sample.isPending) sample.mutate()
        }}
      >
        <FieldGroup className='gap-3'>
          {draft && (
            <Field>
              <FieldLabel htmlFor={`${formId}-key`}>
                {t('Temporary audit key (optional)')}
              </FieldLabel>
              <PasswordInput
                id={`${formId}-key`}
                value={temporaryKey}
                autoComplete='off'
                maxLength={1024}
                disabled={sample.isPending}
                onChange={(event) => {
                  setTemporaryKey(event.target.value)
                  sample.reset()
                }}
              />
            </Field>
          )}
          <Field>
            <FieldLabel htmlFor={`${formId}-prompt`}>{t('Prompt')}</FieldLabel>
            <Textarea
              id={`${formId}-prompt`}
              value={prompt}
              disabled={sample.isPending}
              onChange={(event) => {
                setPrompt(event.target.value)
                sample.reset()
              }}
            />
          </Field>
          <Field data-invalid={invalidImage || undefined}>
            <FieldLabel htmlFor={`${formId}-image`}>{t('Image')}</FieldLabel>
            <Input
              id={`${formId}-image`}
              type='file'
              accept='image/*'
              aria-describedby={`${formId}-image-limit`}
              aria-invalid={invalidImage || undefined}
              disabled={sample.isPending}
              onChange={(event) => {
                const selected = event.target.files?.[0]
                const invalid = Boolean(
                  selected &&
                  (!selected.type.startsWith('image/') ||
                    selected.size > maxSampleImageBytes)
                )
                setInvalidImage(invalid)
                setImage(invalid ? undefined : selected)
                sample.reset()
              }}
            />
            <FieldDescription
              id={`${formId}-image-limit`}
              role={invalidImage ? 'alert' : undefined}
            >
              {t('Choose one image up to 8 MiB')}
            </FieldDescription>
          </Field>
        </FieldGroup>
      </form>
      {result && (
        <div className='mt-4 space-y-2 text-sm' role='status'>
          {result.key && (
            <p>
              {t('Key')} {formatNumber(result.key.slot, locale)}
              {result.key.status_code ? ` (${result.key.status_code})` : ''}
            </p>
          )}
          {Boolean(result.keys?.length) && (
            <div className='max-h-40 space-y-2 overflow-y-auto'>
              <ModerationKeyStatuses keys={result.keys} />
            </div>
          )}
          {result.input_truncated && <p>{t('Sample text was truncated')}</p>}
          {result.skipped_images > 0 && (
            <p>{t('Image not sent to the audit provider')}</p>
          )}
          {result.rules_version && (
            <p>
              {t('Audit rules version')}: {result.rules_version}
            </p>
          )}
          {audit ? (
            <>
              <Badge variant={audit.flagged ? 'destructive' : 'secondary'}>
                {audit.flagged ? t('Would block') : t('Would allow')}
              </Badge>
              {audit.actual_engine_model && (
                <p>
                  {t('Actual audit model')}: {audit.actual_engine_model}
                </p>
              )}
              <p>
                {t('Highest score')}: {score.format(audit.highest_score)}
                {audit.highest_category ? ` · ${audit.highest_category}` : ''}
              </p>
              {audit.matched_categories.length > 0 && (
                <p>
                  {t('Matched categories')}:{' '}
                  {audit.matched_categories.join(', ')}
                </p>
              )}
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('Category')}</TableHead>
                    <TableHead>{t('Score')}</TableHead>
                    <TableHead>{t('Threshold')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {categories.map((category) => (
                    <TableRow key={category}>
                      <TableCell>{category}</TableCell>
                      <TableCell>
                        {category in audit.category_scores
                          ? score.format(audit.category_scores[category])
                          : '—'}
                      </TableCell>
                      <TableCell>
                        {category in audit.thresholds
                          ? score.format(audit.thresholds[category])
                          : '—'}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </>
          ) : (
            <p>{noVerdict}</p>
          )}
        </div>
      )}
    </Dialog>
  )
}
