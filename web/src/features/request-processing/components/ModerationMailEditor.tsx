import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import { useForm, useWatch } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { z } from 'zod'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { CopyButton } from '@/components/copy-button'
import { HtmlContent } from '@/components/html-content'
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
import { Textarea } from '@/components/ui/textarea'
import {
  SecureVerificationDialog,
  useSecureVerification,
} from '@/features/auth/secure-verification'
import { computeSourceSha256 } from '@/features/task-plugins/lib/plugin-url'
import { handleServerError } from '@/lib/handle-server-error'
import {
  getServerErrorMessage,
  getServerErrorStatus,
} from '@/lib/server-error-message'

import {
  previewModerationMailTemplate,
  saveModerationMailTemplate,
  type ModerationMailTarget,
  type ModerationMailTemplate,
  type ModerationMailTemplateView,
} from '../moderation-mail-api'

export function ModerationMailEditor(props: {
  target: ModerationMailTarget
  saved: ModerationMailTemplateView
  onReload: () => void
  onSaved: (view: ModerationMailTemplateView) => void
}) {
  const { t } = useTranslation()
  const verification = useSecureVerification()
  const [stale, setStale] = useState(false)
  const [restoreOpen, setRestoreOpen] = useState(false)
  const sizeError = t(
    'Email templates need a subject and HTML body within the limits.'
  )
  const form = useForm({
    mode: 'onChange',
    resolver: zodResolver(
      z.object({
        subject: z
          .string()
          .refine(
            (value) =>
              Boolean(value.trim()) &&
              !value.includes('\0') &&
              [...value].length <= props.saved.max_subject,
            sizeError
          ),
        html: z
          .string()
          .refine(
            (value) =>
              Boolean(value.trim()) &&
              !value.includes('\0') &&
              new TextEncoder().encode(value).length <= props.saved.max_html,
            sizeError
          ),
      })
    ),
    defaultValues: props.saved.template,
  })
  const draft = useWatch({ control: form.control })
  const preview = useMutation({
    mutationFn: (source: ModerationMailTemplate) =>
      previewModerationMailTemplate(props.target, source),
    meta: { errorToast: false },
  })
  const save = useMutation({
    mutationFn: async (template: ModerationMailTemplate | null) => {
      const digest = template
        ? await computeSourceSha256(`${template.subject}\0${template.html}`)
        : ''
      if (digest === null) {
        throw new Error(t('Use a secure browser connection to save templates.'))
      }
      const intent = {
        ...props.target,
        expected_config_version: props.saved.config_version,
      }
      const proof = await verification.requestVerification({
        scope: 'moderation.mail_templates.update',
        context: { ...intent, template_digest: digest },
        title: t('Verify to change moderation email templates'),
        description: t(
          'Confirm your identity before accessing this sensitive action.'
        ),
      })
      if (!proof) return undefined
      return saveModerationMailTemplate(
        { ...intent, template },
        proof.proof_token
      )
    },
    onSuccess: (response) => {
      if (response) props.onSaved(response)
    },
    onError: (error) => {
      if (getServerErrorStatus(error) === 409) setStale(true)
      handleServerError(error)
    },
  })
  const currentPreview =
    preview.variables?.subject === draft.subject &&
    preview.variables?.html === draft.html
  const displayedPreview = currentPreview ? preview.data : undefined
  const email =
    displayedPreview ??
    (!form.formState.isDirty ? props.saved.preview : undefined)
  return (
    <Form {...form}>
      <form
        noValidate
        className='space-y-4'
        onSubmit={form.handleSubmit((template) => {
          if (!stale && !save.isPending && form.formState.isDirty) {
            save.mutate(template)
          }
        })}
      >
        <div className='grid gap-4 lg:grid-cols-2'>
          <div className='min-w-0 space-y-4'>
            <FormField
              control={form.control}
              name='subject'
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('Subject')}</FormLabel>
                  <FormControl>
                    <Input {...field} disabled={save.isPending} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name='html'
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('HTML body')}</FormLabel>
                  <FormControl>
                    <Textarea
                      {...field}
                      className='min-h-48 font-mono'
                      spellCheck={false}
                      disabled={save.isPending}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <div>
              <p className='text-muted-foreground text-sm'>
                {t('Template variables:')}
              </p>
              <div className='mt-1 flex flex-wrap gap-1'>
                {props.saved.placeholders.map((name) => (
                  <CopyButton
                    key={name}
                    value={`{{${name}}}`}
                    size='sm'
                    className='font-mono text-xs'
                    aria-label={`{{${name}}}`}
                  >
                    {`{{${name}}}`}
                  </CopyButton>
                ))}
              </div>
            </div>
          </div>
          <div
            className='min-w-0 space-y-2 rounded-md border p-3'
            aria-live='polite'
          >
            <p className='text-sm font-medium'>{t('Email preview')}</p>
            {email && (
              <>
                <p className='text-sm break-words'>{email.subject}</p>
                <HtmlContent
                  variant='sandboxed'
                  title={t('Email preview')}
                  content={email.html}
                  className='min-h-48 rounded border bg-white'
                />
              </>
            )}
            {currentPreview && preview.isError && (
              <p role='alert' className='text-destructive text-sm'>
                {getServerErrorMessage(preview.error)}
              </p>
            )}
          </div>
        </div>
        <div className='flex flex-wrap justify-end gap-2'>
          <Button
            type='button'
            variant='outline'
            disabled={preview.isPending || save.isPending}
            onClick={() => preview.mutate(form.getValues())}
          >
            {t('Preview')}
          </Button>
          <Button
            type='button'
            variant='outline'
            disabled={!props.saved.is_custom || save.isPending || stale}
            onClick={() => setRestoreOpen(true)}
          >
            {t('Restore defaults')}
          </Button>
          {stale ? (
            <Button type='button' onClick={props.onReload}>
              {t('Retry')}
            </Button>
          ) : (
            <Button
              type='submit'
              disabled={
                save.isPending ||
                !form.formState.isValid ||
                !form.formState.isDirty
              }
            >
              {t('Save')}
            </Button>
          )}
        </div>
      </form>
      <ConfirmDialog
        open={restoreOpen}
        onOpenChange={setRestoreOpen}
        title={t('Restore defaults')}
        desc={t(
          'Remove this site template override. Saved instance templates are kept.'
        )}
        confirmText={t('Restore defaults')}
        handleConfirm={() => {
          setRestoreOpen(false)
          save.mutate(null)
        }}
      />
      <SecureVerificationDialog {...verification.dialogProps} />
    </Form>
  )
}
