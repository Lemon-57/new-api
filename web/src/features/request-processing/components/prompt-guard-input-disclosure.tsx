import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { Button } from '@/components/ui/button'
import {
  SecureVerificationDialog,
  useSecureVerification,
} from '@/features/auth/secure-verification'
import { handleServerError } from '@/lib/handle-server-error'
import { AuthOperationError } from '@/lib/secure-verification'

import { readPromptGuardAuditInput } from '../moderation-audit-api'

export function PromptGuardInputDisclosure(props: { id: number }) {
  const { t } = useTranslation()
  const inputId = useId()
  const verification = useSecureVerification()
  const request = useRef<AbortController | null>(null)
  const [input, setInput] = useState<string | null>(null)
  const [pending, setPending] = useState(false)

  useEffect(() => () => request.current?.abort(), [])

  const reveal = async () => {
    if (request.current) return
    const current = new AbortController()
    request.current = current
    setPending(true)
    try {
      const proof = await verification.requestVerification({
        scope: 'prompt_audit.input.read',
        context: { audit_id: props.id },
        title: t('Verify to view full prompt'),
        description: t('Confirm your identity to view the stored prompt.'),
      })
      if (!proof || current.signal.aborted) return
      const text = await readPromptGuardAuditInput(
        props.id,
        proof.proof_token,
        current.signal
      )
      if (!current.signal.aborted) setInput(text)
    } catch (error) {
      if (!current.signal.aborted) {
        handleServerError(AuthOperationError.from(error))
      }
    } finally {
      if (!current.signal.aborted) {
        request.current = null
        setPending(false)
      }
    }
  }

  return (
    <div className='space-y-2'>
      <Button
        type='button'
        variant='outline'
        size='sm'
        aria-expanded={input !== null}
        aria-controls={inputId}
        disabled={pending}
        onClick={() => {
          if (input !== null) setInput(null)
          else void reveal()
        }}
      >
        {input === null ? t('Show full prompt') : t('Hide full prompt')}
      </Button>
      <div id={inputId} hidden={input === null}>
        {input !== null && (
          <p className='bg-muted rounded-md p-3 text-sm break-words whitespace-pre-wrap'>
            {input}
          </p>
        )}
      </div>
      <SecureVerificationDialog {...verification.dialogProps} />
    </div>
  )
}
