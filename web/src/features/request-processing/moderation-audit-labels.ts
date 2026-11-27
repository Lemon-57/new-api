import { useTranslation } from 'react-i18next'

import type { PromptGuardJobState } from './moderation-audit-api'

export function usePromptGuardJobLabels(): Record<PromptGuardJobState, string> {
  const { t } = useTranslation()
  return {
    staging: t('Preparing payload'),
    queued: t('Queued'),
    processing: t('Running'),
    retry: t('Waiting to retry'),
    done: t('Completed'),
    failed: t('Failed'),
  }
}

export function useModerationDecisionLabels(): Record<string, string> {
  const { t } = useTranslation()
  return {
    hit: t('All hits'),
    local_block: t('All local blocks'),
    audit_error: t('All errors'),
    blocked: t('Blocked'),
    flagged: t('Flagged'),
    observed_hit: t('Observed hit'),
    hash_block: t('Risk hash match'),
    cyber_policy: t('Upstream cyber policy block'),
    allowed: t('Allowed'),
    error: t('Error'),
    skipped: t('Skipped'),
  }
}

export function useModerationStageLabels(): Record<string, string> {
  const { t } = useTranslation()
  return {
    ingress: t('Request'),
    first_turn: t('First WebSocket turn'),
    subsequent_turn: t('Subsequent WebSocket turn'),
    reply: t('Response'),
    upstream: t('Upstream'),
  }
}
