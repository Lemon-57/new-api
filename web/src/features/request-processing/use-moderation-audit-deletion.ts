import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { getServerErrorStatus } from '@/lib/server-error-message'

import {
  deleteModerationAuditRecords,
  previewModerationAuditDelete,
  type ModerationDeleteTarget,
} from './moderation-audit-api'

const selectionLimit = 500

export function useModerationAuditDeletion(onDeleted: () => Promise<void>) {
  const { t } = useTranslation()
  const [selected, setSelected] = useState<Set<number>>(() => new Set())
  const [target, setTarget] = useState<ModerationDeleteTarget | null>(null)
  const preview = useMutation({
    mutationFn: previewModerationAuditDelete,
    gcTime: 0,
    onSuccess: (result, filter) => {
      if (result.matched_count === 0) {
        toast.info(t('No audit records match this deletion preview.'))
        return
      }
      setTarget({ filter, preview: result })
    },
  })
  const remove = useMutation({
    mutationFn: deleteModerationAuditRecords,
    gcTime: 0,
    onSuccess: async (result) => {
      setSelected(new Set())
      setTarget(null)
      if (result.complete) {
        toast.success(
          t('Deleted {{count}} audit record(s).', {
            count: result.deleted_events,
          })
        )
      } else {
        toast.warning(t('Some audit records were not deleted. Preview again.'))
      }
      await onDeleted()
    },
    onError: (error) => {
      if (getServerErrorStatus(error) === 409) setTarget(null)
    },
  })

  function select(ids: number[], checked: boolean): void {
    setSelected((current) => {
      const next = new Set(current)
      for (const id of ids) {
        if (!checked) next.delete(id)
        else if (next.size < selectionLimit) next.add(id)
      }
      return next
    })
  }

  return {
    selected,
    target,
    setTarget,
    select,
    atSelectionLimit: selected.size >= selectionLimit,
    clearSelection: () => setSelected(new Set()),
    preview: preview.mutate,
    busy: preview.isPending || remove.isPending,
    removing: remove.isPending,
    confirm: () => {
      if (target) remove.mutate(target)
    },
  }
}
