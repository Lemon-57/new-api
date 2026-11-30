/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import {
  ArrowDown,
  ArrowUp,
  KeyRound,
  Pencil,
  Play,
  Plus,
  Trash2,
} from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { SectionPageLayout } from '@/components/layout'
import { LoadingState } from '@/components/loading-state'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { getEnabledModels, getGroups } from '@/features/channels/api'
import { NodeSyncIndicator } from '@/features/system-info/components/node-sync-indicator'
import {
  MODERATION_PROXY_QUERY_KEY,
  type RequestPluginConfig,
  type RequestPluginConfigUpdate,
  listRequestPluginInstances,
  listRequestPluginOptions,
  saveModerationRiskControl,
  saveRequestPluginInstances,
} from '@/features/task-plugins/api'
import { PluginIcon } from '@/features/task-plugins/components/plugin-icon'
import { PluginScopeSummary } from '@/features/task-plugins/components/plugin-scope-summary'
import { RequestPluginDryRunDialog } from '@/features/task-plugins/components/request-plugin-dry-run-dialog'
import { RequestPluginInstanceEditor } from '@/features/task-plugins/components/request-plugin-instance-editor'
import { localizedPluginName } from '@/features/task-plugins/lib/plugin-name'
import { pluginScopeNeedsReview } from '@/features/task-plugins/lib/plugin-scope'
import {
  REQUEST_PLUGIN_INSTANCES_QUERY_KEY,
  REQUEST_PLUGIN_OPTIONS_QUERY_KEY,
} from '@/features/task-plugins/lib/request-plugins'
import type { RequestPluginInstance } from '@/features/task-plugins/types'
import {
  getServerErrorMessage,
  getServerErrorStatus,
  requireServerSuccess,
} from '@/lib/server-error-message'

import { CyberSessionPolicyDialog } from './components/CyberSessionPolicyDialog'
import { ModerationAllowlistDialog } from './components/ModerationAllowlistDialog'
import { ModerationMailDialog } from './components/ModerationMailDialog'
import { ModerationProviderKeysDialog } from './components/ModerationProviderKeysDialog'
import { ModerationProxyCatalogDialog } from './components/ModerationProxyCatalogDialog'
import { SitePromptGuardDialog } from './components/SitePromptGuardDialog'

/**
 * The request processing page: the instances in the order they run. Every
 * change saves the whole list at once.
 */
export function RequestProcessing() {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState<{
    instance: RequestPluginInstance | 'new'
    config: RequestPluginConfig
    version: number
  } | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<{
    instance: RequestPluginInstance
    config: RequestPluginConfig
    version: number
  } | null>(null)
  const [dryRunOpen, setDryRunOpen] = useState(false)
  const [proxiesOpen, setProxiesOpen] = useState(false)
  const [allowlistOpen, setAllowlistOpen] = useState(false)
  const [cyberSessionOpen, setCyberSessionOpen] = useState(false)
  const [mailTemplatesOpen, setMailTemplatesOpen] = useState(false)
  const [siteGuardOpen, setSiteGuardOpen] = useState(false)
  const [keyManager, setKeyManager] = useState<RequestPluginInstance | null>(
    null
  )
  const [confirmRiskVersion, setConfirmRiskVersion] = useState<number | null>(
    null
  )
  const [confirmBlocking, setConfirmBlocking] = useState<{
    request: RequestPluginConfigUpdate
    fromEditor: boolean
  } | null>(null)
  const instancesQuery = useQuery({
    queryKey: REQUEST_PLUGIN_INSTANCES_QUERY_KEY,
    queryFn: listRequestPluginInstances,
    meta: { errorToast: false },
  })
  const pluginsQuery = useQuery({
    queryKey: REQUEST_PLUGIN_OPTIONS_QUERY_KEY,
    queryFn: listRequestPluginOptions,
  })
  const groupsQuery = useQuery({
    queryKey: ['groups'],
    queryFn: async () => requireServerSuccess(await getGroups()),
  })
  const modelsQuery = useQuery({
    queryKey: ['enabled-models'],
    queryFn: async () => requireServerSuccess(await getEnabledModels()),
  })
  const onSaved = (config: RequestPluginConfig) => {
    queryClient.setQueryData(REQUEST_PLUGIN_INSTANCES_QUERY_KEY, config)
    void queryClient.invalidateQueries({ queryKey: MODERATION_PROXY_QUERY_KEY })
  }
  const reloadOnConflict = (error: unknown) => {
    if (getServerErrorStatus(error) === 409) {
      void queryClient.invalidateQueries({
        queryKey: REQUEST_PLUGIN_INSTANCES_QUERY_KEY,
      })
    }
  }
  const listMutation = useMutation({
    mutationFn: saveRequestPluginInstances,
    onSuccess: (instances) => {
      onSaved(instances)
      setDeleteTarget(null)
    },
    onError: reloadOnConflict,
  })
  const editorMutation = useMutation({
    mutationFn: saveRequestPluginInstances,
    meta: { errorToast: false },
    onSuccess: (instances) => {
      onSaved(instances)
      setEditing(null)
    },
    onError: reloadOnConflict,
  })
  const riskControlMutation = useMutation({
    mutationFn: saveModerationRiskControl,
    onSuccess: async () => {
      setConfirmRiskVersion(null)
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: REQUEST_PLUGIN_INSTANCES_QUERY_KEY,
        }),
        queryClient.invalidateQueries({ queryKey: MODERATION_PROXY_QUERY_KEY }),
      ])
    },
    onError: (error) => {
      setConfirmRiskVersion(null)
      reloadOnConflict(error)
    },
  })
  const config = instancesQuery.data
  const version = config?.config_version
  const instances = config?.instances ?? []
  const plugins = pluginsQuery.data ?? []
  const hasSavedProxies = plugins.some(
    (plugin) =>
      plugin.key === 'content-moderation' &&
      plugin.configSchema?.properties?.openAIProxyId
  )
  const instanceCounts: Record<string, number> = {}
  for (const instance of instances) {
    instanceCounts[instance.plugin] = (instanceCounts[instance.plugin] ?? 0) + 1
  }
  const groups = groupsQuery.data?.data ?? []
  const models = modelsQuery.data?.data ?? []
  const busy =
    listMutation.isPending ||
    editorMutation.isPending ||
    riskControlMutation.isPending

  const submitInstances = (
    request: RequestPluginConfigUpdate,
    previous: RequestPluginInstance[],
    fromEditor: boolean
  ) => {
    const activeGuard = (item: RequestPluginInstance) =>
      item.enabled &&
      item.plugin === 'content-moderation' &&
      item.config?.promptGuardMode === 'blocking'
    const activatesBlocking =
      !config?.site_prompt_guard_configured &&
      request.instances.some(
        (item) =>
          activeGuard(item) &&
          !previous.some((saved) => saved.id === item.id && activeGuard(saved))
      )
    if (activatesBlocking) {
      setConfirmBlocking({ request, fromEditor })
    } else if (fromEditor) {
      editorMutation.mutate(request)
    } else {
      listMutation.mutate(request)
    }
  }

  const move = (index: number, offset: -1 | 1) => {
    const next = [...instances]
    ;[next[index], next[index + offset]] = [next[index + offset], next[index]]
    if (version) {
      listMutation.mutate({ instances: next, expected_config_version: version })
    }
  }
  const openEditor = (instance: RequestPluginInstance | 'new') => {
    if (!config || !version) return
    editorMutation.reset()
    setEditing({ instance, config, version })
  }

  let content = null
  if (instancesQuery.isPending) content = <LoadingState />
  else if (instancesQuery.isError) {
    content = (
      <ErrorState
        description={getServerErrorMessage(instancesQuery.error)}
        onRetry={() => void instancesQuery.refetch()}
      />
    )
  } else if (instances.length === 0) {
    content = (
      <EmptyState
        title={t('No request processing yet')}
        description={t(
          'Add an instance to check or change requests before they reach the model.'
        )}
      />
    )
  } else {
    content = (
      <div className='overflow-x-auto rounded-md border'>
        <Table aria-label={t('Request processing')}>
          <TableHeader>
            <TableRow>
              <TableHead className='w-24'>{t('Order')}</TableHead>
              <TableHead>{t('Name')}</TableHead>
              <TableHead>{t('Plugin')}</TableHead>
              <TableHead>{t('Applies to')}</TableHead>
              <TableHead>{t('Enabled')}</TableHead>
              <TableHead className='text-right'>{t('Actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {instances.map((instance, index) => {
              const plugin = plugins.find(
                (item) => item.key === instance.plugin
              )
              let scope = t('Channels only')
              if (instance.global) scope = t('All requests')
              else if (instance.groups.length) {
                scope = instance.groups.join(', ')
              }
              const needsReview = pluginScopeNeedsReview(instance, plugin)
              return (
                <TableRow key={instance.id || index}>
                  <TableCell>
                    <div className='flex items-center gap-1'>
                      <span className='text-muted-foreground w-5 text-xs tabular-nums'>
                        {index + 1}
                      </span>
                      <Button
                        variant='ghost'
                        size='icon-sm'
                        disabled={!version || busy || index === 0}
                        aria-label={t('Move {{name}} up', {
                          name: instance.name,
                        })}
                        onClick={() => move(index, -1)}
                      >
                        <ArrowUp aria-hidden='true' />
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon-sm'
                        disabled={
                          !version || busy || index === instances.length - 1
                        }
                        aria-label={t('Move {{name}} down', {
                          name: instance.name,
                        })}
                        onClick={() => move(index, 1)}
                      >
                        <ArrowDown aria-hidden='true' />
                      </Button>
                    </div>
                  </TableCell>
                  <TableCell className='max-w-48 font-medium break-words whitespace-normal'>
                    {instance.name}
                  </TableCell>
                  <TableCell>
                    <div className='flex min-w-0 items-center gap-2'>
                      <PluginIcon
                        plugin={plugin ?? { key: instance.plugin }}
                        size={18}
                      />
                      <span className='min-w-0 truncate'>
                        {plugin
                          ? localizedPluginName(plugin, i18n.language)
                          : instance.plugin}
                      </span>
                      {!plugin && pluginsQuery.isSuccess && (
                        <Badge variant='secondary'>
                          {t('Plugin disabled')}
                        </Badge>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className='max-w-72 break-words whitespace-normal'>
                    {instance.plugin_scope ? (
                      <div className='space-y-1.5'>
                        <span>{t('Where the plugin suggests')}</span>
                        <PluginScopeSummary
                          scope={instance.plugin_scope}
                          className='text-xs'
                        />
                        {needsReview && (
                          <Button
                            variant='link'
                            size='sm'
                            className='h-auto p-0'
                            disabled={busy}
                            onClick={() => openEditor(instance)}
                          >
                            <Badge variant='warning'>
                              {t('Plugin changed where it runs')}
                            </Badge>
                            {t('Review')}
                          </Button>
                        )}
                      </div>
                    ) : (
                      scope
                    )}
                    {/* Servers before the model filter send no list. */}
                    {!instance.plugin_scope &&
                      (instance.models ?? []).length > 0 && (
                        <span className='text-muted-foreground block text-xs'>
                          {t('Models: {{models}}', {
                            models: instance.models.join(', '),
                          })}
                        </span>
                      )}
                  </TableCell>
                  <TableCell>
                    <Switch
                      checked={instance.enabled}
                      disabled={!version || busy}
                      aria-label={t('Enable {{name}}', { name: instance.name })}
                      onCheckedChange={(checked) => {
                        if (!version) return
                        submitInstances(
                          {
                            instances: instances.map((item, itemIndex) =>
                              itemIndex === index
                                ? { ...item, enabled: checked }
                                : item
                            ),
                            expected_config_version: version,
                          },
                          instances,
                          false
                        )
                      }}
                    />
                  </TableCell>
                  <TableCell>
                    <div className='flex justify-end gap-1'>
                      {instance.plugin === 'content-moderation' && (
                        <Button
                          variant='ghost'
                          size='icon-sm'
                          disabled={!version || busy}
                          aria-label={t('Manage Keys')}
                          title={t('Manage Keys')}
                          onClick={() => setKeyManager(instance)}
                        >
                          <KeyRound aria-hidden='true' />
                        </Button>
                      )}
                      <Button
                        variant='ghost'
                        size='icon-sm'
                        disabled={!version || busy}
                        aria-label={t('Edit {{name}}', { name: instance.name })}
                        onClick={() => openEditor(instance)}
                      >
                        <Pencil aria-hidden='true' />
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon-sm'
                        disabled={!version || busy}
                        aria-label={t('Delete {{name}}', {
                          name: instance.name,
                        })}
                        onClick={() => {
                          if (!config || !version) return
                          setDeleteTarget({ instance, config, version })
                        }}
                      >
                        <Trash2 aria-hidden='true' />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </div>
    )
  }

  return (
    <>
      <SectionPageLayout>
        <SectionPageLayout.Title>
          {t('Request processing')}
        </SectionPageLayout.Title>
        <SectionPageLayout.Actions>
          <NodeSyncIndicator topics={['options']} />
          {hasSavedProxies && (
            <Button
              variant='outline'
              disabled={busy}
              onClick={() => setProxiesOpen(true)}
            >
              {t('Saved audit proxies')}
            </Button>
          )}
          <Button
            variant='outline'
            nativeButton={false}
            render={<Link to='/request-processing/audit' />}
          >
            {t('Content audit records')}
          </Button>
          <Button
            variant='outline'
            nativeButton={false}
            render={<Link to='/request-processing/prompt-audit' />}
          >
            {t('Prompt Guard audits')}
          </Button>
          <Button
            variant='outline'
            disabled={busy}
            onClick={() => setSiteGuardOpen(true)}
          >
            {t('Site Prompt Guard policy')}
          </Button>
          <Button
            variant='outline'
            disabled={!instancesQuery.isSuccess}
            onClick={() => setDryRunOpen(true)}
          >
            <Play aria-hidden='true' />
            {t('Dry run')}
          </Button>
          <Button disabled={!version || busy} onClick={() => openEditor('new')}>
            <Plus aria-hidden='true' />
            {t('Add')}
          </Button>
        </SectionPageLayout.Actions>
        <SectionPageLayout.Content>
          <div className='space-y-4'>
            {config?.risk_control_enabled !== undefined && (
              <div className='flex items-center justify-between gap-4 rounded-md border p-4'>
                <div className='space-y-1'>
                  <Label htmlFor='moderation-risk-control'>
                    {t('Risk control')}
                  </Label>
                  <p
                    id='moderation-risk-control-help'
                    className='text-muted-foreground text-sm'
                  >
                    {t(
                      'Controls live content moderation, Prompt Guard, and upstream CyberPolicy audit records. CyberPolicy session blocking has its own switch.'
                    )}
                  </p>
                  <div className='flex flex-wrap gap-2'>
                    <Button
                      variant='outline'
                      size='sm'
                      className='h-auto min-h-8 whitespace-normal'
                      disabled={!version || busy}
                      onClick={() => setAllowlistOpen(true)}
                    >
                      {t('Risk control allowlist')}
                    </Button>
                    <Button
                      variant='outline'
                      size='sm'
                      className='h-auto min-h-8 whitespace-normal'
                      disabled={!version || busy}
                      onClick={() => setCyberSessionOpen(true)}
                    >
                      {t('CyberPolicy session blocking')}
                    </Button>
                    <Button
                      variant='outline'
                      size='sm'
                      className='h-auto min-h-8 whitespace-normal'
                      disabled={!version || busy}
                      onClick={() => setMailTemplatesOpen(true)}
                    >
                      {t('Moderation email templates')}
                    </Button>
                  </div>
                </div>
                <Switch
                  id='moderation-risk-control'
                  aria-describedby='moderation-risk-control-help'
                  checked={config.risk_control_enabled}
                  disabled={!version || busy}
                  onCheckedChange={(enabled) => {
                    if (!version) return
                    if (enabled) {
                      setConfirmRiskVersion(version)
                    } else {
                      riskControlMutation.mutate({
                        risk_control_enabled: false,
                        expected_config_version: version,
                      })
                    }
                  }}
                />
              </div>
            )}
            <p className='text-muted-foreground text-sm'>
              {t(
                "Instances run from top to bottom. Those for all requests run first, then those for the request's group, then those a channel adds."
              )}
            </p>
            {content}
          </div>
        </SectionPageLayout.Content>
      </SectionPageLayout>
      {proxiesOpen && (
        <ModerationProxyCatalogDialog onClose={() => setProxiesOpen(false)} />
      )}
      {allowlistOpen && (
        <ModerationAllowlistDialog onClose={() => setAllowlistOpen(false)} />
      )}
      {cyberSessionOpen && (
        <CyberSessionPolicyDialog onClose={() => setCyberSessionOpen(false)} />
      )}
      {mailTemplatesOpen && (
        <ModerationMailDialog onClose={() => setMailTemplatesOpen(false)} />
      )}
      {siteGuardOpen && (
        <SitePromptGuardDialog
          groups={groups}
          onClose={() => setSiteGuardOpen(false)}
        />
      )}
      {keyManager && (
        <ModerationProviderKeysDialog
          instance={keyManager}
          onClose={() => setKeyManager(null)}
        />
      )}
      <RequestPluginInstanceEditor
        hideLegacyPromptGuard={config?.site_prompt_guard_configured}
        open={editing !== null}
        instance={
          !editing || editing.instance === 'new' ? null : editing.instance
        }
        plugins={plugins}
        instanceCounts={instanceCounts}
        groups={groups}
        models={models}
        saving={editorMutation.isPending}
        error={
          editorMutation.isError
            ? getServerErrorMessage(editorMutation.error)
            : undefined
        }
        onOpenChange={(open) => {
          if (!open) setEditing(null)
        }}
        onSave={(instance) => {
          if (!editing) return
          const original = editing.instance
          const previous = editing.config.instances
          submitInstances(
            {
              instances:
                original === 'new'
                  ? [...previous, instance]
                  : previous.map((item) =>
                      item.id === original.id ? instance : item
                    ),
              expected_config_version: editing.version,
            },
            previous,
            true
          )
        }}
      />
      <RequestPluginDryRunDialog
        open={dryRunOpen}
        onOpenChange={setDryRunOpen}
        instances={instances}
        plugins={plugins}
        groups={groups}
      />
      <ConfirmDialog
        open={confirmRiskVersion !== null}
        onOpenChange={(open) => {
          if (!open && !riskControlMutation.isPending) {
            setConfirmRiskVersion(null)
          }
        }}
        title={t('Enable risk control?')}
        desc={t(
          'Saved moderation instances resume. Synchronous Prompt Guard can block requests.'
        )}
        confirmText={t('Enable')}
        isLoading={riskControlMutation.isPending}
        disabled={busy || confirmRiskVersion !== version}
        handleConfirm={() => {
          if (!confirmRiskVersion) return
          riskControlMutation.mutate({
            risk_control_enabled: true,
            expected_config_version: confirmRiskVersion,
            confirm_prompt_guard_blocking: true,
          })
        }}
      />
      <ConfirmDialog
        open={Boolean(confirmBlocking)}
        onOpenChange={(open) => {
          if (!open) setConfirmBlocking(null)
        }}
        title={t('Enable synchronous Prompt Guard?')}
        desc={t(
          'Requests wait for Prompt Guard. A block or an unavailable audit service prevents the request from reaching the model.'
        )}
        confirmText={t('Enable')}
        handleConfirm={() => {
          if (!confirmBlocking) return
          const request = {
            ...confirmBlocking.request,
            confirm_prompt_guard_blocking: true,
          }
          if (confirmBlocking.fromEditor) editorMutation.mutate(request)
          else listMutation.mutate(request)
          setConfirmBlocking(null)
        }}
      />
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open && !listMutation.isPending) setDeleteTarget(null)
        }}
        title={t('Delete instance?')}
        desc={t(
          '{{name}} stops processing requests, including on channels that added it.',
          { name: deleteTarget?.instance.name }
        )}
        destructive
        isLoading={listMutation.isPending}
        confirmText={t('Delete')}
        handleConfirm={() => {
          if (!deleteTarget) return
          listMutation.mutate({
            instances: deleteTarget.config.instances.filter(
              (instance) => instance.id !== deleteTarget.instance.id
            ),
            expected_config_version: deleteTarget.version,
          })
        }}
      />
    </>
  )
}
