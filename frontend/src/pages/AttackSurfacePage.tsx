import { useI18n } from '@/i18n'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Globe, Trash2 } from 'lucide-react'
import { request } from '@/api/client'
import { Spinner, ErrorNote, EmptyState } from '@/components/ui'
import { useAuth } from '@/auth/AuthContext'
import { useWorkspace } from '@/auth/WorkspaceContext'
import { formatDate } from '@/utils/format'

interface Asset {
  id: string
  asset_key: string
  hostname?: string
  ip_address?: string
  url?: string
  first_seen_at?: string
  last_seen_at?: string
  metadata?: {
    ports?: unknown[]
    services?: unknown[]
    technologies?: unknown[]
    source_task_ids?: string[]
  }
}

type GroupBy = 'asset' | 'hostname' | 'ip' | 'port' | 'protocol' | 'service' | 'technology'

function csvCell(value: unknown) {
  return `"${String(value ?? '').replaceAll('"', '""')}"`
}

function exportCsv(items: Asset[]) {
  const lines = [
    ['asset_key', 'hostname', 'ip_address', 'url', 'ports', 'services', 'technologies', 'source_task_ids'].map(csvCell).join(','),
    ...items.map((asset) => [
      asset.asset_key,
      asset.hostname,
      asset.ip_address,
      asset.url,
      JSON.stringify(asset.metadata?.ports ?? []),
      JSON.stringify(asset.metadata?.services ?? []),
      JSON.stringify(asset.metadata?.technologies ?? []),
      (asset.metadata?.source_task_ids ?? []).join(' '),
    ].map(csvCell).join(',')),
  ]
  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = 'secuscan-attack-surface.csv'
  anchor.click()
  URL.revokeObjectURL(url)
}

function valuesFor(asset: Asset, groupBy: GroupBy): string[] {
  const meta = asset.metadata ?? {}
  if (groupBy === 'asset') return [asset.hostname || asset.ip_address || asset.asset_key]
  if (groupBy === 'hostname') return asset.hostname ? [asset.hostname] : []
  if (groupBy === 'ip') return asset.ip_address ? [asset.ip_address] : []
  if (groupBy === 'technology') return (meta.technologies ?? []).map(String)
  if (groupBy === 'service') return (meta.services ?? []).map((value) => {
    if (value && typeof value === 'object') {
      const service = value as Record<string, unknown>
      return String(service.product ?? service.name ?? service.service ?? 'unknown')
    }
    return String(value)
  })
  return (meta.ports ?? []).map((value) => {
    if (value && typeof value === 'object') {
      const port = value as Record<string, unknown>
      return groupBy === 'port' ? String(port.port ?? 'unknown') : String(port.proto ?? port.protocol ?? 'unknown')
    }
    return groupBy === 'port' ? String(value) : 'unknown'
  })
}

export function AttackSurfacePage() {
  const { t: tr } = useI18n()
  const { selected } = useWorkspace()
  const { user } = useAuth()
  const qc = useQueryClient()
  const canMutate = user?.role === 'admin' || user?.role === 'scanner'
  const ws = selected === 'personal' ? undefined : selected
  const [groupBy, setGroupBy] = useState<GroupBy>('asset')

  const list = useQuery({
    queryKey: ['attack-surface', ws],
    queryFn: () =>
      request<{ items: Asset[] }>(
        `/attack-surface${ws ? `?workspace_id=${encodeURIComponent(ws)}` : ''}`,
      ),
  })
  const summary = useQuery({
    queryKey: ['attack-surface-summary', ws],
    queryFn: () =>
      request<{
        assets: number
        technologies?: { name: string; count: number }[]
        services?: { name: string; count: number }[]
      }>(`/attack-surface/summary${ws ? `?workspace_id=${encodeURIComponent(ws)}` : ''}`),
  })
  const del = useMutation({
    mutationFn: (id: string) => request(`/attack-surface/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['attack-surface'] }),
  })

  if (list.isLoading) return <Spinner label={tr('Loading attack surface…')} />
  if (list.error) return <ErrorNote message={list.error instanceof Error ? list.error.message : tr('Failed')} />

  const items = list.data?.items ?? []
  const groups = new Map<string, Asset[]>()
  for (const asset of items) {
    const keys = valuesFor(asset, groupBy)
    for (const key of keys.length ? keys : ['Unspecified']) {
      groups.set(key, [...(groups.get(key) ?? []), asset])
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-slate-800">{tr("Attack surface")}</h2>
        <p className="mt-0.5 text-sm text-slate-500">
          {tr("Assets aggregated from completed scans.")} {summary.data?.assets ?? items.length} {tr("recorded.")}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <label className="text-sm text-slate-600" htmlFor="attack-surface-group">{tr("Group by")}</label>
        <select id="attack-surface-group" className="input w-auto" value={groupBy} onChange={(event) => setGroupBy(event.target.value as GroupBy)}>
          <option value="asset">{tr("Asset")}</option>
          <option value="hostname">{tr("Hostname")}</option>
          <option value="ip">{tr("IP address")}</option>
          <option value="port">{tr("Port")}</option>
          <option value="protocol">{tr("Protocol")}</option>
          <option value="service">{tr("Service")}</option>
          <option value="technology">{tr("Technology")}</option>
        </select>
        <button className="btn-secondary ml-auto" onClick={() => exportCsv(items)} disabled={items.length === 0}>{tr("Export CSV")}</button>
      </div>
      <div className="card overflow-hidden">
        {items.length === 0 ? (
          <EmptyState
            icon={<Globe className="h-8 w-8 text-slate-400" />}
            title={tr("No assets yet")}
            description="Run a port scan, website scan, or HTTP recon. Findings with host/IP/URL metadata land here."
          />
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr>
                <th className="th">{tr("Key")}</th>
                <th className="th">{tr("Host / IP")}</th>
                <th className="th">{tr("URL")}</th>
                <th className="th">{tr("Ports / services / technologies")}</th>
                <th className="th">{tr("Source scans")}</th>
                <th className="th">{tr("Last seen")}</th>
                {canMutate && <th className="th" />}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {[...groups.entries()].map(([group, assets]) => {
                const a = assets[0]
                const taskIds = [...new Set(assets.flatMap((asset) => asset.metadata?.source_task_ids ?? []))]
                const detail = [
                  ...(a.metadata?.ports ?? []).map((port) => typeof port === 'object' && port ? `${(port as Record<string, unknown>).port ?? '?'}${(port as Record<string, unknown>).proto ? `/${(port as Record<string, unknown>).proto}` : ''}` : String(port)),
                  ...(a.metadata?.services ?? []).map((service) => typeof service === 'object' && service ? String((service as Record<string, unknown>).product ?? (service as Record<string, unknown>).name ?? 'service') : String(service)),
                  ...(a.metadata?.technologies ?? []).map(String),
                ].join(', ')
                return <tr key={`${group}-${a.id}`}>
                  <td className="td font-mono text-xs">{groupBy === 'asset' ? a.asset_key : group} <span className="text-slate-400">({assets.length})</span></td>
                  <td className="td text-xs">{a.hostname || a.ip_address || '—'}</td>
                  <td className="td font-mono text-xs text-slate-500">{a.url || '—'}</td>
                  <td className="td max-w-64 text-xs">{detail || '—'}</td>
                  <td className="td text-xs">{taskIds.length ? <div className="flex flex-wrap gap-1">{taskIds.map((id) => <Link key={id} className="text-brand-700 hover:underline" to={`/tasks/${id}`} title={id}>{id.slice(0, 8)}</Link>)}</div> : '—'}</td>
                  <td className="td text-xs text-slate-500">{a.last_seen_at ? formatDate(a.last_seen_at) : '—'}</td>
                  {canMutate && (
                    <td className="td">
                      <button className="btn-ghost p-1" onClick={() => del.mutate(a.id)} title={tr("Remove")}>
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </td>
                  )}
                </tr>
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
