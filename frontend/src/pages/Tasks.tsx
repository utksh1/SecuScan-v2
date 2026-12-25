import { useI18n } from '@/i18n'
import { useEffect, useState } from 'react'
import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router-dom'
import { Search, Trash2, RotateCcw, Ban } from 'lucide-react'
import { request } from '@/api/client'
import type { Task, TaskStatus } from '@/api/types'
import { StatusBadge } from '@/components/StatusBadge'
import { Spinner, ErrorNote, EmptyState } from '@/components/ui'
import { formatDate, formatDuration, cn } from '@/utils/format'
import { useAuth } from '@/auth/AuthContext'
import { useWorkspace } from '@/auth/WorkspaceContext'

const STATUSES: (TaskStatus | 'all')[] = ['all', 'queued', 'running', 'completed', 'failed', 'cancelled']

export function TasksPage() {
  const { t: tr } = useI18n()
  const { scopeParam } = useWorkspace()
  const [params, setParams] = useSearchParams()
  const qc = useQueryClient()
  const { user } = useAuth()
  const canMutate = user?.role === 'admin' || user?.role === 'scanner'
  const [actionError, setActionError] = useState<string | null>(null)
  const status = params.get('status') ?? 'all'
  const search = params.get('search') ?? ''

  // The box edits local state; the URL (and so the query) follows after a
  // pause. Previously each keystroke changed the query key and the page
  // early-returned a spinner, remounting the input and losing focus.
  const [searchDraft, setSearchDraft] = useState(search)
  useEffect(() => setSearchDraft(search), [search])
  useEffect(() => {
    if (searchDraft === search) return
    const id = setTimeout(() => {
      const next = new URLSearchParams(params)
      if (searchDraft) next.set('search', searchDraft)
      else next.delete('search')
      setParams(next, { replace: true })
    }, 300)
    return () => clearTimeout(id)
  }, [searchDraft, search, params, setParams])

  const { data, isLoading, error } = useQuery({
    queryKey: ['tasks', status, search, scopeParam],
    queryFn: () => {
      const qs = new URLSearchParams()
      if (status !== 'all') qs.set('status', status)
      if (search) qs.set('search', search)
      qs.set('workspace_id', scopeParam)
      qs.set('limit', '100')
      return request<{ items: Task[]; total: number }>(`/tasks?${qs.toString()}`)
    },
    // Keep the current rows (and the mounted search box) while refetching.
    placeholderData: keepPreviousData,
    refetchInterval: (query) => {
      const items = query.state.data?.items ?? []
      const anyActive = items.some((t) => t.status === 'running' || t.status === 'queued')
      return anyActive ? 2000 : 10_000
    },
  })

  const onError = (err: Error) => setActionError(err.message)
  const cancelMut = useMutation({
    mutationFn: (id: string) => request(`/tasks/${id}/cancel`, { method: 'POST' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['tasks'] }),
    onError,
  })
  const retryMut = useMutation({
    mutationFn: (id: string) => request(`/tasks/${id}/retry`, { method: 'POST' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['tasks'] }),
    onError,
  })
  const deleteMut = useMutation({
    mutationFn: (id: string) => request(`/tasks/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['tasks'] }),
    onError,
  })

  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)

  if (isLoading) return <Spinner label={tr('Loading tasks…')} />
  if (error) return <ErrorNote message={error instanceof Error ? error.message : tr('Failed to load')} />

  const items = data?.items ?? []

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            className="input pl-9"
            placeholder={tr("Search target or scanner…")}
            value={searchDraft}
            onChange={(e) => setSearchDraft(e.target.value)}
          />
        </div>
        <div className="flex gap-1.5">
          {STATUSES.map((s) => (
            <button
              key={s}
              onClick={() => {
                const next = new URLSearchParams(params)
                if (s === 'all') next.delete('status')
                else next.set('status', s)
                setParams(next, { replace: true })
              }}
              className={cn(
                'chip capitalize transition-colors',
                status === s
                  ? 'bg-brand-600 text-white'
                  : 'bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50',
              )}
            >
              {s}
            </button>
          ))}
        </div>
      </div>

      {actionError && <ErrorNote message={actionError} />}
      {items.length === 0 ? (
        <EmptyState
          title={tr("No tasks found")}
          description="Tasks you start will appear here with live status and findings."
        />
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full min-w-[820px]">
            <thead className="border-b border-slate-100 bg-slate-50/60">
              <tr>
                <th className="th">{tr("Scanner")}</th>
                <th className="th">{tr("Target")}</th>
                <th className="th">{tr("Status")}</th>
                <th className="th">{tr("Findings")}</th>
                <th className="th">{tr("Created")}</th>
                <th className="th">{tr("Duration")}</th>
                <th className="th text-right">{tr("Actions")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {items.map((t) => {
                const active = t.status === 'running' || t.status === 'queued'
                const duration = t.stats?.duration_ms
                return (
                  <tr key={t.id} className="group transition-colors hover:bg-slate-50">
                    <td className="td">
                      <Link
                        to={`/tasks/${t.id}`}
                        className="font-medium text-brand-700 hover:underline"
                      >
                        {t.plugin_name}
                      </Link>
                      {t.workflow_run_id && (
                        <span className="ml-2 chip bg-violet-50 text-violet-600">{tr("workflow")}</span>
                      )}
                    </td>
                    <td className="td max-w-[240px] truncate font-mono text-xs text-slate-500">
                      {t.target ?? '—'}
                    </td>
                    <td className="td">
                      <StatusBadge status={t.status} />
                    </td>
                    <td className="td font-semibold text-slate-700">
                      {t.stats?.findings ?? '—'}
                    </td>
                    <td className="td text-xs text-slate-500">{formatDate(t.created_at)}</td>
                    <td className="td text-xs text-slate-500">
                      {active ? '—' : formatDuration(duration)}
                    </td>
                    <td className="td">
                      <div className="flex items-center justify-end gap-1">
                        {active && canMutate && (
                          <button
                            className="btn-ghost px-2 py-1 text-xs"
                            title={tr("Cancel")}
                            onClick={() => cancelMut.mutate(t.id)}
                          >
                            <Ban className="h-3.5 w-3.5" />
                          </button>
                        )}
                        {!active && canMutate && (
                          <button
                            className="btn-ghost px-2 py-1 text-xs"
                            title={tr("Retry")}
                            onClick={() => retryMut.mutate(t.id)}
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                          </button>
                        )}
                        {!active && canMutate &&
                          (confirmDelete === t.id ? (
                            <span className="flex items-center gap-1">
                              <button
                                className="btn-danger px-2 py-1 text-xs"
                                onClick={() => {
                                  deleteMut.mutate(t.id)
                                  setConfirmDelete(null)
                                }}
                              >
                                {tr("Confirm")}
                              </button>
                              <button
                                className="btn-ghost px-2 py-1 text-xs"
                                onClick={() => setConfirmDelete(null)}
                              >
                                {tr("No")}
                              </button>
                            </span>
                          ) : (
                            <button
                              className="btn-ghost px-2 py-1 text-xs text-slate-400 hover:text-rose-600"
                              title={tr("Delete")}
                              onClick={() => setConfirmDelete(t.id)}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          ))}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
