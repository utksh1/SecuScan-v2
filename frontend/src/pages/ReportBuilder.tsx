import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { FilePlus2 } from 'lucide-react'
import { reportApi, taskApi } from '@/api/client'
import { ReportJobsTable } from '@/components/ReportJobsTable'
import { ErrorNote, Spinner } from '@/components/ui'

const FORMATS = ['pdf', 'docx', 'xlsx', 'html', 'md', 'csv', 'json', 'sarif']

export function ReportBuilderPage() {
  const qc = useQueryClient()
  const [selected, setSelected] = useState<string[]>([])
  const [format, setFormat] = useState('pdf')
  const [severity, setSeverity] = useState('')
  const [executive, setExecutive] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const tasks = useQuery({
    queryKey: ['report-builder-tasks'],
    queryFn: () => taskApi.list({ limit: 100 }),
  })
  const jobs = useQuery({
    queryKey: ['reports'],
    queryFn: () => reportApi.list(),
    refetchInterval: (q) => q.state.data?.items.some((j) => j.status === 'waiting' || j.status === 'in_progress') ? 2000 : false,
  })
  const create = useMutation({
    mutationFn: () => reportApi.createAggregate({ task_ids: selected, format, severity: severity || undefined, executive }),
    onSuccess: () => {
      setError(null)
      setSelected([])
      qc.invalidateQueries({ queryKey: ['reports'] })
    },
    onError: (e) => setError(e instanceof Error ? e.message : 'Could not queue report'),
  })

  if (tasks.isLoading) return <Spinner label="Loading scans…" />
  if (tasks.error) return <ErrorNote message={tasks.error instanceof Error ? tasks.error.message : 'Could not load scans'} />
  const completed = (tasks.data?.items ?? []).filter((task) => ['completed', 'failed', 'cancelled'].includes(task.status))

  function toggle(id: string) {
    setSelected((current) => current.includes(id) ? current.filter((item) => item !== id) : current.length < 100 ? [...current, id] : current)
  }

  return <div className="space-y-4">
    <div>
      <h2 className="text-lg font-semibold text-slate-800">Report builder</h2>
      <p className="mt-1 text-sm text-slate-500">Choose completed scans, then queue one combined report. Scans must belong to the same workspace.</p>
    </div>
    <section className="card space-y-4 p-5">
      <div className="flex flex-wrap items-end gap-3">
        <label className="text-sm">Format<select className="input mt-1 block" value={format} onChange={(e) => setFormat(e.target.value)}>{FORMATS.map((f) => <option key={f} value={f}>{f.toUpperCase()}</option>)}</select></label>
        <label className="text-sm">Minimum severity<select className="input mt-1 block" value={severity} onChange={(e) => setSeverity(e.target.value)}><option value="">All findings</option>{['low', 'medium', 'high', 'critical'].map((s) => <option key={s} value={s}>{s} and above</option>)}</select></label>
        <label className="flex items-center gap-2 pb-2 text-sm"><input type="checkbox" checked={executive} onChange={(e) => setExecutive(e.target.checked)} /> Executive summary</label>
        <button className="btn-primary" disabled={!selected.length || create.isPending} onClick={() => create.mutate()}><FilePlus2 className="h-4 w-4" /> Queue report ({selected.length})</button>
        <Link className="btn-secondary" to="/reports">Report history</Link>
      </div>
      {error && <ErrorNote message={error} />}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm"><thead><tr className="border-b text-slate-500"><th className="p-2">Select</th><th className="p-2">Scanner</th><th className="p-2">Target</th><th className="p-2">Status</th><th className="p-2">Finished</th></tr></thead>
          <tbody>{completed.map((task) => <tr key={task.id} className="border-b last:border-0"><td className="p-2"><input aria-label={`Select ${task.plugin_name} ${task.target ?? ''}`} type="checkbox" checked={selected.includes(task.id)} onChange={() => toggle(task.id)} /></td><td className="p-2">{task.plugin_name}</td><td className="p-2">{task.target ?? '—'}</td><td className="p-2">{task.status}</td><td className="p-2">{task.finished_at ? new Date(task.finished_at).toLocaleString() : '—'}</td></tr>)}</tbody>
        </table>
        {!completed.length && <p className="p-4 text-sm text-slate-500">No completed scans found. <Link className="text-blue-600" to="/tasks">Browse tasks</Link>.</p>}
      </div>
    </section>
    {jobs.data?.items.length ? <section className="card p-4"><h3 className="mb-3 font-semibold">Recent report jobs</h3><ReportJobsTable jobs={jobs.data.items.slice(0, 10)} /></section> : null}
  </div>
}
