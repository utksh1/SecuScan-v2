import { useI18n } from '@/i18n'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { useSearchParams } from 'react-router-dom'
import { FilePlus2 } from 'lucide-react'
import { reportApi, taskApi } from '@/api/client'
import { ReportJobsTable } from '@/components/ReportJobsTable'
import { ErrorNote, Spinner } from '@/components/ui'

const FORMATS = ['pdf', 'docx', 'xlsx', 'html', 'md', 'csv', 'json', 'sarif']

export function ReportBuilderPage() {
  const { t: tr } = useI18n()
  const [searchParams] = useSearchParams()
  const qc = useQueryClient()
  const findingIds = searchParams.getAll('finding_id')
  const requestedTaskIds = searchParams.getAll('task_id')
  const [selected, setSelected] = useState<string[]>(requestedTaskIds)
  const [format, setFormat] = useState('pdf')
  const [severity, setSeverity] = useState('')
  const [executive, setExecutive] = useState(false)
  const [groupBy, setGroupBy] = useState<'target' | 'vulnerability'>('target')
  const [filters, setFilters] = useState({
    include_history: false,
    include_how_to_reproduce: true,
    include_false_positives: false,
    include_informational: true,
    include_unverified: true,
    include_ignored: false,
    include_accepted: false,
    include_fixed: true,
    include_tool_config: true,
  })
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
    mutationFn: () => reportApi.createAggregate({ task_ids: selected, finding_ids: findingIds.length ? findingIds : undefined, format, severity: severity || undefined, executive, group_by: groupBy, filters }),
    onSuccess: () => {
      setError(null)
      setSelected([])
      qc.invalidateQueries({ queryKey: ['reports'] })
    },
    onError: (e) => setError(e instanceof Error ? e.message : 'Could not queue report'),
  })

  if (tasks.isLoading) return <Spinner label={tr('Loading scans…')} />
  if (tasks.error) return <ErrorNote message={tasks.error instanceof Error ? tasks.error.message : tr('Could not load scans')} />
  const completed = (tasks.data?.items ?? []).filter((task) => ['completed', 'failed', 'cancelled'].includes(task.status))

  function toggle(id: string) {
    setSelected((current) => current.includes(id) ? current.filter((item) => item !== id) : current.length < 100 ? [...current, id] : current)
  }

  return <div className="space-y-4">
    <div>
      <h2 className="text-lg font-semibold text-slate-800">{tr("Report builder")}</h2>
      <p className="mt-1 text-sm text-slate-500">{tr("Choose completed scans, then queue one combined report. Scans must belong to the same workspace.")}{findingIds.length ? ` The report is limited to ${findingIds.length} selected findings.` : ''}</p>
    </div>
    <section className="card space-y-4 p-5">
      <div className="flex flex-wrap items-end gap-3">
        <label className="text-sm">{tr("Format")}<select className="input mt-1 block" value={format} onChange={(e) => setFormat(e.target.value)}>{FORMATS.map((f) => <option key={f} value={f}>{f.toUpperCase()}</option>)}</select></label>
        <label className="text-sm">{tr("Minimum severity")}<select className="input mt-1 block" value={severity} onChange={(e) => setSeverity(e.target.value)}><option value="">{tr("All findings")}</option>{['low', 'medium', 'high', 'critical'].map((s) => <option key={s} value={s}>{s} {tr("and above")}</option>)}</select></label>
        <label className="text-sm">{tr("Group by")}<select className="input mt-1 block" value={groupBy} onChange={(e) => setGroupBy(e.target.value as 'target' | 'vulnerability')}><option value="target">{tr("Target")}</option><option value="vulnerability">{tr("Vulnerability")}</option></select></label>
        <label className="flex items-center gap-2 pb-2 text-sm"><input type="checkbox" checked={executive} onChange={(e) => setExecutive(e.target.checked)} /> {tr("Executive summary")}</label>
        <button className="btn-primary" disabled={!selected.length || create.isPending} onClick={() => create.mutate()}><FilePlus2 className="h-4 w-4" /> {tr("Queue report (")}{selected.length})</button>
        <Link className="btn-secondary" to="/reports">{tr("Report history")}</Link>
      </div>
      <fieldset className="grid gap-2 border-t border-slate-200 pt-3 sm:grid-cols-2 lg:grid-cols-3">
        <legend className="px-1 text-sm font-medium text-slate-700">{tr("Include in report")}</legend>
        {([
          ['include_history', 'Repeated scan history'],
          ['include_how_to_reproduce', 'Proof and reproduction details'],
          ['include_false_positives', 'False positives'],
          ['include_informational', 'Informational findings'],
          ['include_unverified', 'Unverified findings'],
          ['include_ignored', 'Ignored findings'],
          ['include_accepted', 'Accepted risk'],
          ['include_fixed', 'Fixed findings'],
          ['include_tool_config', 'Tool configuration findings'],
        ] as const).map(([key, label]) => <label className="flex items-center gap-2 text-sm text-slate-700" key={key}>
          <input type="checkbox" checked={filters[key]} onChange={(event) => setFilters((current) => ({ ...current, [key]: event.target.checked }))} /> {label}
        </label>)}
      </fieldset>
      {error && <ErrorNote message={error} />}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm"><thead><tr className="border-b text-slate-500"><th className="p-2">{tr("Select")}</th><th className="p-2">{tr("Scanner")}</th><th className="p-2">{tr("Target")}</th><th className="p-2">{tr("Status")}</th><th className="p-2">{tr("Finished")}</th></tr></thead>
          <tbody>{completed.map((task) => <tr key={task.id} className="border-b last:border-0"><td className="p-2"><input aria-label={`Select ${task.plugin_name} ${task.target ?? ''}`} type="checkbox" checked={selected.includes(task.id)} onChange={() => toggle(task.id)} /></td><td className="p-2">{task.plugin_name}</td><td className="p-2">{task.target ?? '—'}</td><td className="p-2">{task.status}</td><td className="p-2">{task.finished_at ? new Date(task.finished_at).toLocaleString() : '—'}</td></tr>)}</tbody>
        </table>
        {!completed.length && <p className="p-4 text-sm text-slate-500">{tr("No completed scans found.")} <Link className="text-blue-600" to="/tasks">{tr("Browse tasks")}</Link>.</p>}
      </div>
    </section>
    {jobs.data?.items.length ? <section className="card p-4"><h3 className="mb-3 font-semibold">{tr("Recent report jobs")}</h3><ReportJobsTable jobs={jobs.data.items.slice(0, 10)} /></section> : null}
  </div>
}
