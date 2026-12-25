import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FilePlus2, Plus, Trash2 } from 'lucide-react'
import { Link } from 'react-router-dom'
import { request, taskApi } from '@/api/client'
import type { Task } from '@/api/types'
import { ErrorNote, Spinner } from '@/components/ui'

interface ManualFinding {
  id: string
  title: string
  severity: string
  category: string
  description: string
  remediation: string
  proof: string
}
interface EngagementSummary {
  id: string
  workspace_id?: string | null
  name: string
  description: string
  task_count: number
  manual_finding_count: number
}
interface EngagementDetail {
  engagement: EngagementSummary
  task_ids: string[]
  manual_findings: ManualFinding[]
}

const emptyManual = { title: '', severity: 'medium', category: 'Manual assessment', description: '', remediation: '', proof: '' }

export function EngagementsPage() {
  const qc = useQueryClient()
  const [selectedId, setSelectedId] = useState('')
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [taskId, setTaskId] = useState('')
  const [manual, setManual] = useState(emptyManual)
  const [editing, setEditing] = useState<string | null>(null)
  const engagements = useQuery({
    queryKey: ['engagements'],
    queryFn: () => request<{ items: EngagementSummary[] }>('/engagements'),
  })
  const detail = useQuery({
    queryKey: ['engagement', selectedId],
    queryFn: () => request<EngagementDetail>(`/engagements/${selectedId}`),
    enabled: !!selectedId,
  })
  const tasks = useQuery({ queryKey: ['engagement-task-options'], queryFn: () => taskApi.list({ limit: 100 }) })
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['engagements'] })
    qc.invalidateQueries({ queryKey: ['engagement', selectedId] })
  }
  const create = useMutation({
    mutationFn: () => request<EngagementSummary>('/engagements', { method: 'POST', body: { name, description } }),
    onSuccess: (value) => { setName(''); setDescription(''); setSelectedId(value.id); refresh() },
  })
  const addTask = useMutation({
    mutationFn: () => request(`/engagements/${selectedId}/tasks`, { method: 'POST', body: { task_ids: [taskId] } }),
    onSuccess: () => { setTaskId(''); refresh() },
  })
  const saveManual = useMutation({
    mutationFn: () => editing
      ? request(`/engagements/${selectedId}/manual-findings/${editing}`, { method: 'PATCH', body: manual })
      : request(`/engagements/${selectedId}/manual-findings`, { method: 'POST', body: manual }),
    onSuccess: () => { setManual(emptyManual); setEditing(null); refresh() },
  })
  const removeManual = useMutation({
    mutationFn: (id: string) => request(`/engagements/${selectedId}/manual-findings/${id}`, { method: 'DELETE' }),
    onSuccess: refresh,
  })
  const report = useMutation({
    mutationFn: (format: string) => request('/engagements/' + selectedId + '/reports', { method: 'POST', body: { format, executive: true } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['reports'] }) },
  })
  const detailData = detail.data
  const options = (tasks.data?.items ?? []).filter((task: Task) =>
    ['completed', 'failed', 'cancelled'].includes(task.status) &&
    (task.workspace_id ?? null) === (detailData?.engagement.workspace_id ?? null) &&
    !detailData?.task_ids.includes(task.id),
  )

  return <div className="space-y-4">
    <header><h2 className="text-lg font-semibold">Engagements</h2><p className="text-sm text-slate-500">Group scan results and analyst findings into one client deliverable.</p></header>
    <section className="card space-y-3 p-4">
      <h3 className="font-medium">Create engagement</h3>
      <div className="flex flex-wrap gap-2"><input className="input min-w-56 flex-1" placeholder="Engagement name" value={name} onChange={(e) => setName(e.target.value)} /><input className="input min-w-56 flex-1" placeholder="Description" value={description} onChange={(e) => setDescription(e.target.value)} /><button className="btn-primary" disabled={!name.trim() || create.isPending} onClick={() => create.mutate()}><Plus className="h-4 w-4" /> Create</button></div>
      {create.error && <ErrorNote message={create.error instanceof Error ? create.error.message : 'Could not create engagement'} />}
    </section>
    {engagements.isLoading ? <Spinner label="Loading engagements…" /> : engagements.error ? <ErrorNote message="Could not load engagements" /> : <div className="grid gap-4 lg:grid-cols-[16rem_1fr]">
      <nav className="card space-y-1 p-2" aria-label="Engagement list">{engagements.data?.items.map((item) => <button key={item.id} className={`w-full rounded px-3 py-2 text-left text-sm ${selectedId === item.id ? 'bg-blue-50 text-blue-700' : 'hover:bg-slate-50'}`} onClick={() => setSelectedId(item.id)}><span className="block font-medium">{item.name}</span><span className="text-xs text-slate-500">{item.task_count} scans · {item.manual_finding_count} manual</span></button>)}{!engagements.data?.items.length && <p className="p-3 text-sm text-slate-500">No engagements yet.</p>}</nav>
      {selectedId && (detail.isLoading ? <Spinner label="Loading engagement…" /> : detailData ? <main className="card space-y-5 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2"><div><h3 className="text-lg font-semibold">{detailData.engagement.name}</h3><p className="text-sm text-slate-500">{detailData.engagement.description || 'No description'}</p></div><div className="flex gap-2"><button className="btn-secondary" disabled={!detailData.task_ids.length || report.isPending} onClick={() => report.mutate('docx')}><FilePlus2 className="h-4 w-4" /> Queue DOCX deliverable</button><Link className="btn-secondary" to="/reports">Report jobs</Link></div></div>
        {report.error && <ErrorNote message={report.error instanceof Error ? report.error.message : 'Could not queue deliverable'} />}
        <section className="space-y-2"><h4 className="font-medium">Source scans</h4><div className="flex gap-2"><select className="input flex-1" value={taskId} onChange={(e) => setTaskId(e.target.value)}><option value="">Select a completed scan</option>{options.map((task) => <option key={task.id} value={task.id}>{task.plugin_name} · {task.target ?? 'no target'}</option>)}</select><button className="btn-secondary" disabled={!taskId || addTask.isPending} onClick={() => addTask.mutate()}>Add scan</button></div><ul className="list-inside list-disc text-sm text-slate-600">{detailData.task_ids.map((id) => <li key={id} className="font-mono">{id}</li>)}</ul></section>
        <section className="space-y-2"><h4 className="font-medium">Manual findings</h4><div className="grid gap-2 sm:grid-cols-2"><input className="input" placeholder="Finding title" value={manual.title} onChange={(e) => setManual({ ...manual, title: e.target.value })} /><select className="input" value={manual.severity} onChange={(e) => setManual({ ...manual, severity: e.target.value })}>{['critical', 'high', 'medium', 'low', 'info'].map((severity) => <option key={severity}>{severity}</option>)}</select><input className="input" placeholder="Category" value={manual.category} onChange={(e) => setManual({ ...manual, category: e.target.value })} /><textarea className="input" placeholder="Description" value={manual.description} onChange={(e) => setManual({ ...manual, description: e.target.value })} /><textarea className="input" placeholder="Remediation" value={manual.remediation} onChange={(e) => setManual({ ...manual, remediation: e.target.value })} /><textarea className="input" placeholder="Proof" value={manual.proof} onChange={(e) => setManual({ ...manual, proof: e.target.value })} /></div><button className="btn-secondary" disabled={!manual.title.trim() || saveManual.isPending} onClick={() => saveManual.mutate()}>{editing ? 'Save finding' : 'Add manual finding'}</button>{saveManual.error && <ErrorNote message={saveManual.error instanceof Error ? saveManual.error.message : 'Could not save finding'} />}
          <ul className="divide-y divide-slate-100">{detailData.manual_findings.map((finding) => <li key={finding.id} className="flex items-center justify-between gap-3 py-2 text-sm"><button className="text-left" onClick={() => { setEditing(finding.id); setManual({ title: finding.title, severity: finding.severity, category: finding.category, description: finding.description, remediation: finding.remediation, proof: finding.proof }) }}><span className="font-medium">{finding.title}</span> <span className="text-xs uppercase text-slate-500">{finding.severity}</span></button><button aria-label={`Delete ${finding.title}`} className="btn-ghost" onClick={() => removeManual.mutate(finding.id)}><Trash2 className="h-4 w-4" /></button></li>)}</ul>
        </section>
      </main> : <div className="card p-5 text-sm text-slate-500">Select an engagement to edit its deliverable.</div>)}
    </div>}
  </div>
}
