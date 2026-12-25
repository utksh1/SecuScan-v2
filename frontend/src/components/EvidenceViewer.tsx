import { useI18n } from '@/i18n'
import { useQuery } from '@tanstack/react-query'
import { request } from '@/api/client'
import type { FindingEvidence } from '@/api/types'
import { ErrorNote } from '@/components/ui'

export function EvidenceViewer({ findingId, enabled = true }: { findingId: string; enabled?: boolean }) {
  const { t: tr } = useI18n()
  const evidence = useQuery({
    queryKey: ['finding-evidence', findingId],
    queryFn: () => request<{ items: FindingEvidence[] }>(`/findings/${findingId}/evidence`),
    enabled,
  })
  if (!enabled || evidence.isLoading) return null
  if (evidence.error) return <ErrorNote message={tr('Structured evidence could not be loaded.')} />
  if ((evidence.data?.items?.length ?? 0) === 0) return null

  return (
    <section className="mt-3">
      <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-400">{tr("Structured evidence")}</div>
      <div className="space-y-2">
        {(evidence.data?.items ?? []).map((item) => (
          <details key={item.id} className="rounded-lg border border-slate-200 bg-white p-3">
            <summary className="cursor-pointer text-xs font-medium text-slate-600">
              {item.evidence_type.replaceAll('_', ' ')} {tr("· SHA-256")} {item.content_sha256.slice(0, 16)}…
            </summary>
            {item.evidence_type === 'http_pair' ? (
              <div className="mt-3 grid gap-3 lg:grid-cols-2">
                {(['request', 'response'] as const).map((part) => (
                  <div key={part}>
                    <div className="mb-1 text-xs font-semibold uppercase text-slate-400">{part}</div>
                    <pre className="max-h-72 overflow-auto rounded bg-slate-900 p-3 font-mono text-xs text-slate-200">
                      {JSON.stringify(item.content[part] ?? {}, null, 2)}
                    </pre>
                  </div>
                ))}
              </div>
            ) : item.evidence_type === 'screenshot' ? (
              <Screenshot content={item.content} />
            ) : (
              <pre className="mt-3 max-h-72 overflow-auto rounded bg-slate-900 p-3 font-mono text-xs text-slate-200">
                {JSON.stringify(item.content, null, 2)}
              </pre>
            )}
          </details>
        ))}
      </div>
    </section>
  )
}

function Screenshot({ content }: { content: Record<string, unknown> }) {
  const { t: tr } = useI18n()
  const raw = typeof content === 'string'
    ? content
    : String(content.data_url ?? content.base64 ?? '')
  const src = /^data:image\/(?:png|jpeg|webp);base64,/i.test(raw)
    ? raw
    : raw && /^[A-Za-z0-9+/]+=*$/.test(raw)
      ? `data:image/png;base64,${raw}`
      : ''
  return (
    <div className="mt-3">
      {src
        ? <img className="max-h-[560px] max-w-full rounded border border-slate-200" src={src} alt={tr("Finding evidence screenshot")} />
        : <p className="text-xs text-slate-500">{tr("Screenshot data is not in a supported image format.")}</p>}
    </div>
  )
}
