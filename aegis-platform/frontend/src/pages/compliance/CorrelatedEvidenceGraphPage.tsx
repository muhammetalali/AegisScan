import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { RefreshCw } from 'lucide-react'
import { useSearchParams } from 'react-router-dom'
import { apiHelpers } from '@/services/api'
import { EvidenceGraph, type EvidenceGraphNode, type EvidenceGraphEdge } from '@/components/security/EvidenceGraph'
import type { CorrelationConflict } from '@/components/security/CorrelationConflictIntelligence'

type EvidenceRecord = {
  id: string
  finding_id?: string | null
  source?: string
  evidence_type?: string
  sha256?: string
  metadata?: Record<string, unknown>
  collected_at?: string
}

export const CorrelatedEvidenceGraphPage = () => {
  const [searchParams] = useSearchParams()
  const controlId = searchParams.get('control_id')?.trim() || ''
  const validationId = searchParams.get('validation_id')?.trim() || ''
  const evidenceId = searchParams.get('evidence_id')?.trim() || ''
  const findingId = searchParams.get('finding_id')?.trim() || ''
  const hasContext = Boolean(controlId || validationId || evidenceId || findingId)

  const query = useQuery({ queryKey: ['correlated-evidence-graph'], queryFn: () => apiHelpers.get<unknown>('/assurance/correlations/conflicts') })
  const linkedEvidenceQuery = useQuery<EvidenceRecord[]>({
    queryKey: ['assurance-linked-evidence', validationId],
    queryFn: () => apiHelpers.get<EvidenceRecord[]>(`/validations/${encodeURIComponent(validationId)}/evidence`),
    enabled: Boolean(validationId),
  })
  const directEvidenceQuery = useQuery<EvidenceRecord>({
    queryKey: ['assurance-direct-evidence', evidenceId],
    queryFn: () => apiHelpers.get<EvidenceRecord>(`/evidence/${encodeURIComponent(evidenceId)}`),
    enabled: Boolean(evidenceId && !validationId),
  })

  const conflicts: CorrelationConflict[] = Array.isArray(query.data)
    ? query.data as CorrelationConflict[]
    : typeof query.data === 'object' && query.data !== null
      ? (((query.data as { items?: unknown[]; results?: unknown[] }).items ?? (query.data as { results?: unknown[] }).results ?? []) as CorrelationConflict[])
      : []

  const scopedConflicts = useMemo(() => conflicts.flatMap((conflict) => {
    if (findingId && conflict.finding_id !== findingId) return []
    const validations = conflict.validations.filter((validation) =>
      (!validationId || validation.id === validationId) && (!evidenceId || validation.evidence_id === evidenceId),
    )
    return validations.length ? [{ ...conflict, validations }] : []
  }), [conflicts, evidenceId, findingId, validationId])

  const evidenceRecords = useMemo(() => {
    const records = validationId
      ? linkedEvidenceQuery.data ?? []
      : directEvidenceQuery.data ? [directEvidenceQuery.data] : []
    return records.filter((record) =>
      (!evidenceId || record.id === evidenceId) && (!findingId || record.finding_id === findingId),
    )
  }, [directEvidenceQuery.data, evidenceId, findingId, linkedEvidenceQuery.data, validationId])

  const nodes = useMemo<EvidenceGraphNode[]>(() => scopedConflicts.flatMap((conflict) => [
    { id: `finding:${conflict.finding_id}`, label: conflict.finding_id, type: 'finding', status: 'unverified', conflictCount: conflict.validations.length },
    ...conflict.validations.map((validation) => ({ id: `validation:${validation.id}`, label: validation.engine || validation.id, type: 'validation' as const, status: validation.finding_present == null ? 'unverified' as const : validation.finding_present ? 'failed' as const : 'verified' as const, conflictCount: validation.finding_present == null ? 0 : 1, meta: validation.evidence_id ? `Evidence ${validation.evidence_id}` : 'No linked evidence' })),
  ]), [scopedConflicts])
  const edges = useMemo<EvidenceGraphEdge[]>(() => scopedConflicts.flatMap((conflict) => conflict.validations.map((validation) => ({ from: `finding:${conflict.finding_id}`, to: `validation:${validation.id}`, label: `${validation.engine || 'validation'} observation` }))), [scopedConflicts])

  const isLoading = query.isLoading || linkedEvidenceQuery.isLoading || directEvidenceQuery.isLoading
  const hasError = query.isError || linkedEvidenceQuery.isError || directEvidenceQuery.isError
  const retry = () => {
    void query.refetch()
    if (validationId) void linkedEvidenceQuery.refetch()
    if (evidenceId && !validationId) void directEvidenceQuery.refetch()
  }

  if (isLoading) return <div className="grid min-h-[70vh] place-items-center text-sm text-muted-foreground">Loading evidence intelligence…</div>
  if (hasError) return <div className="mx-auto grid min-h-[70vh] max-w-xl place-items-center p-6 text-center"><div><h1 className="text-lg font-bold">Evidence intelligence unavailable</h1><p className="mt-2 text-sm text-muted-foreground">The evidence graph could not retrieve the requested live records.</p><button type="button" onClick={retry} className="mt-4 inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-semibold hover:bg-muted"><RefreshCw className="h-3.5 w-3.5" /> Retry</button></div></div>

  return <div className="space-y-5">
    <header>
      <div className="text-[10px] font-semibold uppercase tracking-[0.18em] text-muted-foreground">Assurance evidence</div>
      <h1 className="mt-1 text-2xl font-black tracking-tight">Correlated Evidence Graph</h1>
      <p className="mt-1 text-sm text-muted-foreground">Live correlation signals and persisted evidence mapped to the requested control, validation and finding context.</p>
    </header>

    {hasContext && <section aria-label="Evidence investigation context" className="rounded-2xl border bg-card p-4">
      <h2 className="text-sm font-semibold">Investigation context</h2>
      <dl className="mt-3 grid gap-2 text-xs md:grid-cols-2">
        {controlId && <div><dt className="text-muted-foreground">Control</dt><dd className="mt-1 break-all font-mono">{controlId}</dd></div>}
        {validationId && <div><dt className="text-muted-foreground">Validation</dt><dd className="mt-1 break-all font-mono">{validationId}</dd></div>}
        {findingId && <div><dt className="text-muted-foreground">Finding</dt><dd className="mt-1 break-all font-mono">{findingId}</dd></div>}
        {evidenceId && <div><dt className="text-muted-foreground">Evidence</dt><dd className="mt-1 break-all font-mono">{evidenceId}</dd></div>}
      </dl>
    </section>}

    {(validationId || evidenceId) && <section aria-label="Linked evidence records" className="space-y-3 rounded-2xl border bg-card p-4">
      <h2 className="text-sm font-semibold">Linked evidence records</h2>
      {evidenceRecords.length ? evidenceRecords.map((record) => <article key={record.id} className="rounded-xl border bg-background p-4">
        <div className="flex flex-wrap items-center gap-2 text-xs"><span className="break-all font-mono font-semibold">{record.id}</span><span className="rounded-full border px-2 py-0.5">{record.evidence_type || 'unknown'}</span><span className="text-muted-foreground">{record.source || 'unknown source'}</span></div>
        {record.sha256 && <div className="mt-2 break-all font-mono text-[10px] text-muted-foreground">SHA-256 {record.sha256}</div>}
        <pre className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-muted/20 p-3 text-[10px]">{JSON.stringify(record.metadata ?? {}, null, 2)}</pre>
      </article>) : <p className="text-sm text-muted-foreground">No persisted evidence records matched this investigation context.</p>}
    </section>}

    <EvidenceGraph nodes={nodes} edges={edges} />
  </div>
}
