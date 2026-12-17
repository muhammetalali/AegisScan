import { useMemo, type KeyboardEvent } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Activity, AlertTriangle, ArrowRight, Bug, FileText, FolderKanban, Play, Server, ShieldCheck, Target, TrendingUp } from 'lucide-react'
import { apiHelpers } from '@/services/api'
import { cn } from '@/utils/cn'

const tabs = [
  ['overview', 'Overview', FolderKanban], ['assets', 'Assets', Server], ['validations', 'Validations', Activity],
  ['findings', 'Findings', Bug], ['evidence', 'Evidence', FileText], ['compliance', 'Compliance', ShieldCheck],
  ['posture', 'Posture', TrendingUp],
] as const

type TabKey = typeof tabs[number][0]
type ApiRecord = Record<string, any>

const isTab = (value: string | null): value is TabKey => tabs.some(([key]) => key === value)
const records = (value: unknown): ApiRecord[] => Array.isArray(value) ? value : []
const numberValue = (value: unknown): number | null => {
  if (value == null || value === '') return null
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : null
}
const dateValue = (value: unknown) => {
  if (!value) return 'Not reported'
  const date = new Date(String(value))
  return Number.isNaN(date.getTime()) ? 'Not reported' : date.toLocaleString()
}
const textValue = (value: unknown, fallback = 'Not reported') => value == null || value === '' ? fallback : String(value)
const idValue = (value: unknown) => value == null || value === '' ? null : String(value)

function EmptyPanel({ title, detail, link, linkLabel }: { title: string; detail: string; link?: string; linkLabel?: string }) {
  return <div className="rounded-xl border border-dashed p-10 text-center">
    <h2 className="font-semibold">{title}</h2>
    <p className="mx-auto mt-2 max-w-2xl text-sm text-muted-foreground">{detail}</p>
    {link && linkLabel && <Link to={link} className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-primary hover:underline">{linkLabel}<ArrowRight className="h-3 w-3" /></Link>}
  </div>
}

function RiskExposure({ findings }: { findings: ApiRecord[] }) {
  const bars = useMemo(() => {
    const counts = ['critical', 'high', 'medium', 'low', 'informational', 'info'].map((severity) => findings.filter((finding) => String(finding.severity).toLowerCase() === severity).length)
    // Some APIs use "info" and others "informational"; display them as one severity.
    counts[4] += counts[5]
    counts.pop()
    const max = Math.max(...counts, 1)
    return counts.map((count, index) => ({ label: ['Critical', 'High', 'Medium', 'Low', 'Info'][index], count, width: `${count ? Math.max(4, count / max * 100) : 0}%` }))
  }, [findings])
  const critical = findings.filter((finding) => String(finding.severity).toLowerCase() === 'critical').length
  const high = findings.filter((finding) => String(finding.severity).toLowerCase() === 'high').length
  return <section className="rounded-2xl border bg-card p-5">
    <div className="flex items-center justify-between gap-3"><div><h2 className="font-semibold">Risk exposure</h2><p className="mt-1 text-xs text-muted-foreground">Loaded findings by severity</p></div><span className="text-xs rounded-full border px-2 py-1">{critical ? 'Critical findings loaded' : high ? 'High findings loaded' : 'No critical or high findings loaded'}</span></div>
    <div className="mt-6 space-y-4">{bars.map((bar) => <div key={bar.label} className="grid grid-cols-[80px_1fr_30px] items-center gap-3 text-xs"><span className="text-muted-foreground">{bar.label}</span><div className="h-2 rounded-full bg-muted overflow-hidden"><div className="h-full rounded-full bg-primary transition-all" style={{ width: bar.width }} /></div><span className="text-right font-medium">{bar.count}</span></div>)}</div>
  </section>
}

function FindingRows({ findings, limit }: { findings: ApiRecord[]; limit?: number }) {
  const visible = typeof limit === 'number' ? findings.slice(0, limit) : findings
  if (!visible.length) return <EmptyPanel title="No findings in this project response" detail="The project API did not return any finding records for this workspace." />
  return <div className="divide-y">{visible.map((finding, index) => {
    const findingId = idValue(finding.id)
    const content = <><span className={cn('w-fit rounded px-2 py-1 text-[11px] font-semibold uppercase', String(finding.severity).toLowerCase() === 'critical' ? 'bg-red-600 text-white' : 'bg-muted')}>{textValue(finding.severity, 'Not reported')}</span><div className="min-w-0 flex-1"><div className="font-medium">{textValue(finding.title, findingId ? `Finding ${findingId}` : 'Unnamed finding')}</div><div className="mt-1 text-xs text-muted-foreground">{textValue(finding.asset, 'No asset reported')} · CVSS {textValue(finding.cvss ?? finding.cvss_score, '—')}</div><div className="mt-1 text-xs text-muted-foreground">Status · {textValue(finding.status)}</div></div><span className="text-xs text-muted-foreground">Confidence {finding.confidence == null || finding.confidence === '' ? '—' : String(finding.confidence)}</span></>
    return findingId ? <Link key={findingId} to={`/vulnerabilities/${encodeURIComponent(findingId)}`} className="flex flex-col gap-3 p-4 hover:bg-muted/20 md:flex-row md:items-center">{content}<ArrowRight className="h-4 w-4 text-muted-foreground" /></Link> : <div key={index} className="flex flex-col gap-3 p-4 md:flex-row md:items-center">{content}</div>
  })}</div>
}

function Overview({ assets, validations, findings }: { assets: ApiRecord[]; validations: ApiRecord[]; findings: ApiRecord[] }) {
  const prioritized = findings.filter((finding) => ['critical', 'high'].includes(String(finding.severity).toLowerCase()))
  return <div className="space-y-4">
    <div className="grid gap-4 lg:grid-cols-5"><div className="lg:col-span-3"><RiskExposure findings={findings} /></div><section className="rounded-2xl border bg-card p-5 lg:col-span-2"><h2 className="font-semibold">Validation activity</h2><p className="mt-1 text-xs text-muted-foreground">Recent execution state returned for this project</p><div className="mt-5 space-y-4">{validations.slice(0, 4).map((validation, index) => <div key={idValue(validation.id) ?? index} className="flex gap-3"><div className="mt-1 h-2.5 w-2.5 shrink-0 rounded-full bg-primary ring-4 ring-primary/10" /><div className="min-w-0 flex-1"><div className="flex justify-between gap-2"><span className="truncate text-sm font-medium">{textValue(validation.name ?? validation.profile, idValue(validation.id) ? `Validation ${validation.id}` : 'Unnamed validation')}</span><span className="text-[11px] text-muted-foreground">{textValue(validation.status, '—')}</span></div><div className="mt-1 text-xs text-muted-foreground">{dateValue(validation.created_at)}</div></div></div>)}{!validations.length && <div className="rounded-xl border border-dashed p-6 text-center text-xs text-muted-foreground">No validations recorded in this project response.</div>}</div></section></div>
    <section className="overflow-hidden rounded-2xl border bg-card"><div className="flex items-center justify-between border-b p-5"><div><h2 className="font-semibold">Critical attention</h2><p className="mt-1 text-xs text-muted-foreground">Critical and high findings in the loaded project data</p></div><Link to="?tab=findings" className="text-xs text-primary hover:underline">View project findings <ArrowRight className="inline h-3 w-3" /></Link></div>{prioritized.length ? <FindingRows findings={prioritized} limit={5} /> : <EmptyPanel title="No critical or high findings loaded" detail="This summary reflects only the finding records returned by the project API." />}</section>
    {!assets.length && !validations.length && !findings.length && <p className="text-xs text-muted-foreground">No asset, validation, or finding records were included for this project.</p>}
  </div>
}

function AssetsPanel({ assets }: { assets: ApiRecord[] }) {
  return <section className="overflow-hidden rounded-2xl border bg-card"><div className="border-b p-5"><h2 className="font-semibold">Project assets</h2><p className="mt-1 text-xs text-muted-foreground">Asset inventory returned by the project API</p></div>{assets.length ? <div className="divide-y">{assets.map((asset, index) => <div key={idValue(asset.id) ?? index} className="grid gap-3 p-4 text-sm md:grid-cols-[minmax(0,1.5fr)_1fr_1fr_1fr] md:items-center"><div><div className="font-medium">{textValue(asset.name, 'Unnamed asset')}</div><div className="mt-1 font-mono text-[11px] text-muted-foreground">{idValue(asset.id) ?? 'No asset ID reported'}</div></div><div><div className="text-[10px] uppercase text-muted-foreground">Type</div>{textValue(asset.type)}</div><div><div className="text-[10px] uppercase text-muted-foreground">Environment / criticality</div>{textValue(asset.environment, '—')} · {textValue(asset.criticality, '—')}</div><div><div className="text-[10px] uppercase text-muted-foreground">Recorded scans</div>{numberValue(asset.scan_count) ?? '—'}<div className="mt-1 text-[11px] text-muted-foreground">Last scanned {dateValue(asset.last_scanned_at)}</div></div></div>)}</div> : <EmptyPanel title="No project assets returned" detail="No asset records were included in this project response." link="/assets" linkLabel="Open asset inventory" />}</section>
}

function ValidationsPanel({ validations }: { validations: ApiRecord[] }) {
  return <section className="overflow-hidden rounded-2xl border bg-card"><div className="border-b p-5"><h2 className="font-semibold">Project validations</h2><p className="mt-1 text-xs text-muted-foreground">Persisted validation records and their reported execution state</p></div>{validations.length ? <div className="divide-y">{validations.map((validation, index) => {
    const validationId = idValue(validation.id)
    const completed = String(validation.status).toLowerCase() === 'completed'
    const target = validationId ? `/scan/${encodeURIComponent(validationId)}/${completed ? 'results' : 'progress'}` : null
    return <div key={validationId ?? index} className="flex flex-col gap-4 p-4 md:flex-row md:items-center"><div className="min-w-0 flex-1"><div className="font-medium">{textValue(validation.name, validationId ? `Validation ${validationId}` : 'Unnamed validation')}</div><div className="mt-1 font-mono text-[11px] text-muted-foreground">{validationId ?? 'No validation ID reported'}</div><div className="mt-1 text-xs text-muted-foreground">Created {dateValue(validation.created_at)} · Completed {dateValue(validation.completed_at)}</div></div><div className="grid grid-cols-2 gap-3 text-xs md:grid-cols-4"><span>Status<br /><strong>{textValue(validation.status)}</strong></span><span>Progress<br /><strong>{numberValue(validation.progress) == null ? '—' : `${numberValue(validation.progress)}%`}</strong></span><span>Score<br /><strong>{numberValue(validation.security_score) == null ? '—' : `${numberValue(validation.security_score)}/100`}</strong></span><span>Findings<br /><strong>{numberValue(validation.findings_count) ?? '—'}</strong></span></div>{target && <Link to={target} className="inline-flex items-center gap-1 text-xs font-semibold text-primary hover:underline">{completed ? 'View results' : 'View progress'}<ArrowRight className="h-3 w-3" /></Link>}</div>
  })}</div> : <EmptyPanel title="No validations returned" detail="No validation records were included in this project response." />}</section>
}

function EvidencePanel({ evidence }: { evidence: ApiRecord[] }) {
  return <section className="overflow-hidden rounded-2xl border bg-card"><div className="border-b p-5"><h2 className="font-semibold">Project evidence</h2><p className="mt-1 text-xs text-muted-foreground">Only evidence identifiers and metadata explicitly returned by the API are shown</p></div>{evidence.length ? <div className="divide-y">{evidence.map((item, index) => <div key={idValue(item.id) ?? index} className="grid gap-3 p-4 text-sm md:grid-cols-2 lg:grid-cols-4"><div><div className="text-[10px] uppercase text-muted-foreground">Evidence ID</div><span className="break-all font-mono text-xs">{idValue(item.id ?? item.evidence_id) ?? 'Not reported'}</span></div><div><div className="text-[10px] uppercase text-muted-foreground">Source / type</div>{textValue(item.source)} · {textValue(item.evidence_type ?? item.type)}</div><div><div className="text-[10px] uppercase text-muted-foreground">Finding ID</div><span className="break-all font-mono text-xs">{idValue(item.finding_id) ?? 'Not reported'}</span></div><div><div className="text-[10px] uppercase text-muted-foreground">Collected</div>{dateValue(item.collected_at ?? item.created_at)}{item.sha256 && <div className="mt-1 break-all font-mono text-[10px] text-muted-foreground">SHA-256 {String(item.sha256)}</div>}</div></div>)}</div> : <EmptyPanel title="No project evidence records available here" detail="The project response did not include evidence records. This does not establish that evidence is absent; use the evidence workspace to inspect records available to your account." link="/evidence" linkLabel="Open evidence workspace" />}</section>
}

function CompliancePanel({ compliance }: { compliance: ApiRecord[] }) {
  return <section className="overflow-hidden rounded-2xl border bg-card"><div className="border-b p-5"><h2 className="font-semibold">Project compliance</h2><p className="mt-1 text-xs text-muted-foreground">Control results are displayed only when supplied by the API</p></div>{compliance.length ? <div className="divide-y">{compliance.map((control, index) => <div key={idValue(control.id) ?? index} className="grid gap-3 p-4 text-sm md:grid-cols-[1fr_1.5fr_1fr_1fr]"><div><div className="text-[10px] uppercase text-muted-foreground">Framework</div>{textValue(control.framework)}</div><div><div className="text-[10px] uppercase text-muted-foreground">Control</div>{textValue(control.control ?? control.name)}</div><div><div className="text-[10px] uppercase text-muted-foreground">Reported status</div>{textValue(control.status)}</div><div><div className="text-[10px] uppercase text-muted-foreground">Findings / evidence</div>{numberValue(control.finding_count ?? control.findings_count) ?? '—'} / {numberValue(control.evidence_count) ?? '—'}</div></div>)}</div> : <EmptyPanel title="No project compliance results available here" detail="The project response did not include control assessment results. No compliance status is inferred from findings or security scores." link="/compliance" linkLabel="Open compliance workspace" />}</section>
}

function PosturePanel({ project, validations, findings }: { project: ApiRecord; validations: ApiRecord[]; findings: ApiRecord[] }) {
  const score = numberValue(project.security_score ?? project.score)
  const averageRisk = numberValue(project.average_risk_score)
  const lastValidation = project.last_validation && typeof project.last_validation === 'object' ? project.last_validation : null
  return <div className="space-y-4"><section className="rounded-2xl border bg-card p-5"><h2 className="font-semibold">Project posture</h2><p className="mt-1 text-xs text-muted-foreground">Reported project metrics, without deriving assurance or compliance from absence of findings</p><div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">{[
    ['Security score', score == null ? 'Not reported' : `${score}/100`],
    ['Reported project risk', textValue(project.risk)],
    ['Average finding risk', averageRisk == null ? 'Not reported' : String(averageRisk)],
    ['Loaded validations', String(validations.length)],
  ].map(([label, value]) => <div key={label} className="rounded-xl border bg-background p-4"><div className="text-xs text-muted-foreground">{label}</div><div className="mt-2 text-xl font-bold">{value}</div></div>)}</div>{lastValidation ? <div className="mt-4 rounded-xl border bg-background p-4 text-sm"><div className="font-medium">Last reported validation</div><div className="mt-2">{textValue(lastValidation.name, idValue(lastValidation.id) ?? 'Unnamed validation')}</div><div className="mt-1 text-xs text-muted-foreground">Status {textValue(lastValidation.status)} · Created {dateValue(lastValidation.created_at)} · Completed {dateValue(lastValidation.completed_at)}</div></div> : <div className="mt-4 rounded-xl border border-dashed p-4 text-xs text-muted-foreground">No last-validation summary was reported for this project.</div>}</section><RiskExposure findings={findings} /></div>
}

export const ProjectDetail = () => {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const requestedTab = searchParams.get('tab')
  const activeTab: TabKey = isTab(requestedTab) ? requestedTab : 'overview'
  const onTabKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const current = tabs.findIndex(([key]) => key === activeTab)
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : event.key === 'ArrowRight' ? (current + 1) % tabs.length : event.key === 'ArrowLeft' ? (current - 1 + tabs.length) % tabs.length : null
    if (next == null) return
    event.preventDefault()
    const nextTab = tabs[next][0]
    navigate(`/projects/${id}?tab=${nextTab}`)
    document.getElementById(`project-tab-${nextTab}`)?.focus()
  }
  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ['project-workspace', id],
    queryFn: () => apiHelpers.get<any>(`/projects/${id}`),
    enabled: !!id,
  })

  const project = data?.project ?? data
  const assets = records(data?.assets ?? project?.assets)
  const findings = records(data?.findings ?? project?.findings)
  const validations = records(data?.validations ?? project?.validations)
  const findingEvidence = findings.flatMap((finding) => {
    if (Array.isArray(finding.evidence)) return finding.evidence
    return finding.evidence_id ? [{ id: finding.evidence_id, finding_id: finding.id }] : []
  })
  const evidence = records(data?.evidence ?? project?.evidence).concat(findingEvidence)
  const compliance = records(data?.compliance ?? project?.compliance)
  const score = numberValue(project?.security_score ?? project?.score)
  const critical = findings.filter((finding) => String(finding.severity).toLowerCase() === 'critical').length
  const high = findings.filter((finding) => String(finding.severity).toLowerCase() === 'high').length

  if (isLoading) return <div className="space-y-5 animate-pulse"><div className="h-28 rounded-2xl bg-muted" /><div className="grid gap-3 md:grid-cols-5">{[1, 2, 3, 4, 5].map((item) => <div key={item} className="h-24 rounded-xl bg-muted" />)}</div><div className="h-72 rounded-2xl bg-muted" /></div>
  if (isError || !project) return <div className="rounded-2xl border bg-card p-10 text-center"><AlertTriangle className="mx-auto h-8 w-8 text-amber-500" /><h2 className="mt-3 font-semibold">Unable to load project workspace</h2><p className="mt-1 text-sm text-muted-foreground">The project could not be retrieved from the API.</p><button onClick={() => refetch()} className="mt-5 rounded-lg bg-primary px-4 py-2 text-sm text-primary-foreground">Retry</button></div>

  return <div className="space-y-5">
    <div className="flex items-center gap-2 text-sm text-muted-foreground"><Link to="/projects" className="hover:text-foreground">Projects</Link><span>/</span><span>{textValue(project.name, id)}</span></div>
    <section className="overflow-hidden rounded-2xl border bg-card">
      <div className="flex flex-col gap-5 p-5 md:p-6 lg:flex-row lg:items-end lg:justify-between"><div><div className="flex items-center gap-2 text-xs uppercase tracking-wider text-muted-foreground"><Target className="h-3.5 w-3.5" /> Security workspace</div><h1 className="mt-2 text-2xl font-bold tracking-tight md:text-3xl">{textValue(project.name, id)}</h1><p className="mt-1 text-sm text-muted-foreground">{textValue(project.description, 'No project description provided.')}</p><div className="mt-4 flex flex-wrap gap-2 text-xs"><span className="rounded-full border px-2.5 py-1">Owner · {textValue(project.owner_name ?? project.owner)}</span><span className="rounded-full border px-2.5 py-1">Environment · {textValue(project.environment, '—')}</span><span className="rounded-full border px-2.5 py-1">Status · {textValue(project.status)}</span></div></div><div className="flex gap-2"><Link to={`/projects/${id}/assess`} className="inline-flex items-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-sm font-medium text-primary-foreground"><Play className="h-4 w-4" /> Start Assessment</Link><Link to="/assets" className="inline-flex items-center gap-2 rounded-lg border px-4 py-2.5 text-sm font-medium hover:bg-accent"><Server className="h-4 w-4" /> Asset Inventory</Link></div></div>
      <div className="overflow-x-auto border-t"><div role="tablist" aria-label="Project sections" onKeyDown={onTabKeyDown} className="flex min-w-max px-3">{tabs.map(([key, label, Icon]) => <Link key={key} id={`project-tab-${key}`} role="tab" aria-selected={activeTab === key} aria-controls={`project-panel-${key}`} aria-current={activeTab === key ? 'page' : undefined} tabIndex={activeTab === key ? 0 : -1} to={`/projects/${id}?tab=${key}`} className={cn('border-b-2 px-3.5 py-3 text-xs font-medium', activeTab === key ? 'border-primary text-primary' : 'border-transparent text-muted-foreground hover:text-foreground')}><Icon className="mr-1.5 inline h-3.5 w-3.5" />{label}</Link>)}</div></div>
    </section>
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">{[
      ['Security Score', score == null ? '—' : `${score}/100`, score == null ? 'No score reported' : 'Reported project score'],
      ['Critical', critical, critical ? 'Loaded critical findings' : 'None in loaded findings'],
      ['High', high, high ? 'Loaded high findings' : 'None in loaded findings'],
      ['Assets', assets.length, 'Loaded asset records'],
      ['Validations', validations.length, 'Loaded validation records'],
    ].map(([label, value, hint]) => <div key={String(label)} className="rounded-xl border bg-card p-4"><div className="text-xs text-muted-foreground">{label}</div><div className="mt-2 text-2xl font-bold">{value}</div><div className={cn('mt-1 text-[11px]', label === 'Critical' && critical ? 'text-red-500' : 'text-muted-foreground')}>{hint}</div></div>)}</div>
    <div key={activeTab} id={`project-panel-${activeTab}`} role="tabpanel" aria-labelledby={`project-tab-${activeTab}`} tabIndex={0}>
      {activeTab === 'overview' && <Overview assets={assets} validations={validations} findings={findings} />}
      {activeTab === 'assets' && <AssetsPanel assets={assets} />}
      {activeTab === 'validations' && <ValidationsPanel validations={validations} />}
      {activeTab === 'findings' && <section className="overflow-hidden rounded-2xl border bg-card"><div className="border-b p-5"><h2 className="font-semibold">Project findings</h2><p className="mt-1 text-xs text-muted-foreground">Finding records returned by the project API</p></div><FindingRows findings={findings} /></section>}
      {activeTab === 'evidence' && <EvidencePanel evidence={evidence} />}
      {activeTab === 'compliance' && <CompliancePanel compliance={compliance} />}
      {activeTab === 'posture' && <PosturePanel project={project} validations={validations} findings={findings} />}
    </div>
  </div>
}
