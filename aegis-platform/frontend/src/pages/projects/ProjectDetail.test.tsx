// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/services/api', () => ({ apiHelpers: { get: api.get } }))

import { ProjectDetail } from './ProjectDetail'

const projectResponse = {
  project: {
    id: 'project-1', name: 'Payments security', description: 'Production payment services',
    owner: 'Security Team', environment: 'production', status: 'active',
    security_score: 82, risk: 'high', average_risk_score: 7.4,
    last_validation: { id: 'validation-1', name: 'Weekly validation', status: 'completed', created_at: '2026-01-01T00:00:00Z' },
  },
  assets: [{ id: 'asset-1', name: 'api.payments.test', type: 'domain', environment: 'production', criticality: 'high', scan_count: 3, last_scanned_at: '2026-01-01T00:00:00Z' }],
  validations: [
    { id: 'validation-1', name: 'Weekly validation', status: 'completed', progress: 100, security_score: 82, findings_count: 1, created_at: '2026-01-01T00:00:00Z', completed_at: '2026-01-01T01:00:00Z' },
    { id: 'validation-2', name: 'Running validation', status: 'running', progress: 40, created_at: '2026-01-02T00:00:00Z' },
  ],
  findings: [{ id: 'finding-1', title: 'Exposed administrative service', severity: 'critical', status: 'open', asset: 'api.payments.test', cvss: 9.1, confidence: 95 }],
}

function LocationProbe() {
  const location = useLocation()
  return <output data-testid="location">{location.pathname}{location.search}</output>
}

function mount(entry = '/projects/project-1?tab=overview') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } })
  return render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[entry]}><LocationProbe /><Routes><Route path="/projects/:id" element={<ProjectDetail />} /></Routes></MemoryRouter></QueryClientProvider>)
}

beforeEach(() => {
  api.get.mockReset()
  api.get.mockResolvedValue(projectResponse)
})
afterEach(() => cleanup())

describe('project workspace tabs', () => {
  it('renders seven deep-linked tabs with selected ARIA state and distinct API-backed content', async () => {
    mount()
    expect(await screen.findByRole('heading', { name: 'Payments security' })).toBeTruthy()
    expect(screen.getAllByRole('tab')).toHaveLength(7)
    expect(screen.getByRole('tab', { name: 'Overview' }).getAttribute('aria-selected')).toBe('true')
    expect(screen.getByRole('tabpanel', { name: 'Overview' })).toBeTruthy()
    expect(screen.getByText('Risk exposure')).toBeTruthy()

    fireEvent.click(screen.getByRole('tab', { name: 'Assets' }))
    expect(screen.getByRole('tab', { name: 'Assets' }).getAttribute('aria-selected')).toBe('true')
    expect(screen.getByRole('tab', { name: 'Overview' }).getAttribute('aria-selected')).toBe('false')
    expect(screen.getByRole('heading', { name: 'Project assets' })).toBeTruthy()
    expect(screen.getByText('api.payments.test')).toBeTruthy()
    expect(screen.queryByText('Risk exposure')).toBeNull()
    expect(screen.getByTestId('location').textContent).toBe('/projects/project-1?tab=assets')

    fireEvent.click(screen.getByRole('tab', { name: 'Validations' }))
    expect(screen.getByRole('heading', { name: 'Project validations' })).toBeTruthy()
    expect(screen.getByRole('link', { name: 'View results' }).getAttribute('href')).toBe('/scan/validation-1/results')
    expect(screen.getByRole('link', { name: 'View progress' }).getAttribute('href')).toBe('/scan/validation-2/progress')

    fireEvent.click(screen.getByRole('tab', { name: 'Findings' }))
    expect(screen.getByRole('heading', { name: 'Project findings' })).toBeTruthy()
    expect(screen.getByRole('link', { name: /Exposed administrative service/ }).getAttribute('href')).toBe('/vulnerabilities/finding-1')

    fireEvent.click(screen.getByRole('tab', { name: 'Compliance' }))
    expect(screen.getByRole('heading', { name: 'Project compliance' })).toBeTruthy()
    expect(screen.getByText('No project compliance results available here')).toBeTruthy()
    expect(screen.getByText(/No compliance status is inferred/)).toBeTruthy()

    fireEvent.click(screen.getByRole('tab', { name: 'Posture' }))
    expect(screen.getByRole('heading', { name: 'Project posture' })).toBeTruthy()
    expect(screen.getByText('Reported project risk')).toBeTruthy()
    expect(screen.getAllByText('82/100')).toHaveLength(2)
  })

  it('supports keyboard navigation while preserving deep-link state', async () => {
    mount()
    const tablist = await screen.findByRole('tablist', { name: 'Project sections' })
    fireEvent.keyDown(tablist, { key: 'ArrowRight' })
    expect(screen.getByRole('tab', { name: 'Assets' }).getAttribute('aria-selected')).toBe('true')
    expect(document.activeElement?.id).toBe('project-tab-assets')
    fireEvent.keyDown(tablist, { key: 'End' })
    expect(screen.getByRole('tab', { name: 'Posture' }).getAttribute('aria-selected')).toBe('true')
    expect(screen.getByTestId('location').textContent).toBe('/projects/project-1?tab=posture')
    fireEvent.keyDown(tablist, { key: 'Home' })
    expect(screen.getByRole('tab', { name: 'Overview' }).getAttribute('aria-selected')).toBe('true')
  })

  it('honors a valid deep link and safely falls back from an invalid query', async () => {
    const first = mount('/projects/project-1?tab=validations')
    expect(await screen.findByRole('heading', { name: 'Project validations' })).toBeTruthy()
    expect(screen.getByRole('tab', { name: 'Validations' }).getAttribute('aria-selected')).toBe('true')
    first.unmount()

    mount('/projects/project-1?tab=not-a-real-tab')
    expect(await screen.findByRole('tabpanel', { name: 'Overview' })).toBeTruthy()
    expect(screen.getByRole('tab', { name: 'Overview' }).getAttribute('aria-selected')).toBe('true')
    expect(screen.getByTestId('location').textContent).toBe('/projects/project-1?tab=not-a-real-tab')
  })

  it('does not invent evidence or compliance when those records are absent', async () => {
    mount('/projects/project-1?tab=evidence')
    expect(await screen.findByText('No project evidence records available here')).toBeTruthy()
    expect(screen.getByText(/This does not establish that evidence is absent/)).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Open evidence workspace' }).getAttribute('href')).toBe('/evidence')
  })

  it('shows evidence metadata only when it is present in API data', async () => {
    api.get.mockResolvedValue({ ...projectResponse, findings: [{ ...projectResponse.findings[0], evidence_id: 'evidence-123' }] })
    mount('/projects/project-1?tab=evidence')
    expect(await screen.findByText('evidence-123')).toBeTruthy()
    expect(screen.getByText('finding-1')).toBeTruthy()
    expect(screen.queryByText('No project evidence records available here')).toBeNull()
  })
})
