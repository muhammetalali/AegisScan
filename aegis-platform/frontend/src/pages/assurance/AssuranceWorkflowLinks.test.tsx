// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn() }))
vi.mock('@/services/api', () => ({ apiHelpers: api }))
vi.mock('@/stores/languageStore', () => ({
  useLanguageStore: (selector: (state: { t: (key: string) => string }) => unknown) => selector({ t: (key: string) => key }),
}))

import { SecurityAssuranceCommandCenterPage } from '@/pages/compliance/SecurityAssuranceCommandCenterPage'
import { CorrelationConflictPage } from '@/pages/compliance/CorrelationConflictPage'
import { CISOExecutivePage } from '@/pages/executive/CISOExecutivePage'
import { PolicyStudioPage } from './PolicyStudioPage'

function mount(element: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } })
  return render(<QueryClientProvider client={client}><MemoryRouter>{element}</MemoryRouter></QueryClientProvider>)
}

beforeEach(() => {
  api.get.mockReset()
  api.post.mockReset()
  api.put.mockReset()
})
afterEach(() => cleanup())

describe('security workflow navigation', () => {
  it('links assurance investigation and reporting with the real control and validation IDs', async () => {
    api.get.mockImplementation(async (path: string) => {
      if (path === '/validations') return [{ id: 'validation-1' }]
      if (path === '/validations/validation-1/compliance') return [{ id: 'control-1', control: 'Access control', framework: 'ISO 27001', status: 'partial', finding_count: 2 }]
      throw new Error(`Unexpected request: ${path}`)
    })
    mount(<SecurityAssuranceCommandCenterPage />)
    expect((await screen.findByRole('link', { name: 'Investigate' })).getAttribute('href')).toBe('/assurance/evidence?control_id=control-1&validation_id=validation-1')
    expect(screen.getByRole('link', { name: 'Executive report' }).getAttribute('href')).toBe('/reports?control_id=control-1&validation_id=validation-1')
  })

  it('links conflict evidence inspection to the evidence graph with all relevant identifiers', async () => {
    api.get.mockResolvedValue([{ finding_id: 'finding-1', type: 'disagreement', recommendation: 'Review both observations', validations: [{ id: 'validation-1', finding_present: true, engine: 'scanner-a', evidence_id: 'evidence-1' }] }])
    mount(<CorrelationConflictPage />)
    expect((await screen.findByRole('link', { name: 'Inspect evidence' })).getAttribute('href')).toBe('/assurance/evidence?evidence_id=evidence-1&validation_id=validation-1&finding_id=finding-1')
  })

  it('links the CISO risk review to the existing severity-ranked findings page', async () => {
    api.get.mockImplementation(async (path: string) => {
      if (path === '/dashboard/summary' || path === '/dashboard/risk-distribution') return {}
      if (path === '/assurance/correlations/summary') return { conflicts: 0, confidence: 80 }
      throw new Error(`Unexpected request: ${path}`)
    })
    mount(<CISOExecutivePage />)
    expect((await screen.findByRole('link', { name: 'Review top risks' })).getAttribute('href')).toBe('/vulnerabilities')
    expect(screen.getByRole('link', { name: 'Executive reports' }).getAttribute('href')).toBe('/reports')
    expect(screen.getByRole('link', { name: 'Review assurance conflicts' }).getAttribute('href')).toBe('/assurance/conflicts')
  })

  it('opens the real policy simulator instead of displaying a fabricated local result', async () => {
    api.get.mockResolvedValue({ items: [{ id: 'policy-1', version: 2, name: 'Production approvals', enabled: true, priority: 10, when: {}, actions: {} }] })
    mount(<PolicyStudioPage />)
    const policy = await screen.findByRole('button', { name: /Production approvals/ })
    const simulate = screen.getByRole('link', { name: 'Simulate' })
    expect(simulate.getAttribute('href')).toBe('/assurance/policies/simulate')
    fireEvent.click(policy)
    expect(simulate.getAttribute('href')).toBe('/assurance/policies/simulate?policy_id=policy-1')
    expect(screen.queryByText('Simulation result')).toBeNull()
    expect(screen.queryByText(/Simulation uses the current persisted policy/)).toBeNull()
  })
})
