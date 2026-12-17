// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/services/api', () => ({ apiHelpers: { get: api.get } }))
vi.mock('@/components/security/EvidenceGraph', () => ({
  EvidenceGraph: ({ nodes }: { nodes: { id: string }[] }) => <div data-testid="evidence-graph">{nodes.map((node) => node.id).join(',')}</div>,
}))

import { CorrelatedEvidenceGraphPage } from './CorrelatedEvidenceGraphPage'

beforeEach(() => {
  api.get.mockReset()
  api.get.mockImplementation(async (path: string) => {
    if (path === '/assurance/correlations/conflicts') return [{
      finding_id: 'finding-1', type: 'disagreement', recommendation: 'Review observations',
      validations: [
        { id: 'validation-1', finding_present: true, engine: 'scanner-a', evidence_id: 'evidence-1' },
        { id: 'validation-2', finding_present: false, engine: 'scanner-b', evidence_id: 'evidence-2' },
      ],
    }]
    if (path === '/validations/validation-1/evidence') return [
      { id: 'evidence-1', finding_id: 'finding-1', source: 'scanner-a', evidence_type: 'validation_output', sha256: 'a'.repeat(64), metadata: { result: 'persisted observation' } },
      { id: 'evidence-2', finding_id: 'finding-1', source: 'scanner-b', evidence_type: 'validation_output', sha256: 'b'.repeat(64), metadata: {} },
    ]
    throw new Error(`Unexpected request: ${path}`)
  })
})
afterEach(() => cleanup())

describe('CorrelatedEvidenceGraphPage deep links', () => {
  it('opens the requested evidence record and scopes the graph to its validation and finding', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/assurance/evidence?evidence_id=evidence-1&validation_id=validation-1&finding_id=finding-1']}><CorrelatedEvidenceGraphPage /></MemoryRouter></QueryClientProvider>)

    expect(await screen.findByText('persisted observation', { exact: false })).toBeTruthy()
    expect(screen.getByTestId('evidence-graph').textContent).toContain('validation:validation-1')
    expect(screen.getByTestId('evidence-graph').textContent).not.toContain('validation:validation-2')
    expect(screen.queryByText('b'.repeat(64))).toBeNull()
    expect(api.get).toHaveBeenCalledWith('/validations/validation-1/evidence')
  })
})
