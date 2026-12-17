// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/services/api', () => ({ apiHelpers: { get: api.get } }))
vi.mock('@/stores/languageStore', () => ({
  useLanguageStore: (selector: (state: { t: (key: string) => string }) => unknown) => selector({ t: (key: string) => key }),
}))

import { ValidationResults } from './ValidationResults'

beforeEach(() => {
  api.get.mockReset()
  api.get.mockImplementation(async (path: string) => {
    if (path === '/validations/validation-1/results') return {
      overview: {
        risk_score: 0,
        findings_count: 0,
        assets_count: 0,
        evidence_count: 0,
        severity_counts: {},
        engines_executed: 1,
        validation_summary: 'failed; progress 100%; phase failed',
      },
      assets: [],
      controls: [],
    }
    if (path === '/validations/validation-1') return {
      id: 'validation-1', target_value: 'authorized-lab', status: 'failed', created_at: '2026-01-01T00:00:00Z',
    }
    throw new Error(`Unexpected request: ${path}`)
  })
})
afterEach(() => cleanup())

describe('ValidationResults execution status', () => {
  it('never labels a failed validation as completed even when a result workspace exists', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/validations/validation-1/results']}><Routes><Route path="/validations/:id/results" element={<ValidationResults />} /></Routes></MemoryRouter></QueryClientProvider>)

    expect(await screen.findByText('failed')).toBeTruthy()
    expect(screen.queryByText('Completed')).toBeNull()
    expect(screen.queryByText('completed')).toBeNull()
  })
})
