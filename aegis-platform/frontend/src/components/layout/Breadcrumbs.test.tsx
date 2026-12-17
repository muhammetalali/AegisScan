// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it } from 'vitest'
import { Breadcrumbs } from './Breadcrumbs'

function mount(path: string) {
  return render(<MemoryRouter initialEntries={[path]}><Breadcrumbs /></MemoryRouter>)
}

afterEach(() => cleanup())

describe('breadcrumb route safety', () => {
  it.each([
    '/validations/new',
    '/validations/not-a-slug/results',
    '/scan/not-a-slug/results',
  ])('does not construct nonexistent validation or scan links for %s', (path) => {
    mount(path)
    expect(screen.getByRole('navigation', { name: 'Breadcrumb' })).toBeTruthy()
    expect(screen.queryByRole('link', { name: 'Validations' })).toBeNull()
    for (const link of screen.getAllByRole('link')) {
      expect(link.getAttribute('href')).not.toBe('/validations')
      expect(link.getAttribute('href')).not.toBe('/validations/not-a-slug')
      expect(link.getAttribute('href')).not.toBe('/scan/not-a-slug')
    }
  })

  it('keeps links for route-backed ancestors', () => {
    mount('/scan/scan-1/results')
    expect(screen.getByRole('link', { name: 'Scans' }).getAttribute('href')).toBe('/scan')
    expect(screen.queryByRole('link', { name: 'scan-1' })).toBeNull()
  })
})
