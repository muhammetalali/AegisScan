// @vitest-environment jsdom
import { describe, expect, it } from 'vitest'
import { api } from './api'

const adapterReturningHeaders = async (config: any) => ({
  data: { csrf: config.headers.get('X-CSRFToken') ?? null },
  status: 200,
  statusText: 'OK',
  headers: {},
  config,
})

describe('Django double-submit CSRF header', () => {
  it('sends csrftoken as X-CSRFToken on API mutations', async () => {
    document.cookie = 'csrftoken=django-test-token; path=/'
    const response = await api.post('/csrf-probe/', {}, { adapter: adapterReturningHeaders })

    expect(api.defaults.xsrfCookieName).toBe('csrftoken')
    expect(api.defaults.xsrfHeaderName).toBe('X-CSRFToken')
    expect(api.defaults.withXSRFToken).toBe(true)
    expect(response.data.csrf).toBe('django-test-token')
  })

  it('does not add the CSRF header to same-origin GET requests', async () => {
    document.cookie = 'csrftoken=django-test-token; path=/'
    const response = await api.get('/csrf-probe/', { adapter: adapterReturningHeaders })

    expect(response.data.csrf).toBeNull()
  })
})
