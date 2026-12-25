import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthProvider } from '@/auth/AuthContext'
import { WorkspaceProvider } from '@/auth/WorkspaceContext'
import { AttackSurfacePage } from '@/pages/AttackSurfacePage'

function route(body: unknown) {
  return new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } })
}

describe('AttackSurfacePage', () => {
  beforeEach(() => {
    localStorage.clear()
    localStorage.setItem('secuscan:workspace', 'personal')
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/auth/refresh')) {
        return route({ access_token: 'token', user: { id: 'u1', email: 'admin@test', name: 'Admin', role: 'admin', created_at: '' } })
      }
      if (url.includes('/attack-surface/summary')) return route({ assets: 1 })
      if (url.includes('/attack-surface')) {
        return route({ items: [{
          id: 'asset-1', asset_key: 'host:example.test', hostname: 'example.test',
          url: 'https://example.test', last_seen_at: '2026-01-01T00:00:00Z',
          metadata: { ports: [{ port: 443, proto: 'tcp' }], services: [{ product: 'https' }], technologies: ['nginx'], source_task_ids: ['task-12345678'] },
        }] })
      }
      return route({ items: [] })
    }))
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    localStorage.clear()
  })

  it('shows inventory details, source scan links, and client-side group-by options', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <MemoryRouter>
        <QueryClientProvider client={qc}>
          <AuthProvider>
            <WorkspaceProvider><AttackSurfacePage /></WorkspaceProvider>
          </AuthProvider>
        </QueryClientProvider>
      </MemoryRouter>,
    )

    expect((await screen.findAllByText('example.test', { exact: false })).length).toBeGreaterThan(0)
    expect(screen.getByText('443/tcp, https, nginx')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'task-123' }).getAttribute('href')).toBe('/tasks/task-12345678')
    fireEvent.change(screen.getByLabelText('Group by'), { target: { value: 'technology' } })
    expect(screen.getByText('nginx')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Export CSV' })).toBeTruthy()
  })
})
