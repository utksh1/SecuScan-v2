import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { TasksPage } from '@/pages/Tasks'
import { AuthProvider } from '@/auth/AuthContext'
import { WorkspaceProvider } from '@/auth/WorkspaceContext'

const TASK = {
  id: 't1',
  user_id: 'u1',
  plugin_id: 'port-scanner',
  plugin_name: 'Port Scanner',
  target: '127.0.0.1',
  status: 'completed',
  inputs: {},
  options: {},
  created_at: new Date().toISOString(),
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/tasks']}>
        <AuthProvider>
          <WorkspaceProvider>
            <TasksPage />
          </WorkspaceProvider>
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('TasksPage', () => {
  let taskCalls: string[]
  beforeEach(() => {
    taskCalls = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        const json = (body: unknown) =>
          new Response(JSON.stringify(body), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          })
        if (url.includes('/auth/refresh')) {
          return json({
            access_token: 't',
            user: { id: 'u1', email: 'a@b.c', name: 'A', role: 'scanner', created_at: '' },
          })
        }
        if (url.includes('/workspaces')) {
          return json({
            items: [],
            personal: { id: null, name: 'Personal', tasks_total: 0, tasks_active: 0 },
          })
        }
        if (url.includes('/tasks?')) {
          taskCalls.push(url)
          // Slow enough that a refetch per keystroke would show the spinner.
          await new Promise((r) => setTimeout(r, 30))
          return json({ items: [TASK], total: 1 })
        }
        return json({})
      }),
    )
  })
  afterEach(() => vi.unstubAllGlobals())

  it('keeps the search box mounted while typing and searches once', async () => {
    renderPage()
    await screen.findByText('127.0.0.1')
    const input = screen.getByPlaceholderText(/Search target or scanner/i) as HTMLInputElement
    for (const ch of ['a', 'b', 'c']) {
      fireEvent.change(screen.getByPlaceholderText(/Search target or scanner/i), {
        target: { value: input.value + ch },
      })
      await new Promise((r) => setTimeout(r, 20))
    }
    // Regression: the search term was part of the query key and the page
    // early-returned a spinner while loading, remounting the input on
    // every keystroke (focus and typed characters were lost).
    const after = screen.getByPlaceholderText(/Search target or scanner/i) as HTMLInputElement
    expect(after).toBe(input)
    expect(after.value).toBe('abc')
    // Debounced: one search request for the whole word, not one per key.
    await new Promise((r) => setTimeout(r, 450))
    const searches = taskCalls.filter((u) => new URL(u, 'http://x').searchParams.get('search'))
    expect(searches.map((u) => new URL(u, 'http://x').searchParams.get('search'))).toEqual(['abc'])
  })
})
