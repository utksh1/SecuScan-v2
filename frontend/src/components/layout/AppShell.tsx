import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import {
  LayoutDashboard,
  Blocks,
  ListChecks,
  ShieldAlert,
  GitBranch,
  Settings,
  CirclePlus,
  LogOut,
  ShieldCheck,
  Crosshair,
  Layers,
  ChevronDown,
  FileSpreadsheet,
  CalendarClock,
  Zap,
  Network,
  FileJson,
  Globe,
  Radio,
  Search,
} from 'lucide-react'
import { useAuth } from '@/auth/AuthContext'
import { useWorkspace } from '@/auth/WorkspaceContext'
import { useShortcuts } from '@/hooks/useShortcuts'
import { useI18n } from '@/i18n'
import { cn } from '@/utils/format'
import type { ReactNode } from 'react'
import { useState, useEffect, useRef } from 'react'

const NAV = [
  { to: '/', label: 'nav.dashboard', icon: LayoutDashboard, end: true },
  { to: '/scanners', label: 'nav.scanners', icon: Blocks },
  { to: '/tasks/new', label: 'nav.newTask', icon: CirclePlus },
  { to: '/tasks', label: 'nav.tasks', icon: ListChecks, end: true },
  { to: '/findings', label: 'nav.findings', icon: ShieldAlert },
  { to: '/sniper', label: 'nav.sniper', icon: Zap },
  { to: '/targets', label: 'nav.targets', icon: Crosshair, end: true },
  { to: '/surface', label: 'nav.surface', icon: Globe },
  { to: '/handlers', label: 'nav.handlers', icon: Radio },
  { to: '/reports', label: 'nav.reports', icon: FileSpreadsheet },
  { to: '/schedules', label: 'nav.schedules', icon: CalendarClock },
  { to: '/workflows', label: 'nav.workflows', icon: GitBranch },
  { to: '/vpn', label: 'nav.vpn', icon: Network },
  { to: '/settings', label: 'nav.settings', icon: Settings },
  { to: '/api/v1/openapi', label: 'nav.apiSpec', icon: FileJson, external: true },
]

function WorkspaceSwitcher() {
  const { t: tr } = useI18n()
  const { workspaces, selected, select } = useWorkspace()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  // Close on outside click.
  useEffect(() => {
    function onDoc(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', onDoc)
    return () => document.removeEventListener('mousedown', onDoc)
  }, [])

  const currentName =
    selected === 'personal' ? tr('common.personal') : (workspaces.find((w) => w.id === selected)?.name ?? tr('common.personal'))

  return (
    <div className="relative px-3 pb-3" ref={ref}>
      <button
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-2 rounded-lg border border-slate-700/80 bg-slate-800/60 px-3 py-2 text-left text-sm text-slate-200 transition-colors hover:bg-slate-800"
        aria-haspopup="listbox"
        aria-expanded={open}
      >
        <Layers className="h-4 w-4 shrink-0 text-brand-400" />
        <span className="min-w-0 flex-1 truncate">{currentName}</span>
        <ChevronDown className={cn('h-4 w-4 shrink-0 text-slate-500 transition-transform', open && 'rotate-180')} />
      </button>
      {open && (
        <div
          role="listbox"
          className="absolute left-3 right-3 z-40 mt-1 max-h-72 overflow-auto rounded-lg border border-slate-700 bg-slate-800 py-1 shadow-xl"
        >
          <button
            role="option"
            aria-selected={selected === 'personal'}
            key="personal"
            onClick={() => {
              select('personal')
              setOpen(false)
            }}
            className={cn(
              'flex w-full items-center justify-between px-3 py-2 text-sm',
              selected === 'personal'
                ? 'bg-brand-600/20 text-white'
                : 'text-slate-300 hover:bg-slate-700/60',
            )}
          >
            <span>{tr('common.personal')}</span>
          </button>
          {workspaces.map((w) => (
            <button
              role="option"
              aria-selected={selected === w.id}
              key={w.id}
              onClick={() => {
                select(w.id)
                setOpen(false)
              }}
              className={cn(
                'flex w-full items-center justify-between gap-2 px-3 py-2 text-sm',
                selected === w.id ? 'bg-brand-600/20 text-white' : 'text-slate-300 hover:bg-slate-700/60',
              )}
            >
              <span className="min-w-0 flex-1 truncate text-left">{w.name}</span>
              {w.tasks_active > 0 && (
                <span className="shrink-0 rounded-full bg-brand-500/20 px-2 py-0.5 text-[10px] font-medium text-brand-300">
                  {w.tasks_active} {tr('workspace.active')}
                </span>
              )}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const { paletteOpen, setPaletteOpen, helpOpen, setHelpOpen } = useShortcuts()
  const { locale, setLocale, t: tr } = useI18n()

  const pageTitle =
    NAV.find((n) => (n.end ? n.to === location.pathname : location.pathname.startsWith(n.to)))
      ?.label ?? 'SecuScan'

  return (
    <div className="flex min-h-screen">
      {/* Sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 flex w-60 flex-col bg-surface-sidebar text-slate-300">
        <div className="flex items-center gap-2.5 px-5 py-5">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-brand-600/20">
            <ShieldCheck className="h-5 w-5 text-brand-400" />
          </span>
          <div>
            <div className="text-base font-semibold tracking-tight text-white">SecuScan</div>
            <div className="text-[11px] text-slate-500">{tr('common.productTagline')}</div>
          </div>
        </div>

        <WorkspaceSwitcher />

        <nav className="mt-1 flex-1 space-y-1 px-3">
          {NAV.map((item) =>
            (item as { external?: boolean }).external ? (
              <a
                key={item.to}
                href={item.to}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium text-slate-400 transition-colors hover:bg-surface-sidebar-hover hover:text-slate-100"
              >
                <item.icon className="h-4 w-4" />
                {tr(item.label)}
              </a>
            ) : (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  cn(
                    'flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                    isActive
                      ? 'bg-brand-600/20 text-white'
                      : 'text-slate-400 hover:bg-surface-sidebar-hover hover:text-slate-100',
                  )
                }
              >
                <item.icon className="h-4 w-4" />
                {tr(item.label)}
              </NavLink>
            ),
          )}
        </nav>

        <div className="border-t border-slate-800 p-4">
          <div className="flex items-center gap-3">
            <span className="flex h-9 w-9 items-center justify-center rounded-full bg-slate-800 text-sm font-semibold text-brand-300">
              {(user?.name ?? '?').slice(0, 1).toUpperCase()}
            </span>
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-medium text-slate-200">{user?.name}</div>
              <div className="truncate text-xs capitalize text-slate-500">{user?.role}</div>
            </div>
            <button
              title={tr('common.signOut')}
              onClick={async () => {
                await logout()
                navigate('/login')
              }}
              className="rounded-lg p-2 text-slate-500 transition-colors hover:bg-slate-800 hover:text-slate-200"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Content */}
      <div className="ml-60 flex min-h-screen flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between border-b border-slate-200 bg-white/80 px-6 backdrop-blur">
          <h1 className="text-sm font-semibold text-slate-800">{tr(pageTitle)}</h1>
          <div className="text-xs text-slate-400">
            <button className="mr-3 rounded border border-slate-200 px-2 py-1 hover:bg-slate-50" onClick={() => setPaletteOpen(true)} title={tr('shortcuts.paletteTitle')}>
              <Search className="mr-1 inline h-3 w-3" />{tr('shortcuts.paletteKey')}
            </button>
            <button className="mr-3 rounded border border-slate-200 px-2 py-1 hover:bg-slate-50" onClick={() => setHelpOpen(true)} title={tr('shortcuts.title')}>?</button>
            <select aria-label={tr('common.language')} className="mr-3 rounded border border-slate-200 bg-white px-2 py-1" value={locale} onChange={(event) => setLocale(event.target.value as 'en' | 'es')}>
              <option value="en">{tr('common.english')}</option><option value="es">{tr('common.spanish')}</option>
            </select>
            {tr('common.authorizedOnly')} · <span className="text-slate-500">{user?.email}</span>
          </div>
        </header>
        <main className="flex-1 p-6">{children}</main>
      </div>
      {paletteOpen && <CommandPalette close={() => setPaletteOpen(false)} />}
      {helpOpen && <ShortcutHelp close={() => setHelpOpen(false)} />}
    </div>
  )
}

function CommandPalette({ close }: { close: () => void }) {
  const { t: tr } = useI18n()
  const navigate = useNavigate()
  const [query, setQuery] = useState('')
  const inputRef = useRef<HTMLInputElement>(null)
  useEffect(() => inputRef.current?.focus(), [])
  const items = NAV.filter((item) => !(item as { external?: boolean }).external && tr(item.label).toLowerCase().includes(query.toLowerCase()))
  return <div className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/50 px-4 pt-[15vh]" onMouseDown={(event) => { if (event.target === event.currentTarget) close() }}>
      <div role="dialog" aria-modal="true" aria-label={tr('shortcuts.commandPalette')} className="w-full max-w-xl overflow-hidden rounded-xl bg-white shadow-2xl">
      <input ref={inputRef} className="w-full border-b border-slate-200 px-4 py-3 outline-none" placeholder={tr('shortcuts.goToPage')} value={query} onChange={(event) => setQuery(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter' && items[0]) { navigate(items[0].to); close() } }} />
      <div className="max-h-80 overflow-auto p-2">{items.map((item) => <button key={item.to} className="flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm hover:bg-slate-100" onClick={() => { navigate(item.to); close() }}><item.icon className="h-4 w-4 text-slate-500" />{tr(item.label)}</button>)}{!items.length && <p className="p-3 text-sm text-slate-500">{tr('shortcuts.noMatches')}</p>}</div>
      <div className="border-t border-slate-100 px-4 py-2 text-xs text-slate-400">{tr('shortcuts.paletteHelp')}</div>
    </div>
  </div>
}

function ShortcutHelp({ close }: { close: () => void }) {
  const { t: tr } = useI18n()
  return <div className="fixed inset-0 z-50 grid place-items-center bg-slate-950/50 px-4" onMouseDown={(event) => { if (event.target === event.currentTarget) close() }}>
    <section role="dialog" aria-modal="true" aria-labelledby="shortcut-title" className="card w-full max-w-md space-y-3 p-5">
      <h2 id="shortcut-title" className="font-semibold">{tr('shortcuts.title')}</h2>
      <p className="flex justify-between text-sm"><span>{tr('shortcuts.palette')}</span><kbd>⌘K / Ctrl+K</kbd></p>
      <p className="flex justify-between text-sm"><span>{tr('shortcuts.help')}</span><kbd>?</kbd></p>
      <p className="flex justify-between text-sm"><span>{tr('shortcuts.close')}</span><kbd>Esc</kbd></p>
      <button className="btn-secondary" onClick={close}>{tr('shortcuts.close')}</button>
    </section>
  </div>
}
