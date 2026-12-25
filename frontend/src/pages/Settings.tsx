import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  KeyRound,
  Copy,
  Check,
  Trash2,
  Plus,
  ShieldCheck,
  RefreshCw,
  Cookie,
  BookOpen,
  Bell,
  Palette,
} from 'lucide-react'
import {
  request,
  authProfileApi,
  wordlistApi,
  notificationApi,
  brandingApi,
} from '@/api/client'
import type {
  ApiKey,
  User,
  AuditEntry,
  Role,
  AuthProfileMethod,
  NotificationRule,
} from '@/api/types'
import { Spinner, ErrorNote } from '@/components/ui'
import { formatDate, relativeTime } from '@/utils/format'
import { useAuth } from '@/auth/AuthContext'
import { useWorkspace } from '@/auth/WorkspaceContext'
import { QRCodeSVG } from 'qrcode.react'
import { useI18n } from '@/i18n'

export function SettingsPage() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const canScan = user?.role === 'admin' || user?.role === 'scanner'

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <PasswordSection />
      <TotpSection />
      <ApiKeysSection />
      {canScan && <AuthProfilesSection />}
      {canScan && <WordlistsSection />}
      {canScan && <NotificationsSection />}
      <BrandingSection canEdit={isAdmin} />
      {isAdmin && <AdminUsersSection />}
      {isAdmin && <AdminPolicySection />}
    </div>
  )
}

function TotpSection() {
  const { t: tr } = useI18n()
  const qc = useQueryClient()
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const [enrollment, setEnrollment] = useState<{
    secret: string
    otpauth_uri: string
    recovery_codes: string[]
  } | null>(null)
  const status = useQuery({
    queryKey: ['totp-status'],
    queryFn: () => request<{ enabled: boolean; recovery_codes_remaining: number }>('/auth/totp/status'),
  })
  const enroll = useMutation({
    mutationFn: () => request<typeof enrollment>('/auth/totp/enroll', { method: 'POST', body: {} }),
    onSuccess: (data) => setEnrollment(data),
  })
  const confirm = useMutation({
    mutationFn: () => request('/auth/totp/confirm', { method: 'POST', body: { code } }),
    onSuccess: () => {
      setEnrollment(null)
      setCode('')
      qc.invalidateQueries({ queryKey: ['totp-status'] })
    },
  })
  const disable = useMutation({
    mutationFn: () => request('/auth/totp/disable', { method: 'POST', body: { current_password: password, code } }),
    onSuccess: () => {
      setPassword('')
      setCode('')
      qc.invalidateQueries({ queryKey: ['totp-status'] })
    },
  })

  return <section className="card space-y-3 p-5">
    <div>
      <h3 className="font-semibold text-slate-800">{tr('settings.mfa.title')}</h3>
      <p className="mt-1 text-sm text-slate-500">{tr('settings.mfa.description')}</p>
    </div>
    {status.isLoading ? <Spinner label={tr('settings.mfa.loading')} /> : status.error ? <ErrorNote message={tr('settings.mfa.loadError')} /> : status.data?.enabled ? <>
      <p className="text-sm text-emerald-700">{tr('settings.mfa.enabled')} · {status.data.recovery_codes_remaining} {tr('settings.mfa.recoveryRemaining')}</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <input className="input" type="password" autoComplete="current-password" placeholder={tr('settings.mfa.currentPassword')} value={password} onChange={(e) => setPassword(e.target.value)} />
        <input className="input" inputMode="numeric" autoComplete="one-time-code" placeholder={tr('settings.mfa.authenticatorCode')} value={code} onChange={(e) => setCode(e.target.value)} />
      </div>
      <button className="btn-secondary" disabled={!password || code.length !== 6 || disable.isPending} onClick={() => disable.mutate()}>{tr('settings.mfa.disable')}</button>
      {disable.error && <ErrorNote message={disable.error instanceof Error ? disable.error.message : tr('settings.mfa.disableError')} />}
    </> : enrollment ? <>
      <div className="flex flex-wrap items-start gap-4">
        <div className="rounded bg-white p-2"><QRCodeSVG value={enrollment.otpauth_uri} size={176} /></div>
        <div className="min-w-0 flex-1 space-y-2 text-sm">
          <p>{tr('settings.mfa.qrHelp')}</p>
          <code className="block break-all rounded bg-slate-100 p-2">{enrollment.secret}</code>
          <p className="font-medium">{tr('settings.mfa.recoveryHelp')}</p>
          <pre className="grid grid-cols-2 gap-x-3 rounded bg-slate-100 p-2 text-xs">{enrollment.recovery_codes.join('\n')}</pre>
        </div>
      </div>
      <div className="flex gap-2">
        <input className="input max-w-52" inputMode="numeric" autoComplete="one-time-code" placeholder={tr('settings.mfa.sixDigitCode')} value={code} onChange={(e) => setCode(e.target.value)} />
        <button className="btn-primary" disabled={code.length !== 6 || confirm.isPending} onClick={() => confirm.mutate()}>{tr('settings.mfa.confirm')}</button>
      </div>
      {confirm.error && <ErrorNote message={confirm.error instanceof Error ? confirm.error.message : tr('settings.mfa.confirmError')} />}
    </> : <>
      <button className="btn-primary" disabled={enroll.isPending} onClick={() => enroll.mutate()}>{tr('settings.mfa.setup')}</button>
      {enroll.error && <ErrorNote message={enroll.error instanceof Error ? enroll.error.message : tr('settings.mfa.setupError')} />}
    </>}
  </section>
}

// ---------------------------------------------------------------------------

function PasswordSection() {
  const { t: tr } = useI18n()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [msg, setMsg] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setMsg(null)
    setErr(null)
    try {
      await request('/auth/password', {
        method: 'POST',
        body: { current_password: current, new_password: next },
      })
      setMsg(tr('settings.password.updated'))
      setCurrent('')
      setNext('')
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Failed')
    }
  }

  return (
    <section className="card p-6">
      <h2 className="mb-4 text-sm font-semibold text-slate-700">{tr('settings.password.title')}</h2>
      <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
        <div className="min-w-[200px] flex-1">
          <label className="label" htmlFor="cur-pass">{tr('settings.mfa.currentPassword')}</label>
          <input
            id="cur-pass"
            type="password"
            className="input"
            autoComplete="current-password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </div>
        <div className="min-w-[200px] flex-1">
          <label className="label" htmlFor="new-pass">{tr('settings.password.new')}</label>
          <input
            id="new-pass"
            type="password"
            className="input"
            autoComplete="new-password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
        </div>
        <button className="btn-primary" disabled={!current || next.length < 8}>
          {tr('settings.password.update')}
        </button>
      </form>
      {msg && <p className="mt-2 text-sm text-emerald-600">{msg}</p>}
      {err && <p className="mt-2 text-sm text-rose-600">{err}</p>}
    </section>
  )
}

// ---------------------------------------------------------------------------

function ApiKeysSection() {
  const { t: tr } = useI18n()
  const qc = useQueryClient()
  const [creating, setCreating] = useState('')
  const [expiryDays, setExpiryDays] = useState<string>('') // '' = never
  const [createdKey, setCreatedKey] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const { data, isLoading } = useQuery({
    queryKey: ['api-keys'],
    queryFn: () => request<{ items: ApiKey[] }>('/auth/api-keys'),
  })

  const createMut = useMutation({
    mutationFn: (payload: { name: string; expires_in_days?: number }) =>
      request<{ key: string }>('/auth/api-keys', { method: 'POST', body: payload }),
    onSuccess: (body) => {
      setCreatedKey(body.key)
      setCreating('')
      setExpiryDays('')
      qc.invalidateQueries({ queryKey: ['api-keys'] })
    },
  })
  const revokeMut = useMutation({
    mutationFn: (id: string) => request(`/auth/api-keys/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['api-keys'] }),
  })

  return (
    <section className="card p-6">
      <h2 className="mb-1 text-sm font-semibold text-slate-700">{tr('settings.apiKeys.title')}</h2>
      <p className="mb-4 text-xs text-slate-400">
        {tr('settings.apiKeys.help')} <code className="rounded bg-slate-100 px-1 font-mono">X-API-Key</code> {tr('settings.apiKeys.headerUse')}
      </p>

      <div className="mb-4 flex gap-2">
        <input
          className="input max-w-xs"
          placeholder={tr('settings.apiKeys.namePlaceholder')}
          value={creating}
          onChange={(e) => setCreating(e.target.value)}
        />
        <select
          className="input max-w-[10rem]"
          value={expiryDays}
          onChange={(e) => setExpiryDays(e.target.value)}
          title={tr('settings.apiKeys.lifetime')}
        >
          <option value="">{tr('settings.apiKeys.never')}</option>
          <option value="30">{tr('settings.apiKeys.days30')}</option>
          <option value="90">{tr('settings.apiKeys.days90')}</option>
          <option value="365">{tr('settings.apiKeys.year')}</option>
        </select>
        <button
          className="btn-secondary whitespace-nowrap"
          disabled={!creating.trim()}
          onClick={() =>
            createMut.mutate({
              name: creating.trim(),
              ...(expiryDays ? { expires_in_days: Number(expiryDays) } : {}),
            })
          }
        >
        <Plus className="h-4 w-4" /> {tr('settings.action.create')}
        </button>
      </div>

      {createdKey && (
        <div className="mb-4 rounded-lg border border-emerald-200 bg-emerald-50 p-4">
          <div className="mb-1 flex items-center gap-2 text-sm font-medium text-emerald-800">
            <KeyRound className="h-4 w-4" /> {tr('settings.apiKeys.copyOnce')}
          </div>
          <div className="flex items-center gap-2">
            <code className="flex-1 truncate rounded bg-white px-2 py-1.5 font-mono text-xs text-emerald-900 ring-1 ring-emerald-200">
              {createdKey}
            </code>
            <button
              className="btn-secondary px-2 py-1"
              onClick={async () => {
                await navigator.clipboard.writeText(createdKey)
                setCopied(true)
                setTimeout(() => setCopied(false), 1500)
              }}
            >
              {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            </button>
          </div>
        </div>
      )}

      {isLoading ? (
        <Spinner />
      ) : (
        <table className="w-full">
          <thead>
            <tr className="border-b border-slate-100">
              <th className="th">{tr('settings.apiKeys.name')}</th>
              <th className="th">{tr('settings.apiKeys.prefix')}</th>
              <th className="th">{tr('settings.apiKeys.created')}</th>
              <th className="th">{tr('settings.apiKeys.expires')}</th>
              <th className="th">{tr('settings.apiKeys.lastUsed')}</th>
              <th className="th text-right">{tr('settings.apiKeys.actions')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(data?.items ?? []).map((k) => (
              <tr key={k.id} className={k.revoked_at ? 'opacity-50' : undefined}>
                <td className="td font-medium">{k.name}</td>
                <td className="td font-mono text-xs text-slate-500">{k.prefix}…</td>
                <td className="td text-xs text-slate-500">{formatDate(k.created_at)}</td>
                <td className="td text-xs text-slate-500">
                  {k.revoked_at
                    ? tr('settings.apiKeys.revoked')
                    : k.expires_at
                      ? formatDate(k.expires_at)
                      : tr('settings.apiKeys.neverUsed')}
                </td>
                <td className="td text-xs text-slate-500">
                  {k.revoked_at ? tr('settings.apiKeys.revoked') : k.last_used_at ? relativeTime(k.last_used_at) : tr('settings.apiKeys.neverUsed')}
                </td>
                <td className="td text-right">
                  {!k.revoked_at && (
                    <button
                      className="btn-ghost px-2 py-1 text-xs text-slate-400 hover:text-rose-600"
                      onClick={() => revokeMut.mutate(k.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {(data?.items ?? []).length === 0 && (
              <tr>
                <td className="td text-center text-slate-400" colSpan={6}>
                  {tr('settings.apiKeys.empty')}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      )}
    </section>
  )
}

// ---------------------------------------------------------------------------

function AdminUsersSection() {
  const { t: tr } = useI18n()
  const qc = useQueryClient()
  const { user: me } = useAuth()
  const [form, setForm] = useState({ email: '', name: '', password: '', role: 'scanner' as Role })
  const [err, setErr] = useState<string | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ['admin-users'],
    queryFn: () => request<{ items: User[] }>('/admin/users'),
  })

  const createMut = useMutation({
    mutationFn: () => request('/admin/users', { method: 'POST', body: form }),
    onSuccess: () => {
      setForm({ email: '', name: '', password: '', role: 'scanner' })
      setErr(null)
      qc.invalidateQueries({ queryKey: ['admin-users'] })
    },
    onError: (e) => setErr(e instanceof Error ? e.message : 'failed'),
  })
  const roleMut = useMutation({
    mutationFn: ({ id, role }: { id: string; role: Role }) =>
      request(`/admin/users/${id}`, { method: 'PATCH', body: { role } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['admin-users'] }),
  })
  const deleteMut = useMutation({
    mutationFn: (id: string) => request(`/admin/users/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['admin-users'] }),
  })

  return (
    <section className="card p-6">
      <h2 className="mb-4 text-sm font-semibold text-slate-700">{tr('settings.adminUsers.title')}</h2>

      <div className="mb-5 flex flex-wrap items-end gap-2">
        <input
          className="input max-w-[220px]"
          placeholder={tr('settings.adminUsers.email')}
          value={form.email}
          onChange={(e) => setForm({ ...form, email: e.target.value })}
        />
        <input
          className="input max-w-[160px]"
          placeholder={tr('settings.adminUsers.name')}
          value={form.name}
          onChange={(e) => setForm({ ...form, name: e.target.value })}
        />
        <input
          className="input max-w-[180px]"
          placeholder={tr('settings.authProfiles.password')}
          type="password"
          value={form.password}
          onChange={(e) => setForm({ ...form, password: e.target.value })}
        />
        <select
          className="input w-auto"
          value={form.role}
          onChange={(e) => setForm({ ...form, role: e.target.value as Role })}
        >
          <option value="scanner">{tr('settings.adminUsers.scanner')}</option>
          <option value="viewer">{tr('settings.adminUsers.viewer')}</option>
          <option value="admin">{tr('settings.adminUsers.admin')}</option>
        </select>
        <button
          className="btn-secondary whitespace-nowrap"
          disabled={!form.email || form.password.length < 8 || !form.name}
          onClick={() => createMut.mutate()}
        >
          <Plus className="h-4 w-4" /> {tr('settings.action.addUser')}
        </button>
      </div>
      {err && <ErrorNote message={err} />}

      {isLoading ? (
        <Spinner />
      ) : (
        <table className="w-full">
          <thead>
            <tr className="border-b border-slate-100">
              <th className="th">{tr('settings.adminUsers.email')}</th>
              <th className="th">{tr('settings.adminUsers.name')}</th>
              <th className="th">{tr('settings.adminUsers.role')}</th>
              <th className="th">{tr('settings.adminUsers.twoFactor')}</th>
              <th className="th">{tr('settings.apiKeys.created')}</th>
              <th className="th text-right">{tr('settings.apiKeys.actions')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(data?.items ?? []).map((u) => (
              <tr key={u.id}>
                <td className="td font-medium">{u.email}</td>
                <td className="td">{u.name}</td>
                <td className="td">
                  <select
                    className="rounded-md border-0 bg-slate-50 px-2 py-1 text-xs font-medium ring-1 ring-slate-200 focus:outline-none"
                    value={u.role}
                    onChange={(e) => roleMut.mutate({ id: u.id, role: e.target.value as Role })}
                  >
                    <option value="admin">{tr('settings.adminUsers.admin')}</option>
                    <option value="scanner">{tr('settings.adminUsers.scanner')}</option>
                    <option value="viewer">{tr('settings.adminUsers.viewer')}</option>
                  </select>
                </td>
                <td className="td text-xs">{u.totp_enabled ? tr('settings.adminUsers.enabled') : tr('settings.adminUsers.off')}</td>
                <td className="td text-xs text-slate-500">{formatDate(u.created_at)}</td>
                <td className="td text-right">
                  {u.id !== me?.id && (
                    <button
                      className="btn-ghost px-2 py-1 text-xs text-slate-400 hover:text-rose-600"
                      onClick={() => deleteMut.mutate(u.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}

// ---------------------------------------------------------------------------

function AdminPolicySection() {
  const { t: tr } = useI18n()
  const qc = useQueryClient()
  const { data: policy, isLoading } = useQuery({
    queryKey: ['network-policy'],
    queryFn: () => request<{ allow: string[]; deny: string[] }>('/admin/network-policy'),
  })
  const { data: audit } = useQuery({
    queryKey: ['audit'],
    queryFn: () => request<{ items: AuditEntry[] }>('/admin/audit?limit=20'),
  })
  const { data: settings } = useQuery({
    queryKey: ['require-consent'],
    queryFn: () => request<{ require_consent?: boolean }>('/admin/settings'),
  })

  const [allow, setAllow] = useState('')
  const [deny, setDeny] = useState('')
  const [saved, setSaved] = useState(false)
  const [loaded, setLoaded] = useState(false)

  if (policy && !loaded) {
    setAllow(policy.allow.join('\n'))
    setDeny(policy.deny.join('\n'))
    setLoaded(true)
  }

  const saveMut = useMutation({
    mutationFn: () =>
      request('/admin/network-policy', {
        method: 'PUT',
        body: {
          allow: allow.split('\n').map((s) => s.trim()).filter(Boolean),
          deny: deny.split('\n').map((s) => s.trim()).filter(Boolean),
        },
      }),
    onSuccess: () => {
      setSaved(true)
      setTimeout(() => setSaved(false), 1500)
      qc.invalidateQueries({ queryKey: ['network-policy'] })
    },
  })

  const refreshMut = useMutation({
    mutationFn: () => request('/admin/plugins/refresh', { method: 'POST' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['plugins'] }),
  })

  if (isLoading) return <Spinner />

  return (
    <section className="card p-6">
      <h2 className="mb-1 text-sm font-semibold text-slate-700">{tr('settings.adminPolicy.title')}</h2>
      <p className="mb-4 text-xs text-slate-400">
        {tr('settings.adminPolicy.description')}
      </p>

      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <label className="label" htmlFor="pol-allow">{tr('settings.adminPolicy.allow')}</label>
          <textarea
            id="pol-allow"
            className="input min-h-[100px] font-mono text-xs"
            value={allow}
            onChange={(e) => setAllow(e.target.value)}
            placeholder={tr('settings.adminPolicy.allowExample')}
          />
        </div>
        <div>
          <label className="label" htmlFor="pol-deny">{tr('settings.adminPolicy.deny')}</label>
          <textarea
            id="pol-deny"
            className="input min-h-[100px] font-mono text-xs"
            value={deny}
            onChange={(e) => setDeny(e.target.value)}
            placeholder={tr('settings.adminPolicy.denyExample')}
          />
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <button className="btn-primary" onClick={() => saveMut.mutate()}>
          <ShieldCheck className="h-4 w-4" /> {tr('settings.action.savePolicy')}
        </button>
        {saved && <span className="text-sm text-emerald-600">{tr('settings.adminPolicy.saved')}</span>}
        <button className="btn-secondary" onClick={() => refreshMut.mutate()}>
          <RefreshCw className="h-4 w-4" /> {tr('settings.action.refreshPlugins')}
        </button>
        <label className="flex items-center gap-2 text-sm text-slate-600">
          <input
            type="checkbox"
            className="h-4 w-4 accent-brand-600"
            checked={settings?.require_consent ?? true}
            onChange={async (e) => {
              await request('/admin/settings', {
                method: 'PUT',
                body: { require_consent: e.target.checked },
              })
              qc.invalidateQueries({ queryKey: ['require-consent'] })
            }}
          />
          {tr('settings.adminPolicy.requireConsent')}
        </label>
      </div>

      {/* Audit log */}
      <div className="mt-6">
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
          {tr('settings.adminPolicy.audit')}
        </h3>
        {(audit?.items ?? []).length === 0 ? (
          <p className="text-sm text-slate-400">{tr('settings.adminPolicy.empty')}</p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-100">
            <table className="w-full">
              <thead className="bg-slate-50">
                <tr>
                  <th className="th">{tr('settings.adminPolicy.time')}</th>
                  <th className="th">{tr('settings.adminPolicy.user')}</th>
                  <th className="th">{tr('settings.adminPolicy.plugin')}</th>
                  <th className="th">{tr('settings.adminPolicy.target')}</th>
                  <th className="th">{tr('settings.adminPolicy.reason')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(audit?.items ?? []).map((a) => (
                  <tr key={a.id}>
                    <td className="td text-xs text-slate-500">{formatDate(a.ts)}</td>
                    <td className="td text-xs">{a.user_id ?? '—'}</td>
                    <td className="td font-mono text-xs">{a.plugin_id}</td>
                    <td className="td font-mono text-xs text-rose-600">{a.target}</td>
                    <td className="td text-xs text-slate-500">{a.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  )
}

function parsePairs(text: string, sep: string): { name: string; value: string }[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const i = line.indexOf(sep)
      if (i < 0) return { name: line, value: '' }
      return { name: line.slice(0, i).trim(), value: line.slice(i + 1).trim() }
    })
}

function AuthProfilesSection() {
  const { t: tr } = useI18n()
  const qc = useQueryClient()
  const { selected } = useWorkspace()
  const [name, setName] = useState('')
  const [method, setMethod] = useState<AuthProfileMethod>('cookie')
  const [pairs, setPairs] = useState('')
  const [loginUrl, setLoginUrl] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [notes, setNotes] = useState('')
  const [err, setErr] = useState<string | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ['auth-profiles'],
    queryFn: authProfileApi.list,
  })

  function buildConfig(): Record<string, unknown> {
    if (method === 'cookie') return { cookies: parsePairs(pairs, '=') }
    if (method === 'header') return { headers: parsePairs(pairs, ':') }
    if (method === 'form') return { login_url: loginUrl, username, password }
    return {
      steps: pairs
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((url) => ({ url })),
    }
  }

  const createMut = useMutation({
    mutationFn: () =>
      authProfileApi.create({
        name: name.trim(),
        method,
        config: buildConfig(),
        notes,
        workspace_id: selected === 'personal' ? undefined : selected,
      }),
    onSuccess: () => {
      setName('')
      setPairs('')
      setLoginUrl('')
      setUsername('')
      setPassword('')
      setNotes('')
      setErr(null)
      qc.invalidateQueries({ queryKey: ['auth-profiles'] })
    },
    onError: (e) => setErr(e instanceof Error ? e.message : 'failed'),
  })
  const deleteMut = useMutation({
    mutationFn: authProfileApi.remove,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['auth-profiles'] }),
  })

  return (
    <section className="card p-6">
      <h2 className="mb-1 text-sm font-semibold text-slate-700">{tr('settings.authProfiles.title')}</h2>
      <p className="mb-4 text-xs text-slate-400">
        {tr('settings.authProfiles.description')}
      </p>

      <div className="mb-4 grid gap-2 md:grid-cols-2">
        <input
          className="input"
          placeholder={tr('settings.authProfiles.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <select
          className="input"
          value={method}
          onChange={(e) => setMethod(e.target.value as AuthProfileMethod)}
        >
          <option value="cookie">{tr('settings.authProfiles.cookie')}</option>
          <option value="header">{tr('settings.authProfiles.header')}</option>
          <option value="form">{tr('settings.authProfiles.form')}</option>
          <option value="recorded">{tr('settings.authProfiles.recorded')}</option>
        </select>
        {method === 'form' ? (
          <>
            <input
              className="input md:col-span-2"
              placeholder={tr('settings.authProfiles.loginUrl')}
              value={loginUrl}
              onChange={(e) => setLoginUrl(e.target.value)}
            />
            <input
              className="input"
              placeholder={tr('settings.authProfiles.username')}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            <input
              className="input"
              type="password"
              placeholder={tr('settings.authProfiles.password')}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </>
        ) : (
          <textarea
            className="input min-h-[80px] font-mono text-xs md:col-span-2"
            placeholder={tr(method === 'cookie'
              ? 'session=abc\ncsrf=def'
              : method === 'header'
                ? 'Authorization: Bearer …\nX-Api-Key: …'
                : 'https://app.example/step-1\nhttps://app.example/step-2')}
            value={pairs}
            onChange={(e) => setPairs(e.target.value)}
          />
        )}
        <input
          className="input md:col-span-2"
          placeholder={tr('settings.authProfiles.notes')}
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
        />
      </div>
      <button
        className="btn-secondary"
        disabled={!name.trim() || createMut.isPending}
        onClick={() => createMut.mutate()}
      >
        <Cookie className="h-4 w-4" /> {tr('settings.action.saveProfile')}
      </button>
      {err && <p className="mt-2 text-sm text-rose-600">{err}</p>}

      {isLoading ? (
        <Spinner />
      ) : (
        <table className="mt-4 w-full">
          <thead>
            <tr className="border-b border-slate-100">
              <th className="th">{tr('settings.authProfiles.name')}</th>
              <th className="th">{tr('settings.authProfiles.method')}</th>
              <th className="th">{tr('settings.apiKeys.created')}</th>
              <th className="th text-right">{tr('settings.apiKeys.actions')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(data?.items ?? []).map((p) => (
              <tr key={p.id}>
                <td className="td font-medium">{p.name}</td>
                <td className="td font-mono text-xs">{p.method}</td>
                <td className="td text-xs text-slate-500">{formatDate(p.created_at)}</td>
                <td className="td text-right">
                  <button
                    className="btn-ghost px-2 py-1 text-xs text-slate-400 hover:text-rose-600"
                    onClick={() => deleteMut.mutate(p.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </td>
              </tr>
            ))}
            {(data?.items ?? []).length === 0 && (
              <tr>
                <td className="td text-center text-slate-400" colSpan={4}>
                  {tr('settings.authProfiles.empty')}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      )}
    </section>
  )
}

function WordlistsSection() {
  const { t: tr } = useI18n()
  const qc = useQueryClient()
  const { selected } = useWorkspace()
  const [name, setName] = useState('')
  const [kind, setKind] = useState('generic')
  const [file, setFile] = useState<File | null>(null)
  const [err, setErr] = useState<string | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ['wordlists'],
    queryFn: wordlistApi.list,
  })

  const uploadMut = useMutation({
    mutationFn: () =>
      wordlistApi.upload(
        name.trim() || file!.name,
        file!,
        kind,
        selected === 'personal' ? undefined : selected,
      ),
    onSuccess: () => {
      setName('')
      setFile(null)
      setErr(null)
      qc.invalidateQueries({ queryKey: ['wordlists'] })
    },
    onError: (e) => setErr(e instanceof Error ? e.message : 'upload failed'),
  })
  const deleteMut = useMutation({
    mutationFn: wordlistApi.remove,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['wordlists'] }),
  })

  return (
    <section className="card p-6">
      <h2 className="mb-1 text-sm font-semibold text-slate-700">{tr('settings.wordlists.title')}</h2>
      <p className="mb-4 text-xs text-slate-400">
        {tr('settings.wordlists.description')}
      </p>
      <div className="mb-4 flex flex-wrap items-end gap-2">
        <input
          className="input max-w-[200px]"
          placeholder={tr('settings.wordlists.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <select className="input w-auto" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="generic">{tr('settings.wordlists.generic')}</option>
          <option value="dirs">{tr('settings.wordlists.dirs')}</option>
          <option value="vhosts">{tr('settings.wordlists.vhosts')}</option>
          <option value="passwords">{tr('settings.wordlists.passwords')}</option>
        </select>
        <input
          type="file"
          accept=".txt,.lst,.dic"
          className="text-xs text-slate-500"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
        />
        <button
          className="btn-secondary"
          disabled={!file || uploadMut.isPending}
          onClick={() => uploadMut.mutate()}
        >
          <BookOpen className="h-4 w-4" /> {tr('settings.action.upload')}
        </button>
      </div>
      {err && <p className="mb-2 text-sm text-rose-600">{err}</p>}
      {isLoading ? (
        <Spinner />
      ) : (
        <table className="w-full">
          <thead>
            <tr className="border-b border-slate-100">
              <th className="th">{tr('settings.wordlists.name')}</th>
              <th className="th">{tr('settings.wordlists.kind')}</th>
              <th className="th">{tr('settings.wordlists.words')}</th>
              <th className="th">{tr('settings.wordlists.source')}</th>
              <th className="th text-right">{tr('settings.apiKeys.actions')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(data?.items ?? []).map((w) => (
              <tr key={w.id}>
                <td className="td font-medium">{w.name}</td>
                <td className="td text-xs">{w.kind}</td>
                <td className="td text-xs text-slate-500">{w.word_count}</td>
                <td className="td text-xs">{w.source}</td>
                <td className="td text-right">
                  {w.source !== 'builtin' && (
                    <button
                      className="btn-ghost px-2 py-1 text-xs text-slate-400 hover:text-rose-600"
                      onClick={() => deleteMut.mutate(w.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {(data?.items ?? []).length === 0 && (
              <tr>
                <td className="td text-center text-slate-400" colSpan={5}>
                  {tr('settings.wordlists.empty')}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      )}
    </section>
  )
}

function NotificationsSection() {
  const { t: tr } = useI18n()
  const qc = useQueryClient()
  const { selected } = useWorkspace()
  const [name, setName] = useState('')
  const [trigger, setTrigger] = useState('vuln_high')
  const [channel, setChannel] = useState('webhook')
  const [url, setUrl] = useState('')
  const [secret, setSecret] = useState('')
  const [email, setEmail] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [logId, setLogId] = useState<string | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ['notifications'],
    queryFn: notificationApi.list,
  })
  const log = useQuery({
    queryKey: ['notification-log', logId],
    queryFn: () => notificationApi.log(logId!),
    enabled: !!logId,
  })

  function buildRules(): Record<string, unknown> {
    const triggers =
      trigger === 'scan_done'
        ? [{ kind: 'scan_status', status: 'completed' }]
        : [{ kind: 'vuln_found', severity: '>=high' }]
    const actions =
      channel === 'email'
        ? [{ kind: 'email', to: [email.trim()] }]
        : [
            {
              kind: 'webhook',
              url: url.trim(),
              ...(secret.trim() ? { secret: secret.trim() } : {}),
            },
          ]
    return { triggers, actions }
  }

  const createMut = useMutation({
    mutationFn: () =>
      notificationApi.create({
        name: name.trim(),
        rules: buildRules(),
        workspace_id: selected === 'personal' ? undefined : selected,
      }),
    onSuccess: () => {
      setName('')
      setUrl('')
      setSecret('')
      setEmail('')
      setErr(null)
      qc.invalidateQueries({ queryKey: ['notifications'] })
    },
    onError: (e) => setErr(e instanceof Error ? e.message : 'failed'),
  })
  const toggleMut = useMutation({
    mutationFn: (r: NotificationRule) =>
      notificationApi.update(r.id, { name: r.name, rules: r.rules, enabled: !r.enabled }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['notifications'] }),
  })
  const deleteMut = useMutation({
    mutationFn: notificationApi.remove,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['notifications'] }),
  })

  return (
    <section className="card p-6">
      <h2 className="mb-1 text-sm font-semibold text-slate-700">{tr('settings.notifications.title')}</h2>
      <p className="mb-4 text-xs text-slate-400">
        {tr('settings.notifications.description')}
      </p>
      <div className="mb-4 flex flex-wrap items-end gap-2">
        <input
          className="input max-w-[180px]"
          placeholder={tr('settings.notifications.ruleName')}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <select className="input w-auto" value={trigger} onChange={(e) => setTrigger(e.target.value)}>
          <option value="vuln_high">{tr('settings.notifications.high')}</option>
          <option value="scan_done">{tr('settings.notifications.scanDone')}</option>
        </select>
        <select className="input w-auto" value={channel} onChange={(e) => setChannel(e.target.value)}>
          <option value="webhook">{tr('settings.notifications.webhook')}</option>
          <option value="email">{tr('settings.notifications.email')}</option>
        </select>
        {channel === 'email' ? (
          <input
            className="input max-w-[220px]"
            placeholder={tr('settings.notifications.emailExample')}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        ) : (
          <>
            <input
              className="input min-w-[220px] flex-1"
              placeholder={tr('settings.notifications.webhookExample')}
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <input
              className="input max-w-[160px]"
              placeholder={tr('settings.notifications.secret')}
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
            />
          </>
        )}
        <button
          className="btn-secondary"
          disabled={!name.trim() || createMut.isPending}
          onClick={() => createMut.mutate()}
        >
          <Bell className="h-4 w-4" /> {tr('settings.action.addRule')}
        </button>
      </div>
      {err && <p className="mb-2 text-sm text-rose-600">{err}</p>}
      {isLoading ? (
        <Spinner />
      ) : (
        <table className="w-full">
          <thead>
            <tr className="border-b border-slate-100">
              <th className="th">{tr('settings.apiKeys.name')}</th>
              <th className="th">{tr('settings.notifications.enabled')}</th>
              <th className="th">{tr('settings.apiKeys.created')}</th>
              <th className="th text-right">{tr('settings.apiKeys.actions')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(data?.items ?? []).map((r) => (
              <tr key={r.id}>
                <td className="td font-medium">{r.name}</td>
                <td className="td">
                  <label className="flex items-center gap-2 text-xs text-slate-600">
                    <input
                      type="checkbox"
                      className="h-4 w-4 accent-brand-600"
                      checked={r.enabled}
                      onChange={() => toggleMut.mutate(r)}
                    />
                    {r.enabled ? tr('settings.notifications.on') : tr('settings.notifications.off')}
                  </label>
                </td>
                <td className="td text-xs text-slate-500">{formatDate(r.created_at)}</td>
                <td className="td text-right">
                  <button
                    className="btn-ghost px-2 py-1 text-xs text-slate-500"
                    onClick={() => setLogId(r.id)}
                  >
                    {tr('settings.notifications.log')}
                  </button>
                  <button
                    className="btn-ghost px-2 py-1 text-xs text-slate-400 hover:text-rose-600"
                    onClick={() => deleteMut.mutate(r.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </td>
              </tr>
            ))}
            {(data?.items ?? []).length === 0 && (
              <tr>
                <td className="td text-center text-slate-400" colSpan={4}>
                  {tr('settings.notifications.empty')}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      )}
      {logId && (
        <div className="mt-4 rounded-lg border border-slate-100 bg-slate-50 p-3">
          <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
            {tr('settings.notifications.deliveryLog')}
          </div>
          {(log.data?.items ?? []).length === 0 ? (
            <p className="text-sm text-slate-400">{tr('settings.notifications.noDeliveries')}</p>
          ) : (
            <ul className="space-y-1 font-mono text-xs text-slate-600">
              {(log.data?.items ?? []).map((l) => (
                <li key={l.id}>
                  {formatDate(l.sent_at)} · {l.channel} · {l.status}
                  {l.error ? ` · ${l.error}` : ''}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  )
}

function BrandingSection({ canEdit }: { canEdit: boolean }) {
  const { t: tr } = useI18n()
  const qc = useQueryClient()
  const { data, isLoading } = useQuery({
    queryKey: ['branding'],
    queryFn: brandingApi.get,
  })
  const [org, setOrg] = useState('')
  const [primary, setPrimary] = useState('0f766e')
  const [accent, setAccent] = useState('0369a1')
  const [footer, setFooter] = useState('')
  const [loaded, setLoaded] = useState(false)
  const [saved, setSaved] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  if (data && !loaded) {
    setOrg(data.org_name)
    setPrimary(data.primary_color || '0f766e')
    setAccent(data.accent_color || '0369a1')
    setFooter(data.footer_text || '')
    setLoaded(true)
  }

  const saveMut = useMutation({
    mutationFn: () =>
      brandingApi.update({
        org_name: org.trim(),
        primary_color: primary.replace('#', ''),
        accent_color: accent.replace('#', ''),
        footer_text: footer,
      }),
    onSuccess: () => {
      setSaved(true)
      setErr(null)
      setTimeout(() => setSaved(false), 1500)
      qc.invalidateQueries({ queryKey: ['branding'] })
    },
    onError: (e) => setErr(e instanceof Error ? e.message : 'failed'),
  })
  const logoMut = useMutation({
    mutationFn: (file: File) => brandingApi.uploadLogo(file),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['branding'] }),
    onError: (e) => setErr(e instanceof Error ? e.message : 'logo upload failed'),
  })

  if (isLoading) return <Spinner />

  return (
    <section className="card p-6">
      <h2 className="mb-1 text-sm font-semibold text-slate-700">{tr('settings.branding.title')}</h2>
      <p className="mb-4 text-xs text-slate-400">
        {tr('settings.branding.description')}
      </p>
      <div className="grid gap-3 md:grid-cols-2">
        <input
          className="input"
          placeholder={tr('settings.branding.organization')}
          value={org}
          disabled={!canEdit}
          onChange={(e) => setOrg(e.target.value)}
        />
        <input
          className="input"
          placeholder={tr('settings.branding.footer')}
          value={footer}
          disabled={!canEdit}
          onChange={(e) => setFooter(e.target.value)}
        />
        <label className="flex items-center gap-2 text-sm text-slate-600">
          {tr('settings.branding.primary')}
          <input
            type="color"
            className="h-8 w-12 cursor-pointer rounded border border-slate-200"
            value={`#${primary.replace('#', '')}`}
            disabled={!canEdit}
            onChange={(e) => setPrimary(e.target.value.replace('#', ''))}
          />
          <span className="font-mono text-xs">{primary.replace('#', '')}</span>
        </label>
        <label className="flex items-center gap-2 text-sm text-slate-600">
          {tr('settings.branding.accent')}
          <input
            type="color"
            className="h-8 w-12 cursor-pointer rounded border border-slate-200"
            value={`#${accent.replace('#', '')}`}
            disabled={!canEdit}
            onChange={(e) => setAccent(e.target.value.replace('#', ''))}
          />
          <span className="font-mono text-xs">{accent.replace('#', '')}</span>
        </label>
      </div>
      {canEdit && (
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <button className="btn-primary" onClick={() => saveMut.mutate()}>
            <Palette className="h-4 w-4" /> {tr('settings.action.saveBranding')}
          </button>
          {saved && <span className="text-sm text-emerald-600">{tr('settings.adminPolicy.saved')}</span>}
          <label className="btn-secondary cursor-pointer text-xs">
            {tr('settings.action.uploadLogo')}
            <input
              type="file"
              accept="image/png"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0]
                if (f) logoMut.mutate(f)
              }}
            />
          </label>
          {data?.has_logo && (
            <span className="text-xs text-slate-400">{tr('settings.branding.logoOnFile')} ({data.logo_size ?? 0} B)</span>
          )}
        </div>
      )}
      {err && <p className="mt-2 text-sm text-rose-600">{err}</p>}
    </section>
  )
}
