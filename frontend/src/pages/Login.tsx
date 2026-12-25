import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ShieldCheck, AlertCircle } from 'lucide-react'
import { useAuth } from '@/auth/AuthContext'
import { useI18n } from '@/i18n'

export function LoginPage() {
  const { login, completeTwoFactor } = useAuth()
  const { t: tr } = useI18n()
  const navigate = useNavigate()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [challengeToken, setChallengeToken] = useState<string | null>(null)
  const [secondFactorCode, setSecondFactorCode] = useState('')
  const [useRecoveryCode, setUseRecoveryCode] = useState(false)

  const valid = challengeToken
    ? secondFactorCode.trim().length >= 6
    : /.+@.+\..+/.test(email.trim()) && password.length >= 1

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!valid || busy) return
    setBusy(true)
    setError(null)
    try {
      if (challengeToken) {
        await completeTwoFactor(challengeToken, secondFactorCode.trim(), useRecoveryCode)
      } else {
        const result = await login(email.trim(), password)
        if (result.challengeToken) {
          setChallengeToken(result.challengeToken)
          setError(null)
          return
        }
      }
      navigate('/', { replace: true })
    } catch (err) {
      setError(err instanceof Error ? err.message : tr('login.failed'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-surface-sidebar px-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center gap-3">
          <span className="flex h-14 w-14 items-center justify-center rounded-2xl bg-brand-600/20">
            <ShieldCheck className="h-8 w-8 text-brand-400" />
          </span>
          <div className="text-center">
            <h1 className="text-2xl font-semibold tracking-tight text-white">SecuScan</h1>
            <p className="mt-1 text-sm text-slate-400">
              {tr('login.tagline')}
            </p>
          </div>
        </div>

        <form onSubmit={onSubmit} className="card space-y-4 p-6" noValidate>
          {!challengeToken ? <>
            <div>
              <label htmlFor="email" className="label">{tr('login.email')}</label>
              <input id="email" type="email" autoComplete="username" className="input" placeholder={tr('login.emailPlaceholder')} value={email} onChange={(e) => setEmail(e.target.value)} aria-invalid={!!error} />
            </div>
            <div>
              <label htmlFor="password" className="label">{tr('login.password')}</label>
              <input id="password" type="password" autoComplete="current-password" className="input" placeholder={tr('login.passwordPlaceholder')} value={password} onChange={(e) => setPassword(e.target.value)} aria-invalid={!!error} />
            </div>
          </> : <div>
            <label htmlFor="totp-code" className="label">{useRecoveryCode ? tr('login.recoveryCode') : tr('login.authenticatorCode')}</label>
            <input id="totp-code" autoFocus inputMode={useRecoveryCode ? 'text' : 'numeric'} autoComplete="one-time-code" className="input" value={secondFactorCode} onChange={(e) => setSecondFactorCode(e.target.value)} aria-invalid={!!error} />
            <button type="button" className="mt-2 text-xs text-blue-600" onClick={() => { setUseRecoveryCode((value) => !value); setSecondFactorCode('') }}>
              {useRecoveryCode ? tr('login.useTotpInstead') : tr('login.useRecoveryInstead')}
            </button>
          </div>}

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button type="submit" className="btn-primary w-full" disabled={!valid || busy}>
            {busy ? tr('login.signingIn') : challengeToken ? tr('login.verifyAndSignIn') : tr('login.signIn')}
          </button>

          <p className="text-center text-xs text-slate-400">
            {tr('login.authorizedNotice')}
          </p>
        </form>
      </div>
    </div>
  )
}
