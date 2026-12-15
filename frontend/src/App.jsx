import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  ShieldCheck, Search, Globe2, LockKeyhole, Activity, Clock3, FileDown,
  LogOut, ArrowUpRight, AlertTriangle, CheckCircle2, XCircle, ChevronRight,
  RefreshCw, Trash2, Eye, EyeOff, KeyRound, Mail, UserRound, Info,
  LayoutDashboard, History, ShieldAlert, Server, ExternalLink, CircleHelp
} from 'lucide-react'
import { api, API_BASE } from './api'

const severityStyles = {
  critical: 'bg-rose-100 text-rose-700 border-rose-200',
  high: 'bg-orange-100 text-orange-700 border-orange-200',
  medium: 'bg-amber-100 text-amber-800 border-amber-200',
  low: 'bg-sky-100 text-sky-700 border-sky-200',
  info: 'bg-slate-100 text-slate-600 border-slate-200',
}

function Logo({ small = false }) {
  return <div className="flex items-center gap-3">
    <div className={`grid place-items-center rounded-2xl bg-forest text-white shadow-sm ${small ? 'h-9 w-9' : 'h-11 w-11'}`}>
      <ShieldCheck size={small ? 20 : 24} strokeWidth={2.2} />
    </div>
    <div className="leading-tight">
      <div className={`font-extrabold tracking-tight text-ink ${small ? 'text-sm' : 'text-base'}`}>Secure URL Scanner</div>
      {!small && <div className="mt-1 text-[10px] font-semibold uppercase tracking-[.18em] text-muted">Understand before you visit</div>}
    </div>
  </div>
}

function ScoreCard({ title, score, label, type, icon: Icon, description }) {
  const isRisk = type === 'risk'
  const number = score == null ? null : Number(score)
  const ringColor = isRisk ? (number >= 50 ? '#e16b4d' : number >= 25 ? '#d69b38' : '#2f9469') : (number >= 75 ? '#2f9469' : number >= 40 ? '#d69b38' : '#e16b4d')
  return <div className="rounded-2xl border border-line bg-white p-5 shadow-sm">
    <div className="flex items-center justify-between">
      <div className="flex items-center gap-2 text-sm font-bold text-ink"><Icon size={17} className="text-forest" />{title}</div>
      <span className="rounded-full bg-paper px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-muted">{isRisk ? 'Higher = worse' : 'Higher = better'}</span>
    </div>
    <div className="mt-5 flex items-center gap-4">
      <div className="relative grid h-[88px] w-[88px] shrink-0 place-items-center rounded-full" style={{ background: number == null ? '#edf1ed' : `conic-gradient(${ringColor} ${number * 3.6}deg, #edf1ed 0deg)` }}>
        <div className="grid h-[72px] w-[72px] place-items-center rounded-full bg-white">
          {number == null ? <span className="text-sm font-bold text-muted">N/A</span> : <span className="text-[26px] font-extrabold tracking-tight text-ink">{number}</span>}
        </div>
      </div>
      <div className="min-w-0">
        <div className="text-base font-extrabold text-ink">{label || 'Waiting for scan'}</div>
        <div className="mt-1 text-xs leading-5 text-muted">{description}</div>
      </div>
    </div>
  </div>
}

function Severity({ value }) {
  const name = (value || 'info').toLowerCase()
  return <span className={`inline-flex rounded-full border px-2.5 py-1 text-[10px] font-extrabold uppercase tracking-wide ${severityStyles[name] || severityStyles.info}`}>{name}</span>
}

function AuthScreen({ onAuth }) {
  const [mode, setMode] = useState('login')
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(event) {
    event.preventDefault(); setError(''); setBusy(true)
    try {
      const result = await api(`/api/auth/${mode}`, { method: 'POST', body: JSON.stringify(mode === 'register' ? { name, email, password } : { email, password }) })
      onAuth(result)
    } catch (err) { setError(err.message) }
    finally { setBusy(false) }
  }

  return <div className="min-h-screen bg-paper">
    <div className="mx-auto grid min-h-screen max-w-7xl items-center gap-10 px-5 py-12 lg:grid-cols-[1.05fr_.95fr] lg:px-12">
      <div className="hidden lg:block">
        <Logo />
        <div className="mt-20 max-w-xl">
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald-200 bg-mint px-3 py-1.5 text-xs font-bold text-forest"><ShieldCheck size={14} /> A clearer way to inspect unfamiliar links</div>
          <h1 className="mt-7 text-5xl font-extrabold leading-[1.12] tracking-tight text-ink">A little more certainty before you click.</h1>
          <p className="mt-6 max-w-lg text-lg leading-8 text-muted">Review phishing warning signs and public website security settings in one simple, explainable report.</p>
          <div className="mt-10 grid max-w-lg grid-cols-2 gap-3">
            {[['Phishing indicators','URL and domain signals'],['Website posture','TLS, headers and cookies'],['Clear explanations','Evidence behind each result'],['Private history','Your saved scan reports']].map(([title, text]) => <div key={title} className="rounded-2xl border border-line bg-white p-4"><div className="text-sm font-bold text-ink">{title}</div><div className="mt-1 text-xs leading-5 text-muted">{text}</div></div>)}
          </div>
        </div>
      </div>
      <div className="mx-auto w-full max-w-md">
        <div className="mb-8 lg:hidden"><Logo /></div>
        <div className="rounded-[28px] border border-line bg-white p-7 shadow-soft sm:p-9">
          <div className="text-xs font-extrabold uppercase tracking-[.18em] text-forest">Welcome</div>
          <h2 className="mt-3 text-3xl font-extrabold tracking-tight text-ink">{mode === 'login' ? 'Sign in to your workspace' : 'Create your account'}</h2>
          <p className="mt-2 text-sm leading-6 text-muted">{mode === 'login' ? 'Access your scan reports and continue checking websites.' : 'Save your reports and keep your security checks in one place.'}</p>
          <form className="mt-7 space-y-4" onSubmit={submit}>
            {mode === 'register' && <label className="block"><span className="mb-2 block text-xs font-bold text-ink">Your name</span><div className="field-wrap"><UserRound size={17}/><input required minLength="2" value={name} onChange={e => setName(e.target.value)} placeholder="Full name" /></div></label>}
            <label className="block"><span className="mb-2 block text-xs font-bold text-ink">Email address</span><div className="field-wrap"><Mail size={17}/><input type="email" required value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" /></div></label>
            <label className="block"><span className="mb-2 block text-xs font-bold text-ink">Password</span><div className="field-wrap"><KeyRound size={17}/><input type={showPassword ? 'text' : 'password'} required minLength={mode === 'register' ? 10 : 1} value={password} onChange={e => setPassword(e.target.value)} placeholder={mode === 'register' ? 'At least 10 characters' : 'Your password'} /><button type="button" className="text-muted hover:text-ink" onClick={() => setShowPassword(!showPassword)}>{showPassword ? <EyeOff size={17}/> : <Eye size={17}/>}</button></div></label>
            {error && <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2.5 text-xs font-medium text-rose-700">{error}</div>}
            <button disabled={busy} className="btn-primary mt-2 w-full justify-center">{busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'} <ArrowUpRight size={16}/></button>
          </form>
          <div className="mt-6 text-center text-sm text-muted">{mode === 'login' ? "Don't have an account?" : 'Already have an account?'} <button className="font-extrabold text-forest hover:underline" onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setError('') }}>{mode === 'login' ? 'Create one' : 'Sign in'}</button></div>
          <div className="mt-7 border-t border-line pt-5 text-center text-[11px] leading-5 text-muted">This tool provides preliminary indicators, not a guarantee that a website is safe.</div>
        </div>
      </div>
    </div>
  </div>
}

function FindingCard({ finding }) {
  const [expanded, setExpanded] = useState(false)
  return <div className="rounded-2xl border border-line bg-white p-4 transition hover:border-emerald-200">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2"><Severity value={finding.severity}/><span className="text-[10px] font-bold uppercase tracking-wider text-muted">{finding.module?.replaceAll('_', ' ')}</span></div>
        <h4 className="mt-2 text-sm font-extrabold text-ink">{finding.code?.replaceAll('_', ' ')}</h4>
        <p className="mt-1 text-sm leading-6 text-muted">{finding.description}</p>
      </div>
      <button onClick={() => setExpanded(!expanded)} className="rounded-xl border border-line p-2 text-muted hover:bg-paper" aria-label="Toggle evidence"><ChevronRight size={17} className={`transition ${expanded ? 'rotate-90' : ''}`}/></button>
    </div>
    <div className="mt-3 rounded-xl bg-mint/60 p-3"><div className="text-[10px] font-extrabold uppercase tracking-wider text-forest">Recommended action</div><p className="mt-1 text-xs leading-5 text-ink">{finding.recommendation}</p></div>
    {expanded && <div className="mt-3 rounded-xl bg-paper p-3"><div className="text-[10px] font-extrabold uppercase tracking-wider text-muted">Evidence · {finding.confidence} confidence</div><pre className="mt-2 whitespace-pre-wrap break-words font-mono text-[11px] leading-5 text-ink">{JSON.stringify(finding.evidence, null, 2)}</pre></div>}
  </div>
}

function AdminPanel({ token }) {
  const [data, setData] = useState(null)
  const [recent, setRecent] = useState([])
  const [error, setError] = useState('')
  useEffect(() => {
    Promise.all([api('/api/admin/overview', { token }), api('/api/admin/recent-scans', { token })])
      .then(([overview, rows]) => { setData(overview); setRecent(rows) }).catch(err => setError(err.message))
  }, [token])
  if (error) return <div className="rounded-2xl bg-rose-50 p-4 text-sm text-rose-700">{error}</div>
  if (!data) return <div className="panel p-8 text-sm text-muted">Loading administration overview…</div>
  const metrics = [['Total users', data.total_users, UserRound], ['All scans', data.total_scans, Search], ['Last 7 days', data.scans_last_7_days, Activity], ['Failed scans', data.failed_scans, AlertTriangle]]
  return <div className="space-y-6">
    <div><p className="eyebrow">Operations</p><h2 className="section-title">Admin overview</h2><p className="section-subtitle">Read-only service activity and current environment settings.</p></div>
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{metrics.map(([label, value, Icon]) => <div key={label} className="panel p-5"><Icon size={18} className="text-forest"/><div className="mt-4 text-3xl font-extrabold text-ink">{value}</div><div className="mt-1 text-xs font-semibold text-muted">{label}</div></div>)}</div>
    <div className="panel overflow-hidden"><div className="border-b border-line px-5 py-4"><h3 className="font-extrabold text-ink">Recent scan activity</h3></div><div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="bg-paper text-muted"><tr><th className="px-5 py-3">Hostname</th><th className="px-5 py-3">Account</th><th className="px-5 py-3">Status</th><th className="px-5 py-3">Created</th></tr></thead><tbody>{recent.map(row => <tr key={row.id} className="border-t border-line"><td className="px-5 py-3 font-bold text-ink">{row.host}</td><td className="px-5 py-3 text-muted">{row.email}</td><td className="px-5 py-3">{row.status}</td><td className="px-5 py-3 text-muted">{new Date(row.created_at).toLocaleString()}</td></tr>)}</tbody></table></div></div>
    <div className="panel p-5"><h3 className="font-extrabold text-ink">Runtime configuration</h3><div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">{[['Hourly scan limit', data.max_scans_per_hour], ['Scan timeout', `${data.scan_timeout_seconds}s`], ['Retention setting', `${data.retention_days} days`], ['Reputation provider', data.threat_intel_provider]] .map(([label, value]) => <div key={label} className="rounded-xl bg-paper p-3"><div className="text-[10px] font-bold uppercase tracking-wider text-muted">{label}</div><div className="mt-1 font-extrabold text-ink">{value}</div></div>)}</div><p className="mt-4 text-[11px] leading-5 text-muted">These values are environment-controlled. Update the server configuration and restart the API/worker to change them; this screen does not expose secret values.</p></div>
  </div>
}

export default function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem('scanner_token') || '')
  const [user, setUser] = useState(null)
  const [checkingAuth, setCheckingAuth] = useState(Boolean(sessionStorage.getItem('scanner_token')))
  const [scans, setScans] = useState([])
  const [selected, setSelected] = useState(null)
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(false)
  const [page, setPage] = useState('scanner')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [historyLoading, setHistoryLoading] = useState(false)
  const [scannerConfig, setScannerConfig] = useState(null)
  const [pollTick, setPollTick] = useState(0)

  const handleAuth = useCallback((result) => {
    sessionStorage.setItem('scanner_token', result.access_token)
    setToken(result.access_token); setUser(result.user); setError('')
  }, [])

  const signOut = useCallback(() => {
    sessionStorage.removeItem('scanner_token'); setToken(''); setUser(null); setScans([]); setSelected(null); setPage('scanner')
  }, [])

  const loadScans = useCallback(async () => {
    if (!token) return
    setHistoryLoading(true)
    try {
      const list = await api('/api/scans', { token })
      setScans(list)
      if (selected) {
        const fresh = list.find(item => item.id === selected.id)
        if (fresh) setSelected(fresh)
      }
    } catch (err) { setError(err.message) }
    finally { setHistoryLoading(false) }
  }, [token, selected?.id])

  useEffect(() => {
    let active = true
    if (!token) { setCheckingAuth(false); return }
    api('/api/auth/me', { token }).then(current => {
      if (active) { setUser(current); setCheckingAuth(false) }
    }).catch(() => { if (active) { signOut(); setCheckingAuth(false) } })
    return () => { active = false }
  }, [token, signOut])

  useEffect(() => { if (token && user) loadScans() }, [token, user?.id])

  useEffect(() => {
    if (!token) { setScannerConfig(null); return }
    api('/api/config/public', { token }).then(setScannerConfig).catch(() => setScannerConfig({ threat_intel_enabled: false }))
  }, [token])

  useEffect(() => {
    if (!token || !selected || !['queued', 'running'].includes(selected.status)) return
    const timer = window.setTimeout(async () => {
      try {
        const fresh = await api(`/api/scans/${selected.id}`, { token })
        setSelected(fresh)
        setScans(prev => [fresh, ...prev.filter(item => item.id !== fresh.id)])
        if (['queued', 'running'].includes(fresh.status)) setPollTick(tick => tick + 1)
      } catch (err) { setError(err.message) }
    }, 2200)
    return () => window.clearTimeout(timer)
  }, [token, selected?.id, selected?.status, pollTick])

  async function startScan(event) {
    event.preventDefault(); setError(''); setNotice('')
    if (!url.trim()) return
    setBusy(true)
    try {
      const result = await api('/api/scans', { token, method: 'POST', body: JSON.stringify({ url: url.trim() }) })
      setSelected(result); setPage('scanner'); setNotice('Scan added to the secure analysis queue.')
      setScans(prev => [result, ...prev.filter(item => item.id !== result.id)])
      setUrl('')
    } catch (err) { setError(err.message) }
    finally { setBusy(false) }
  }

  async function openScan(item) {
    setError('')
    try { const fresh = await api(`/api/scans/${item.id}`, { token }); setSelected(fresh); setPage('scanner') }
    catch (err) { setError(err.message) }
  }

  async function exportPdf() {
    if (!selected) return
    try {
      const blob = await api(`/api/scans/${selected.id}/export`, { token })
      const a = document.createElement('a'); const href = URL.createObjectURL(blob)
      a.href = href; a.download = `secure-url-report-${selected.id.slice(0, 8)}.pdf`; a.click(); URL.revokeObjectURL(href)
    } catch (err) { setError(err.message) }
  }

  async function deleteScan(item) {
    if (!window.confirm('Delete this scan report? This cannot be undone.')) return
    try {
      await api(`/api/scans/${item.id}`, { token, method: 'DELETE' })
      setScans(prev => prev.filter(scan => scan.id !== item.id))
      if (selected?.id === item.id) setSelected(null)
      setNotice('Scan report deleted.')
    } catch (err) { setError(err.message) }
  }

  if (checkingAuth) return <div className="grid min-h-screen place-items-center bg-paper"><div className="text-sm font-semibold text-muted">Checking your session…</div></div>
  if (!token || !user) return <AuthScreen onAuth={handleAuth} />

  const completed = selected?.status === 'completed'
  const technical = selected?.technical_details || {}
  const isProcessing = selected && ['queued', 'running'].includes(selected.status)

  return <div className="min-h-screen bg-paper text-ink">
    <header className="sticky top-0 z-30 border-b border-line bg-white/90 backdrop-blur-xl">
      <div className="mx-auto flex h-[76px] max-w-[1440px] items-center justify-between px-4 sm:px-7 lg:px-10">
        <Logo small />
        <div className="flex items-center gap-3">
          <div className="hidden text-right sm:block"><div className="text-xs font-extrabold text-ink">{user.name}</div><div className="text-[10px] font-semibold uppercase tracking-wider text-muted">{user.role}</div></div>
          <button onClick={signOut} className="icon-btn" title="Sign out"><LogOut size={17}/></button>
        </div>
      </div>
    </header>

    <div className="mx-auto grid max-w-[1440px] gap-7 px-4 py-7 sm:px-7 lg:grid-cols-[225px_minmax(0,1fr)] lg:px-10 lg:py-9">
      <aside className="lg:sticky lg:top-[104px] lg:h-[calc(100vh-130px)]">
        <nav className="flex gap-2 overflow-x-auto pb-2 lg:block lg:space-y-2">
          <button onClick={() => setPage('scanner')} className={`nav-item ${page === 'scanner' ? 'nav-active' : ''}`}><LayoutDashboard size={17}/> Scanner</button>
          <button onClick={() => { setPage('history'); loadScans() }} className={`nav-item ${page === 'history' ? 'nav-active' : ''}`}><History size={17}/> Scan history <span className="ml-auto rounded-lg bg-white/70 px-2 py-0.5 text-[10px]">{scans.length}</span></button>
          {user.role === 'admin' && <button onClick={() => setPage('admin')} className={`nav-item ${page === 'admin' ? 'nav-active' : ''}`}><Server size={17}/> Administration</button>}
        </nav>
        <div className="mt-8 hidden rounded-2xl border border-emerald-100 bg-mint/65 p-4 lg:block"><div className="flex items-center gap-2 text-xs font-extrabold text-forest"><ShieldCheck size={16}/> Safety first</div><p className="mt-2 text-[11px] leading-5 text-forest/80">Only public HTTP/HTTPS websites on standard ports are checked. Internal and private network destinations are blocked.</p></div>
        <div className="mt-5 hidden rounded-2xl border border-line bg-white p-4 lg:block"><div className="flex items-center gap-2 text-xs font-extrabold text-ink"><CircleHelp size={15}/> Remember</div><p className="mt-2 text-[11px] leading-5 text-muted">A low risk score is not a guarantee. Verify important links using a trusted source.</p></div>
      </aside>

      <main className="min-w-0 space-y-6">
        {error && <div className="flex items-start justify-between gap-3 rounded-2xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700"><span>{error}</span><button onClick={() => setError('')}><XCircle size={17}/></button></div>}
        {notice && <div className="flex items-center justify-between gap-3 rounded-2xl border border-emerald-200 bg-mint px-4 py-3 text-sm text-forest"><span>{notice}</span><button onClick={() => setNotice('')}><XCircle size={17}/></button></div>}

        {page === 'scanner' && <>
          <section className="relative overflow-hidden rounded-[28px] bg-forest px-6 py-8 text-white shadow-soft sm:px-9 sm:py-10">
            <div className="absolute -right-16 -top-24 h-72 w-72 rounded-full border-[34px] border-white/5"/><div className="absolute -bottom-28 right-40 h-64 w-64 rounded-full border-[22px] border-white/5"/>
            <div className="relative max-w-2xl">
              <div className="inline-flex items-center gap-2 rounded-full border border-white/20 bg-white/10 px-3 py-1.5 text-[10px] font-extrabold uppercase tracking-[.15em] text-lime"><Activity size={13}/> Website intelligence</div>
              <h1 className="mt-5 text-3xl font-extrabold leading-tight tracking-tight sm:text-[40px]">Check a link before you trust it.</h1>
              <p className="mt-3 max-w-xl text-sm leading-6 text-emerald-50/80">Inspect phishing warning signs and public security settings. Get separate scores, readable evidence, and practical next steps.</p>
              <form onSubmit={startScan} className="mt-7 flex flex-col gap-2 rounded-2xl bg-white p-2 sm:flex-row">
                <div className="flex min-w-0 flex-1 items-center gap-3 px-3"><Globe2 size={19} className="shrink-0 text-muted"/><input value={url} onChange={e => setUrl(e.target.value)} placeholder="Enter a website URL, e.g. https://example.com" className="min-w-0 flex-1 bg-transparent py-3 text-sm font-medium text-ink outline-none placeholder:text-slate-400" aria-label="Website URL"/></div>
                <button disabled={busy || !url.trim() || !scannerConfig} className="btn-scan justify-center">{busy ? <RefreshCw size={16} className="animate-spin"/> : <Search size={16}/>} {busy ? 'Submitting…' : 'Scan website'}</button>
              </form>
              {scannerConfig?.threat_intel_enabled && <div className="mt-3 flex items-start gap-2 rounded-xl border border-amber-200/30 bg-amber-100/10 px-3 py-2.5 text-[11px] leading-5 text-amber-50"><Info size={14} className="mt-0.5 shrink-0"/><span>External reputation lookup is enabled. Submitting a URL will share it with {scannerConfig.provider_name}. Do not submit private, password-reset, invitation or session-token links.</span></div>}
              <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] font-medium text-emerald-50/70"><span className="inline-flex items-center gap-1"><LockKeyhole size={12}/> HTTP / HTTPS only</span><span>Public destinations only</span><span>No page scripts are executed</span></div>
            </div>
          </section>

          {selected ? <section className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3"><div><p className="eyebrow">Scan report</p><h2 className="section-title">Website assessment</h2><p className="mt-1 break-all text-xs text-muted">{selected.submitted_url_masked}</p></div><div className="flex items-center gap-2">{completed && <button className="btn-outline" onClick={exportPdf}><FileDown size={15}/> Export PDF</button>}<button className="icon-btn" onClick={() => openScan(selected)} title="Refresh report"><RefreshCw size={16}/></button></div></div>
            {isProcessing && <div className="flex items-center gap-3 rounded-2xl border border-emerald-200 bg-mint/70 p-4"><div className="grid h-10 w-10 place-items-center rounded-xl bg-white text-forest"><RefreshCw size={18} className="animate-spin"/></div><div><div className="text-sm font-extrabold text-forest">{selected.status === 'queued' ? 'Your scan is queued' : 'Website checks are running'}</div><p className="mt-1 text-xs text-forest/75">The worker is checking URL signals, DNS, TLS, redirects, and response security settings.</p></div></div>}
            {selected.status === 'failed' && <div className="rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-700"><div className="font-bold">Scan could not be completed</div><p className="mt-1 text-xs">{selected.error_summary || 'An unexpected error occurred.'}</p></div>}
            {completed && <>
              <div className="grid gap-4 xl:grid-cols-2"><ScoreCard title="Phishing risk" score={selected.score?.phishing_score} label={selected.score?.phishing_label} type="risk" icon={ShieldAlert} description="This score estimates warning signs associated with deceptive or suspicious links."/><ScoreCard title="Website security" score={selected.score?.security_score} label={selected.score?.security_label} type="security" icon={LockKeyhole} description="This score reviews visible TLS, browser security headers, and observed cookie settings."/></div>
              <div className="rounded-2xl border border-line bg-white p-5"><div className="flex flex-wrap items-center justify-between gap-3"><h3 className="font-extrabold text-ink">Assessment summary</h3><span className="rounded-full bg-paper px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-muted">{selected.score?.confidence_level} confidence</span></div><p className="mt-2 text-sm leading-6 text-muted">{selected.score?.summary}</p><div className="mt-4 grid gap-3 sm:grid-cols-3"><div className="rounded-xl bg-paper p-3"><div className="text-[10px] font-bold uppercase tracking-wider text-muted">Hostname</div><div className="mt-1 break-all text-xs font-extrabold text-ink">{selected.normalized_host}</div></div><div className="rounded-xl bg-paper p-3"><div className="text-[10px] font-bold uppercase tracking-wider text-muted">Findings</div><div className="mt-1 text-lg font-extrabold text-ink">{selected.findings.length}</div></div><div className="rounded-xl bg-paper p-3"><div className="text-[10px] font-bold uppercase tracking-wider text-muted">Completed</div><div className="mt-1 text-xs font-extrabold text-ink">{selected.completed_at ? new Date(selected.completed_at).toLocaleString() : '—'}</div></div></div></div>
              <div><div className="mb-3 flex items-center justify-between"><div><h3 className="font-extrabold text-ink">Evidence and recommendations</h3><p className="mt-1 text-xs text-muted">Open each item to see the evidence collected by the scanner.</p></div><span className="text-xs font-bold text-muted">{selected.findings.length} items</span></div>
                {selected.findings.length ? <div className="space-y-3">{selected.findings.map(finding => <FindingCard key={finding.id} finding={finding}/>)}</div> : <div className="rounded-2xl border border-line bg-white p-6 text-sm text-muted">No warning findings were recorded. This does not prove the website is safe.</div>}
              </div>
              <div className="rounded-2xl border border-line bg-white p-5"><div className="flex items-center justify-between gap-3"><div><h3 className="font-extrabold text-ink">Technical check details</h3><p className="mt-1 text-xs text-muted">Public DNS, TLS, HTTP and redirect information collected during this scan.</p></div><span className="rounded-full bg-paper px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-muted">Read-only checks</span></div><div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-3"><div className="rounded-xl bg-paper p-3"><div className="text-[10px] font-extrabold uppercase tracking-wider text-muted">Public IP addresses</div><div className="mt-2 break-all text-xs font-bold leading-5 text-ink">{(technical.ip_addresses || []).join(', ') || 'Unavailable'}</div></div><div className="rounded-xl bg-paper p-3"><div className="text-[10px] font-extrabold uppercase tracking-wider text-muted">HTTP status</div><div className="mt-2 text-xs font-bold text-ink">{technical.http?.http_status || 'Unavailable'}</div></div><div className="rounded-xl bg-paper p-3"><div className="text-[10px] font-extrabold uppercase tracking-wider text-muted">TLS certificate</div><div className="mt-2 text-xs font-bold text-ink">{technical.tls?.valid ? 'Verified' : technical.tls?.available ? 'Not valid' : 'Unavailable / not applicable'}</div>{technical.tls?.days_remaining != null && <div className="mt-1 text-[10px] text-muted">{technical.tls.days_remaining} days remaining</div>}</div><div className="rounded-xl bg-paper p-3"><div className="text-[10px] font-extrabold uppercase tracking-wider text-muted">DNS MX records</div><div className="mt-2 break-all text-xs leading-5 text-ink">{(technical.dns?.mx_records || []).join(', ') || 'Not observed'}</div></div><div className="rounded-xl bg-paper p-3"><div className="text-[10px] font-extrabold uppercase tracking-wider text-muted">DNS name servers</div><div className="mt-2 break-all text-xs leading-5 text-ink">{(technical.dns?.ns_records || []).join(', ') || 'Not observed'}</div></div><div className="rounded-xl bg-paper p-3"><div className="text-[10px] font-extrabold uppercase tracking-wider text-muted">Redirects followed</div><div className="mt-2 text-xs font-bold text-ink">{(technical.http?.redirect_chain || []).length}</div></div></div>{technical.tls?.issuer && <p className="mt-3 break-all text-[10px] leading-5 text-muted">Certificate issuer: {technical.tls.issuer}</p>}{technical.http?.error && <p className="mt-2 text-xs text-amber-700">HTTP check note: {technical.http.error}</p>}</div>
              <div className="rounded-2xl border border-amber-200 bg-amber-50 p-4"><div className="flex items-start gap-2"><Info size={17} className="mt-0.5 shrink-0 text-amber-700"/><div><div className="text-xs font-extrabold text-amber-900">Important interpretation</div><p className="mt-1 text-xs leading-5 text-amber-800">HTTPS protects the connection but does not prove who operates a website. A low phishing score is not a safety guarantee. Missing security headers are configuration weaknesses, not proof of phishing.</p></div></div></div>
            </>}
          </section> : <section className="grid gap-4 md:grid-cols-3">{[[ShieldCheck,'Phishing indicators','Look for deceptive hostname patterns, suspicious URL structure, and optional reputation signals.'],[LockKeyhole,'Security posture','Review certificate status, HTTP headers, cookie flags, and redirect behaviour.'],[Activity,'Explainable results','See individual evidence and useful recommendations instead of a single unexplained label.']].map(([Icon,title,desc]) => <div key={title} className="rounded-2xl border border-line bg-white p-5"><div className="grid h-10 w-10 place-items-center rounded-xl bg-mint text-forest"><Icon size={19}/></div><h3 className="mt-4 text-sm font-extrabold text-ink">{title}</h3><p className="mt-2 text-xs leading-5 text-muted">{desc}</p></div>)}</section>}
        </>}

        {page === 'history' && <div className="space-y-5"><div><p className="eyebrow">Your workspace</p><h2 className="section-title">Scan history</h2><p className="section-subtitle">Your latest 50 scan reports are listed here.</p></div><div className="panel overflow-hidden"><div className="flex items-center justify-between border-b border-line px-5 py-4"><div className="font-extrabold text-ink">Recent scans</div><button onClick={loadScans} className="btn-outline !px-3 !py-2"><RefreshCw size={14}/> Refresh</button></div>{historyLoading ? <div className="p-8 text-center text-sm text-muted">Loading scan history…</div> : scans.length ? <div className="divide-y divide-line">{scans.map(item => <div key={item.id} className="flex flex-wrap items-center gap-3 px-5 py-4"><div className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-paper text-forest"><Globe2 size={18}/></div><button onClick={() => openScan(item)} className="min-w-0 flex-1 text-left"><div className="truncate text-sm font-extrabold text-ink">{item.normalized_host}</div><div className="mt-1 text-[10px] text-muted">{new Date(item.created_at).toLocaleString()}</div></button><div className="text-right"><div className="text-xs font-extrabold text-ink">{item.score ? `${item.score.phishing_score}/100` : item.status}</div><div className="mt-1 text-[10px] text-muted">{item.score?.phishing_label || 'Phishing risk'}</div></div><button onClick={() => openScan(item)} className="icon-btn" title="Open report"><ChevronRight size={17}/></button><button onClick={() => deleteScan(item)} className="icon-btn text-rose-500 hover:bg-rose-50" title="Delete report"><Trash2 size={16}/></button></div>)}</div> : <div className="p-12 text-center"><div className="mx-auto grid h-12 w-12 place-items-center rounded-2xl bg-paper text-muted"><History size={20}/></div><h3 className="mt-4 font-extrabold text-ink">No scans yet</h3><p className="mt-1 text-xs text-muted">Run your first website check from the Scanner page.</p><button onClick={() => setPage('scanner')} className="btn-primary mx-auto mt-4">Open scanner <ArrowUpRight size={15}/></button></div>}</div></div>}

        {page === 'admin' && user.role === 'admin' && <AdminPanel token={token}/>}
      </main>
    </div>
    <footer className="border-t border-line bg-white"><div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-2 px-4 py-5 text-[10px] text-muted sm:px-7 lg:px-10"><span>Secure URL Scanner · Educational security assessment tool</span><span>API: {API_BASE}</span></div></footer>
  </div>
}
