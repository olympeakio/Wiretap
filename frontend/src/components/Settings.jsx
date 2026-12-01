/**
 * Wiretap — settings panel.
 *
 * EN: A slide-over panel for persisted settings: language, port filter,
 *     excluded processes, IP whitelist, retention hours, and the opt-in
 *     GeoIP database download (the app's ONLY outbound call — requires an
 *     explicit click + consent flag). Under Electron, an "Open logs" action
 *     reaches the preload bridge.
 * FR: Panneau latéral pour les réglages persistés : langue, filtre de ports,
 *     processus exclus, whitelist IP, durée de rétention, et le téléchargement
 *     opt-in de la base GeoIP (le SEUL appel sortant de l'app — exige un clic
 *     explicite + le drapeau consent). Sous Electron, « Ouvrir les logs »
 *     passe par le pont preload.
 */
import { useState, useEffect } from 'react'
import { Settings as SettingsIcon, X, FolderOpen, Download, ShieldCheck } from 'lucide-react'
import { useT, LANGS, LANG_NAMES } from '../i18n'
import { apiBase, authHeaders } from '../api'

export function SettingsButton({ onClick }) {
  return (
    <button onClick={onClick} aria-label="Settings / Réglages" style={{
      display: 'flex', alignItems: 'center', gap: 6,
      background: 'var(--surface)', border: '1px solid var(--border)',
      borderRadius: 20, padding: '5px 14px',
      cursor: 'pointer', color: 'var(--text-muted)',
      fontSize: 11, fontWeight: 600,
    }}>
      <SettingsIcon size={11} />
    </button>
  )
}

export function SettingsPanel({ onClose, lang, setLang, watchlist = [], onWatchlist, iface }) {
  const { t } = useT()
  const [settings, setSettings] = useState(null)
  const [retention, setRetention] = useState(24)
  const [uploadMb, setUploadMb] = useState(50)
  const [geoStatus, setGeoStatus] = useState(null)
  const [geoMsg, setGeoMsg] = useState('')
  const [dnsfw, setDnsfw] = useState(null)
  const [netprof, setNetprof] = useState(null)
  const [dgCopied, setDgCopied] = useState(false)
  const [aiw, setAiw] = useState(null)
  const [mcp, setMcp] = useState(null)
  const [pers, setPers] = useState(null)
  const [fdna, setFdna] = useState(null)
  const [sec, setSec] = useState({ canary: null, honey: null, auto: null })
  const [askQ, setAskQ] = useState('')
  const [askA, setAskA] = useState('')
  const [saved, setSaved] = useState(false)
  const [autoLaunch, setAutoLaunch] = useState(false)
  const [ifaces, setIfaces] = useState(null)
  const [watchInput, setWatchInput] = useState('')
  const [updStatus, setUpdStatus] = useState(null)
  const [updCheck, setUpdCheck] = useState(true)
  const [pairing, setPairing] = useState(null)
  const [sbPath, setSbPath] = useState('')
  const [sbResult, setSbResult] = useState(null)
  const [askStatus, setAskStatus] = useState(null)

  useEffect(() => {
    ;(async () => {
      const base = await apiBase()
      const headers = await authHeaders()
      try {
        const [s, g, i, p, a] = await Promise.all([
          fetch(`${base}/settings`, { headers }).then(r => r.json()),
          fetch(`${base}/geo/status`, { headers }).then(r => r.json()),
          fetch(`${base}/capture/interfaces`, { headers }).then(r => r.json()),
          fetch(`${base}/remote/pairing`, { headers }).then(r => r.json()),
          fetch(`${base}/security/ask`, { headers }).then(r => r.json())
            .catch(() => null),
        ])
        setSettings(s.settings || {})
        setRetention(s.settings?.retention_hours ?? 24)
        setUploadMb(s.settings?.upload_threshold_mb ?? 50)
        setGeoStatus(g)
        setIfaces(i.interfaces || [])
        setPairing(p)
        setAskStatus(a)
      } catch { setSettings({}) }
      aiwLoad()
      dsLoad()
      if (window.wiretap?.getAutoLaunch) {
        setAutoLaunch(await window.wiretap.getAutoLaunch())
      }
      if (window.wiretap?.getUpdateStatus) {
        setUpdStatus(await window.wiretap.getUpdateStatus())
        setUpdCheck(await window.wiretap.getUpdateCheck())
      }
    })()
    // EN: Live update progress pushed by the main process.
    // FR: Progression des mises à jour poussée par le processus principal.
    const off = window.wiretap?.onUpdateStatus?.(setUpdStatus)
    return () => off?.()
  }, [])

  async function setInterface(name) {
    const base = await apiBase()
    await fetch(`${base}/capture/interface`, {
      method: 'POST',
      headers: await authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ name }),
    })
    setSaved(true)
    setTimeout(() => setSaved(false), 1500)
  }

  function addWatch(e) {
    e.preventDefault()
    const item = watchInput.trim()
    if (!item || watchlist.includes(item)) { setWatchInput(''); return }
    onWatchlist?.([...watchlist, item])
    setWatchInput('')
  }


  async function dnsfwCall(path, body) {
    const base = await apiBase()
    const h = await authHeaders({ 'Content-Type': 'application/json' })
    const r = await fetch(base + path, body
      ? { method: 'POST', headers: h, body: JSON.stringify(body) }
      : { headers: h })
    const j = await r.json()
    setDnsfw(prev => ({ ...prev, ...j }))
    return j
  }
  async function secLoad() {
    const base = await apiBase()
    const h = await authHeaders()
    const out = {}
    for (const [key, path] of [['canary', '/canary'], ['honey', '/honeyports'], ['auto', '/autorespond']]) {
      try {
        const r = await fetch(base + path, { headers: h })
        if (r.ok) out[key] = await r.json()
      } catch { /* offline */ }
    }
    setSec(prev => ({ ...prev, ...out }))
  }
  async function secPost(path, body) {
    const base = await apiBase()
    const h = await authHeaders({ 'Content-Type': 'application/json' })
    await fetch(base + path, { method: 'POST', headers: h, body: JSON.stringify(body) })
    secLoad()
  }
  async function askNet() {
    if (!askQ.trim()) return
    const base = await apiBase()
    const h = await authHeaders({ 'Content-Type': 'application/json' })
    const r = await fetch(base + '/ask', { method: 'POST', headers: h, body: JSON.stringify({ question: askQ }) })
    if (r.ok) setAskA((await r.json()).answer || '')
  }
  async function dsLoad() {
    const base = await apiBase()
    const h = await authHeaders()
    const [rm, rp, rf] = await Promise.all([
      fetch(base + '/mcp/audit', { headers: h }),
      fetch(base + '/persistence', { headers: h }),
      fetch(base + '/flowdna', { headers: h }),
    ])
    if (rm.ok) setMcp(await rm.json())
    if (rp.ok) setPers(await rp.json())
    if (rf.ok) setFdna(await rf.json())
  }
  async function fdRebaseline(process) {
    const base = await apiBase()
    const h = await authHeaders({ 'Content-Type': 'application/json' })
    await fetch(base + '/flowdna/rebaseline', { method: 'POST', headers: h, body: JSON.stringify({ process }) })
    dsLoad()
  }
  async function aiwLoad() {
    const base = await apiBase()
    const h = await authHeaders()
    const r = await fetch(base + '/aiwatch', { headers: h })
    if (r.ok) setAiw(await r.json())
  }
  async function aiwToggle(enabled) {
    const base = await apiBase()
    const h = await authHeaders({ 'Content-Type': 'application/json' })
    const r = await fetch(base + '/aiwatch/config', { method: 'POST', headers: h, body: JSON.stringify({ enabled }) })
    if (r.ok) setAiw(await r.json())
  }
  async function npCall(path, body) {
    const base = await apiBase()
    const h = await authHeaders({ 'Content-Type': 'application/json' })
    const r = await fetch(base + path, body
      ? { method: 'POST', headers: h, body: JSON.stringify(body) }
      : { headers: h })
    const j = await r.json()
    setNetprof(prev => ({ ...prev, ...j }))
    return j
  }
  async function npLoad() {
    const base = await apiBase()
    const h = await authHeaders()
    const r = await fetch(base + '/netprofile/status', { headers: h })
    if (r.ok) setNetprof(await r.json())
  }
  async function dnsfwLoad() {
    const base = await apiBase()
    const h = await authHeaders()
    const r = await fetch(base + '/dnsfw/status', { headers: h })
    if (r.ok) setDnsfw(await r.json())
  }

  async function save(key, value) {
    const base = await apiBase()
    await fetch(`${base}/settings`, {
      method: 'POST',
      headers: await authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ settings: { [key]: value } }),
    })
    setSaved(true)
    setTimeout(() => setSaved(false), 1500)
  }

  async function downloadGeo() {
    setGeoMsg(t('geo_downloading'))
    const base = await apiBase()
    try {
      const res = await fetch(`${base}/geo/download`, {
        method: 'POST',
        headers: await authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ consent: true }),
      }).then(r => r.json())
      setGeoMsg(res.ok ? t('geo_done', res.downloaded.length) : t('geo_failed'))
      const g = await fetch(`${base}/geo/status`, { headers: await authHeaders() }).then(r => r.json())
      setGeoStatus(g)
    } catch {
      setGeoMsg(t('geo_failed'))
    }
  }

  async function openLogs() {
    // EN: Electron only — via preload bridge. / FR: Electron seulement — via le pont preload.
    if (window.wiretap?.openLogs) await window.wiretap.openLogs()
  }

  async function exportDiagnostics() {
    const base = await apiBase()
    const data = await fetch(`${base}/diagnostics`, { headers: await authHeaders() }).then(r => r.json())
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
    a.download = `wiretap-diagnostics-${Date.now()}.json`
    a.click()
    URL.revokeObjectURL(a.href)
  }

  /**
   * EN: Remote pairing — opt-in LAN exposure persisted as `lan_bind`.
   *     The backend cannot rebind a live socket, so the answer's
   *     `restart_required` is surfaced verbatim.
   * FR: Pairing distant — exposition LAN opt-in persistée en `lan_bind`.
   *     Le backend ne peut pas re-binder un socket actif, donc
   *     `restart_required` est affiché tel quel.
   */
  async function setPairingOn(on) {
    const base = await apiBase()
    const res = await fetch(`${base}/remote/pairing`, {
      method: 'POST',
      headers: await authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ enabled: on, bind: '0.0.0.0' }),
    }).then(r => r.json())
    const p = await fetch(`${base}/remote/pairing`, { headers: await authHeaders() }).then(r => r.json())
    setPairing({ ...p, _justSet: res.lan_bind })
  }

  /**
   * EN: Sandbox detonation — run a binary with zero network egress
   *     (network namespace on Linux, sandbox-exec on macOS). Bounded
   *     runtime; the result says honestly whether egress was denied.
   * FR: Détonation en sandbox — exécuter un binaire avec zéro égress
   *     réseau (namespace réseau sous Linux, sandbox-exec sous macOS).
   *     Durée bornée ; le résultat dit honnêtement si l'égress était
   *     bloqué.
   */
  async function detonate(e) {
    e.preventDefault()
    if (!sbPath.trim()) return
    setSbResult({ running: true })
    const base = await apiBase()
    try {
      const res = await fetch(`${base}/security/sandbox`, {
        method: 'POST',
        headers: await authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ path: sbPath.trim(), seconds: 10 }),
      }).then(r => r.json())
      setSbResult(res)
    } catch (ex) { setSbResult({ ok: false, error: String(ex.message || ex) }) }
  }

  const row = { display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 0', borderBottom: '1px solid var(--bg)' }
  const label = { fontSize: 12, color: 'var(--text)', fontWeight: 600 }
  const hint = { fontSize: 10, color: 'var(--text-muted)', marginTop: 2 }

  return (
    <div role="dialog" aria-label="Settings / Réglages" style={{
      position: 'absolute', top: 56, right: 16, zIndex: 200,
      width: 380, maxHeight: 'calc(100vh - 80px)',
      background: 'var(--surface)', border: '1px solid var(--border)',
      borderRadius: 12, overflow: 'hidden auto',
      boxShadow: '0 8px 40px rgba(0,0,0,0.6)',
      display: 'flex', flexDirection: 'column',
    }}>
      <div style={{
        padding: '14px 18px', borderBottom: '1px solid var(--border)',
        display: 'flex', justifyContent: 'space-between', alignItems: 'center',
        position: 'sticky', top: 0, background: 'var(--surface)', zIndex: 1,
      }}>
        <span style={{ fontWeight: 700, fontSize: 13, color: 'var(--text)' }}>{t('settings_title')}</span>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {saved && <span style={{ fontSize: 10, color: '#4ade80' }}>{t('settings_saved')}</span>}
          <button onClick={onClose} aria-label={t('close')} style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}>
            <X size={16} />
          </button>
        </div>
      </div>

      <div style={{ padding: '4px 18px 16px' }}>
        {/* Language / Langue */}
        <div style={row}>
          <div><div style={label}>{t('settings_language')}</div></div>
          <select
            value={lang}
            onChange={e => { setLang(e.target.value); save('language', e.target.value) }}
            style={{ background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '4px 8px', fontSize: 11 }}
          >
            {LANGS.map(l => <option key={l} value={l}>{LANG_NAMES[l]}</option>)}
          </select>
        </div>

        {/* Retention / Rétention */}
        <div style={row}>
          <div>
            <div style={label}>{t('settings_retention')}</div>
            <div style={hint}>{t('settings_retention_hint')}</div>
          </div>
          <select
            value={retention}
            onChange={e => { const v = +e.target.value; setRetention(v); save('retention_hours', v) }}
            style={{ background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '4px 8px', fontSize: 11 }}
          >
            {[6, 12, 24, 48, 72, 168].map(h => <option key={h} value={h}>{t('retention_h', h)}</option>)}
          </select>
        </div>

        {/* Auto-launch (Electron only) / Lancement auto (Electron seul) */}
        {window.wiretap?.setAutoLaunch && (
          <div style={row}>
            <div>
              <div style={label}>{t('settings_autolaunch')}</div>
              <div style={hint}>{t('settings_autolaunch_hint')}</div>
            </div>
            <button onClick={async () => setAutoLaunch(await window.wiretap.setAutoLaunch(!autoLaunch))}
              role="switch" aria-checked={autoLaunch}
              style={{
                width: 36, height: 20, borderRadius: 10, border: 'none',
                background: autoLaunch ? '#3b82f6' : 'var(--bg)',
                outline: '1px solid var(--border)', cursor: 'pointer',
                position: 'relative', flexShrink: 0,
              }}>
              <div style={{
                width: 14, height: 14, borderRadius: '50%', background: 'var(--text)',
                position: 'absolute', top: 3, left: autoLaunch ? 19 : 3,
                transition: 'left 0.15s',
              }} />
            </button>
          </div>
        )}

        {/* Capture interface / Interface de capture */}
        <div style={row}>
          <div>
            <div style={label}>{t('settings_interface')}</div>
            <div style={hint}>{t('settings_interface_hint')}</div>
          </div>
          <select
            value={settings?.interface ?? ''}
            onChange={e => {
              const v = e.target.value || null
              setSettings(s => ({ ...s, interface: v }))
              setInterface(v)
            }}
            style={{
              background: 'var(--bg)', border: '1px solid var(--border)',
              borderRadius: 6, color: 'var(--text)', padding: '4px 8px',
              fontSize: 11, maxWidth: 180,
            }}
          >
            <option value="">{t('settings_interface_auto')}</option>
            {(ifaces || []).map(d => (
              <option key={d.name} value={d.name}>
                {d.name}{d.description ? ` — ${d.description}` : ''}
              </option>
            ))}
          </select>
        </div>

        {/* Upload alert threshold / Seuil d'alerte d'envoi */}
        <div style={row}>
          <div>
            <div style={label}>{t('settings_upload')}</div>
            <div style={hint}>{t('settings_upload_hint')}</div>
          </div>
          <select
            value={uploadMb}
            onChange={e => { const v = +e.target.value; setUploadMb(v); save('upload_threshold_mb', v) }}
            style={{ background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '4px 8px', fontSize: 11 }}
          >
            {[10, 25, 50, 100, 250, 500, 0].map(v => (
              <option key={v} value={v}>{v === 0 ? t('settings_off') : t('upload_mb_min', v)}</option>
            ))}
          </select>
        </div>

        {/* Watchlist / Liste de surveillance */}
        <div style={{ ...row, display: 'block' }}>
          <div style={label}>{t('watchlist_title')}</div>
          <div style={hint}>{t('watchlist_hint')}</div>
          <form onSubmit={addWatch} style={{ display: 'flex', gap: 6, marginTop: 8 }}>
            <input
              value={watchInput}
              onChange={e => setWatchInput(e.target.value)}
              placeholder={t('watchlist_placeholder')}
              aria-label={t('watchlist_title')}
              style={{
                flex: 1, background: 'var(--bg)', border: '1px solid var(--border)',
                borderRadius: 6, color: 'var(--text)', padding: '6px 10px',
                fontSize: 11, outline: 'none',
              }}
            />
            <button type="submit" style={{
              background: 'var(--bg)', border: '1px solid var(--border)',
              borderRadius: 6, color: 'var(--text-dim)', padding: '6px 12px',
              fontSize: 11, cursor: 'pointer',
            }}>{t('watchlist_add')}</button>
          </form>
          {watchlist.length > 0 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, marginTop: 8 }}>
              {watchlist.map(item => (
                <button key={item} title={t('watchlist_remove')}
                  onClick={() => onWatchlist?.(watchlist.filter(i => i !== item))}
                  style={{
                    background: 'var(--bg)', border: '1px solid var(--border)',
                    borderRadius: 10, color: 'var(--text)', padding: '3px 9px',
                    fontSize: 10, cursor: 'pointer', display: 'flex', gap: 5,
                    alignItems: 'center',
                  }}>
                  {item} <X size={9} />
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Threat intelligence / Renseignement sur les menaces */}
        <div style={{ ...row, display: 'block' }}>
          <div style={label}>{t('ti_title')}</div>
          <div style={hint}>{t('ti_hint')}</div>
          <div style={{ display: 'flex', gap: 6, marginTop: 8 }}>
            <select
              value={settings?.ti_provider ?? 'none'}
              onChange={e => {
                const v = e.target.value
                setSettings(s => ({ ...s, ti_provider: v }))
                save('ti_provider', v)
              }}
              style={{ background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '4px 8px', fontSize: 11 }}
            >
              <option value="none">{t('ti_none')}</option>
              <option value="abuseipdb">AbuseIPDB</option>
              <option value="otx">AlienVault OTX</option>
              <option value="virustotal">VirusTotal</option>
            </select>
            <form onSubmit={e => {
              e.preventDefault()
              const v = e.target.elements.tikey.value.trim()
              save('ti_api_key', v)
            }} style={{ flex: 1, display: 'flex', gap: 6 }}>
              <input
                name="tikey"
                type="password"
                defaultValue={settings?.ti_api_key ?? ''}
                placeholder={t('ti_key_ph')}
                aria-label={t('ti_key')}
                autoComplete="off"
                style={{ flex: 1, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '4px 8px', fontSize: 11, outline: 'none' }}
              />
              <button type="submit" style={{
                background: 'var(--bg)', border: '1px solid var(--border)',
                borderRadius: 6, color: 'var(--text-dim)', padding: '4px 10px',
                fontSize: 10, cursor: 'pointer',
              }}>{t('save')}</button>
            </form>
          </div>
          <div style={{ ...hint, marginTop: 4 }}>{t('ti_privacy')}</div>
        </div>


        {/* DNS firewall / Pare-feu DNS */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <div style={label}>{t('dnsfw_title')}</div>
            {dnsfw && (
              <span style={{ fontSize: 10, color: dnsfw.running ? '#22c55e' : 'var(--text-dim)' }}>
                {dnsfw.running ? t('dnsfw_running') : t('dnsfw_stopped')}
              </span>
            )}
          </div>
          <div style={hint}>{t('dnsfw_hint')}</div>
          <div style={{ display: 'flex', gap: 8, marginTop: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <button
              onClick={async () => {
                const enabling = !(dnsfw?.running)
                await dnsfwCall('/dnsfw/config', { enabled: enabling })
              }}
              role="switch" aria-checked={!!dnsfw?.running}
              style={{
                width: 36, height: 20, borderRadius: 10, border: '1px solid var(--border)',
                background: dnsfw?.running ? '#3b82f6' : 'var(--bg)', cursor: 'pointer', position: 'relative',
              }}>
              <span style={{
                position: 'absolute', top: 3, left: dnsfw?.running ? 19 : 3,
                width: 12, height: 12, borderRadius: 6, background: 'var(--text)',
              }} />
            </button>
            <span style={{ fontSize: 11, color: 'var(--text)' }}>{t('dnsfw_enable')}</span>
            <select
              value={dnsfw?.upstream_mode ?? 'system'}
              onChange={e => dnsfwCall('/dnsfw/config', { upstream_mode: e.target.value })}
              aria-label={t('dnsfw_upstream')}
              style={{ background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '4px 8px', fontSize: 11 }}
            >
              <option value="system">{t('dnsfw_up_system')}</option>
              <option value="cloudflare">cloudflare (DoH)</option>
              <option value="quad9">quad9 (DoH)</option>
              <option value="google">google (DoH)</option>
            </select>
            <button onClick={async () => {
              const base = await apiBase()
              const h = await authHeaders({ 'Content-Type': 'application/json' })
              await fetch(base + '/dnsfw/system/apply', { method: 'POST', headers: h })
              dnsfwLoad()
            }} style={{
              background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6,
              color: 'var(--text-dim)', padding: '4px 10px', fontSize: 10, cursor: 'pointer',
            }}>{t('dnsfw_sys_apply')}</button>
            <button onClick={async () => {
              const base = await apiBase()
              const h = await authHeaders({ 'Content-Type': 'application/json' })
              await fetch(base + '/dnsfw/system/revert', { method: 'POST', headers: h })
              dnsfwLoad()
            }} style={{
              background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6,
              color: 'var(--text-dim)', padding: '4px 10px', fontSize: 10, cursor: 'pointer',
            }}>{t('dnsfw_sys_revert')}</button>
            <button onClick={() => dnsfwCall('/dnsfw/refresh', {})} style={{
              background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6,
              color: 'var(--text-dim)', padding: '4px 10px', fontSize: 10, cursor: 'pointer',
            }}>{t('dnsfw_refresh')}</button>
          </div>
          {dnsfw?.available_categories && (
            <div style={{ display: 'flex', gap: 8, marginTop: 8, flexWrap: 'wrap' }}>
              {Object.entries(dnsfw.available_categories).map(([key, label]) => {
                const on = (dnsfw.categories || []).includes(key)
                return (
                  <button key={key}
                    onClick={() => {
                      const cur = new Set(dnsfw.categories || [])
                      if (on) cur.delete(key); else cur.add(key)
                      dnsfwCall('/dnsfw/config', { categories: [...cur] })
                    }}
                    style={{
                      background: on ? 'rgba(59,130,246,.18)' : 'var(--bg)',
                      border: `1px solid ${on ? '#3b82f6' : 'var(--border)'}`,
                      borderRadius: 8, color: 'var(--text)', padding: '3px 9px',
                      fontSize: 10, cursor: 'pointer',
                    }}>
                    {label}
                  </button>
                )
              })}
            </div>
          )}
          {dnsfw?.stats && (
            <div style={{ ...hint, marginTop: 6 }}>
              {dnsfw.stats.queries} {t('dnsfw_queries')} · {dnsfw.stats.blocked} {t('dnsfw_blocked')} · {dnsfw.domains_loaded} domains
              {dnsfw.last_error ? ` · ${dnsfw.last_error}` : ''}
            </div>
          )}
          <div style={{ ...hint, marginTop: 4 }}>{t('dnsfw_setup')}</div>
        </div>


        {/* Auto profiles by network / Profils auto par réseau */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <div style={label}>{t('np_title')}</div>
            {netprof && netprof.current?.fp && netprof.current.fp !== 'unknown' && (
              <span style={{ fontSize: 10, color: 'var(--text-dim)' }}>
                {netprof.current.kind === 'wifi' ? netprof.current.ssid : netprof.current.fp}
              </span>
            )}
          </div>
          <div style={hint}>{t('np_hint')}</div>
          <div style={{ display: 'flex', gap: 8, marginTop: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <button
              onClick={() => npCall('/netprofile/config', { enabled: !(netprof?.enabled) })}
              role="switch" aria-checked={!!netprof?.enabled}
              style={{
                width: 36, height: 20, borderRadius: 10, border: '1px solid var(--border)',
                background: netprof?.enabled ? '#3b82f6' : 'var(--bg)', cursor: 'pointer', position: 'relative',
              }}>
              <span style={{
                position: 'absolute', top: 3, left: netprof?.enabled ? 19 : 3,
                width: 12, height: 12, borderRadius: 6, background: 'var(--text)',
              }} />
            </button>
            <span style={{ fontSize: 11, color: 'var(--text)' }}>{t('np_enable')}</span>
            <select
              value={netprof?.mapped_profile ?? 'none'}
              onChange={e => npCall('/netprofile/assign', { profile: e.target.value })}
              aria-label={t('np_assign')}
              style={{ background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '4px 8px', fontSize: 11 }}
            >
              <option value="none">{t('np_none')}</option>
              {(netprof?.profiles || []).map(pr => (
                <option key={pr} value={pr}>{pr}</option>
              ))}
            </select>
          </div>
          {netprof?.mappings && Object.keys(netprof.mappings).length > 0 && (
            <div style={{ ...hint, marginTop: 6 }}>
              {Object.entries(netprof.mappings).map(([fp, prof]) => {
                const short = fp.startsWith('wifi:') ? fp.slice(5).split('@')[0] : fp
                return <div key={fp}>{short} → {prof}</div>
              })}
              {netprof.last_applied && <div>{t('np_applied')}: {netprof.last_applied}</div>}
            </div>
          )}
        </div>


        {/* Privacy digest / Digest de confidentialité */}
        <div style={{ ...row, display: 'block' }}>
          <div style={label}>{t('dg_title')}</div>
          <div style={hint}>{t('dg_hint')}</div>
          <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
            <button
              onClick={async () => {
                const base = await apiBase()
                const h = await authHeaders()
                const r = await fetch(base + '/digest.html?hours=168', { headers: h })
                const htmlText = await r.text()
                const blob = new Blob([htmlText], { type: 'text/html' })
                window.open(URL.createObjectURL(blob), '_blank')
              }}
              style={{
                background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6,
                color: 'var(--text)', padding: '4px 10px', fontSize: 10, cursor: 'pointer',
              }}>{t('dg_open')}</button>
            <button
              onClick={async () => {
                const base = await apiBase()
                const h = await authHeaders()
                const r = await fetch(base + '/digest.txt?hours=168', { headers: h })
                const txt = await r.text()
                try { await navigator.clipboard.writeText(txt) } catch { /* clipboard denied */ }
                setDgCopied(true)
                setTimeout(() => setDgCopied(false), 2000)
              }}
              style={{
                background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6,
                color: 'var(--text-dim)', padding: '4px 10px', fontSize: 10, cursor: 'pointer',
              }}>{dgCopied ? t('dg_copied') : t('dg_copy')}</button>
          </div>
        </div>


        {/* AI traffic watch / Veille du trafic IA */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <div style={label}>{t('aw_title')}</div>
            {aiw?.services_tracked > 0 && (
              <span style={{ fontSize: 10, color: '#7f9dc9' }}>{aiw.services_tracked} services</span>
            )}
          </div>
          <div style={hint}>{t('aw_hint')}</div>
          <div style={{ display: 'flex', gap: 8, marginTop: 8, alignItems: 'center' }}>
            <button
              onClick={() => aiwToggle(!(aiw?.enabled))}
              role="switch" aria-checked={!!aiw?.enabled}
              style={{
                width: 36, height: 20, borderRadius: 10, border: '1px solid var(--border)',
                background: aiw?.enabled ? '#3b82f6' : 'var(--bg)', cursor: 'pointer', position: 'relative',
              }}>
              <span style={{
                position: 'absolute', top: 3, left: aiw?.enabled ? 19 : 3,
                width: 12, height: 12, borderRadius: 6, background: 'var(--text)',
              }} />
            </button>
            <span style={{ fontSize: 11, color: 'var(--text)' }}>{t('aw_enable')}</span>
          </div>
          {aiw?.by_service && Object.keys(aiw.by_service).length > 0 ? (
            <div style={{ marginTop: 8, fontSize: 11 }}>
              {Object.entries(aiw.by_service).map(([key, s]) => {
                const mb = (s.bytes_out / (1024 * 1024))
                const txt = mb >= 0.1 ? mb.toFixed(1) + ' MB' : Math.round(s.bytes_out / 1024) + ' KB'
                return (
                  <div key={key} style={{ display: 'flex', justifyContent: 'space-between', padding: '3px 0', borderBottom: '1px solid var(--border)' }}>
                    <span style={{ color: 'var(--text)' }}>{s.service_name}
                      <span style={{ color: 'var(--text-dim)', fontSize: 10 }}> · {s.processes.slice(0, 3).join(', ')}</span>
                    </span>
                    <span style={{ color: mb > 100 ? '#f59e0b' : 'var(--text-dim)' }}>{txt} {t('aw_uploaded')}</span>
                  </div>
                )
              })}
              {aiw.mcp_processes?.length > 0 && (
                <div style={{ ...hint, marginTop: 4 }}>MCP: {aiw.mcp_processes.join(', ')}</div>
              )}
            </div>
          ) : (
            <div style={{ ...hint, marginTop: 6 }}>{t('aw_noact')}</div>
          )}
        </div>


        {/* Deep signals — flow DNA, MCP audit, persistence / Signaux profonds */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <div style={label}>{t('ds_title')}</div>
            <button onClick={dsLoad} style={{
              background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6,
              color: 'var(--text-dim)', padding: '3px 10px', fontSize: 10, cursor: 'pointer',
            }}>{t('ds_refresh')}</button>
          </div>
          <div style={hint}>{t('ds_hint')}</div>

          {/* Flow DNA / ADN de flux */}
          <div style={{ marginTop: 10, borderTop: '1px solid var(--border)', paddingTop: 8 }}>
            <div style={{ fontSize: 11, color: 'var(--text)', fontWeight: 600 }}>{t('ds_flow')}</div>
            {fdna ? (
              <div style={{ fontSize: 11, marginTop: 4, color: 'var(--text-dim)' }}>
                {t('ds_flow_stats')
                  .replace('{b}', fdna.baselined ?? 0)
                  .replace('{l}', fdna.learning ?? 0)
                  .replace('{t}', fdna.tracking ?? 0)}
              </div>
            ) : <div style={{ ...hint, marginTop: 4 }}>{t('ds_loading')}</div>}
          </div>

          {/* MCP audit / Audit MCP */}
          <div style={{ marginTop: 10, borderTop: '1px solid var(--border)', paddingTop: 8 }}>
            <div style={{ fontSize: 11, color: 'var(--text)', fontWeight: 600 }}>{t('ds_mcp')}</div>
            {mcp ? (
              <div style={{ marginTop: 4, fontSize: 11 }}>
                <div style={{ color: 'var(--text-dim)' }}>
                  {t('ds_mcp_stats')
                    .replace('{n}', mcp.servers_total ?? 0)
                    .replace('{c}', Object.keys(mcp.clients || {}).length)}
                </div>
                {(mcp.high_risk || []).length > 0 ? (
                  <div style={{ marginTop: 4 }}>
                    {mcp.high_risk.slice(0, 5).map((s, i) => (
                      <div key={i} style={{ padding: '3px 0', borderBottom: '1px solid var(--border)' }}>
                        <span style={{ color: '#f59e0b' }}>{s.name}</span>
                        <span style={{ color: 'var(--text-dim)', fontSize: 10 }}> — {(s.findings || [])[0] || ''}</span>
                      </div>
                    ))}
                  </div>
                ) : <div style={{ ...hint, marginTop: 4 }}>{t('ds_mcp_clean')}</div>}
              </div>
            ) : <div style={{ ...hint, marginTop: 4 }}>{t('ds_loading')}</div>}
          </div>

          {/* Persistence / Persistance */}
          <div style={{ marginTop: 10, borderTop: '1px solid var(--border)', paddingTop: 8 }}>
            <div style={{ fontSize: 11, color: 'var(--text)', fontWeight: 600 }}>{t('ds_persist')}</div>
            {pers ? (
              <div style={{ marginTop: 4, fontSize: 11 }}>
                <div style={{ color: 'var(--text-dim)' }}>
                  {t('ds_persist_stats').replace('{n}', pers.entries_total ?? 0)}
                </div>
                {(pers.risky || []).length > 0 ? (
                  <div style={{ marginTop: 4 }}>
                    {pers.risky.slice(0, 5).map((r, i) => (
                      <div key={i} style={{ padding: '3px 0', borderBottom: '1px solid var(--border)' }}>
                        <span style={{ color: '#f59e0b' }}>{(r.entry || '').split(':').pop()}</span>
                        <span style={{ color: 'var(--text-dim)', fontSize: 10 }}> — {(r.findings || [])[0] || r.target}</span>
                      </div>
                    ))}
                  </div>
                ) : <div style={{ ...hint, marginTop: 4 }}>{t('ds_persist_clean')}</div>}
              </div>
            ) : <div style={{ ...hint, marginTop: 4 }}>{t('ds_loading')}</div>}
          </div>
        </div>


        {/* Active defense / Défense active */}
        <div style={{ ...row, display: 'block' }}>
          <div style={label}>{t('sec_title')}</div>
          <div style={hint}>{t('sec_hint')}</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 8 }}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <button onClick={() => secPost('/canary/config', { enabled: !(sec.canary?.running) })}
                role="switch" aria-checked={!!sec.canary?.running}
                style={{
                  width: 36, height: 20, borderRadius: 10, border: '1px solid var(--border)',
                  background: sec.canary?.running ? '#3b82f6' : 'var(--bg)', cursor: 'pointer', position: 'relative',
                }}>
                <span style={{
                  position: 'absolute', top: 3, left: sec.canary?.running ? 19 : 3,
                  width: 12, height: 12, borderRadius: 6, background: 'var(--text)',
                }} />
              </button>
              <span style={{ fontSize: 11, color: 'var(--text)' }}>{t('sec_canary')}</span>
              {sec.canary?.canaries > 0 && <span style={{ fontSize: 10, color: 'var(--text-dim)' }}>{sec.canary.canaries} files</span>}
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <button onClick={() => secPost('/honeyports/config', { enabled: !(sec.honey?.bound?.length > 0) })}
                role="switch" aria-checked={!!(sec.honey?.bound?.length > 0)}
                style={{
                  width: 36, height: 20, borderRadius: 10, border: '1px solid var(--border)',
                  background: (sec.honey?.bound?.length > 0) ? '#3b82f6' : 'var(--bg)', cursor: 'pointer', position: 'relative',
                }}>
                <span style={{
                  position: 'absolute', top: 3, left: (sec.honey?.bound?.length > 0) ? 19 : 3,
                  width: 12, height: 12, borderRadius: 6, background: 'var(--text)',
                }} />
              </button>
              <span style={{ fontSize: 11, color: 'var(--text)' }}>{t('sec_honey')}</span>
              {sec.honey?.bound?.length > 0 && <span style={{ fontSize: 10, color: 'var(--text-dim)' }}>{sec.honey.bound.join(', ')}</span>}
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <button onClick={() => secPost('/autorespond/config', {
                enabled: !(sec.auto?.enabled),
                actions: { RANSOMWARE_CANARY: ['lockdown'], POSTINSTALL_NET: ['lockdown'], SECRET_PLAINTEXT_LEAK: ['lockdown'], HONEYPORT_TOUCH: ['lockdown'] },
              })}
                role="switch" aria-checked={!!sec.auto?.enabled}
                style={{
                  width: 36, height: 20, borderRadius: 10, border: '1px solid var(--border)',
                  background: sec.auto?.enabled ? '#3b82f6' : 'var(--bg)', cursor: 'pointer', position: 'relative',
                }}>
                <span style={{
                  position: 'absolute', top: 3, left: sec.auto?.enabled ? 19 : 3,
                  width: 12, height: 12, borderRadius: 6, background: 'var(--text)',
                }} />
              </button>
              <span style={{ fontSize: 11, color: 'var(--text)' }}>{t('sec_auto')}</span>
            </div>
          </div>
          <div style={{ display: 'flex', gap: 6, marginTop: 10 }}>
            <input value={askQ} onChange={e => setAskQ(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && askNet()}
              placeholder={t('sec_ask_ph')} aria-label={t('sec_ask')}
              style={{ flex: 1, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '4px 8px', fontSize: 11, outline: 'none' }} />
            <button onClick={askNet} style={{
              background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6,
              color: 'var(--text-dim)', padding: '4px 10px', fontSize: 10, cursor: 'pointer',
            }}>{t('sec_ask_btn')}</button>
          </div>
          {askA && <div style={{ ...hint, marginTop: 6, color: 'var(--text)' }}>{askA}</div>}
        </div>

        {/* External webhook / Webhook externe */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div style={label}>{t('wh_title')}</div>
              <div style={hint}>{t('wh_hint')}</div>
            </div>
            <button
              onClick={() => {
                const v = !settings?.webhook_enabled
                setSettings(s => ({ ...s, webhook_enabled: v }))
                save('webhook_enabled', v)
              }}
              role="switch" aria-checked={!!settings?.webhook_enabled}
              style={{
                width: 36, height: 20, borderRadius: 10, border: 'none',
                background: settings?.webhook_enabled ? '#3b82f6' : 'var(--bg)',
                outline: '1px solid var(--border)', cursor: 'pointer',
                position: 'relative', flexShrink: 0,
              }}>
              <div style={{
                width: 14, height: 14, borderRadius: '50%', background: 'var(--text)',
                position: 'absolute', top: 3, left: settings?.webhook_enabled ? 19 : 3,
                transition: 'left 0.15s',
              }} />
            </button>
          </div>
          <form onSubmit={e => {
            e.preventDefault()
            save('webhook_url', e.target.elements.whurl.value.trim())
            save('telegram_chat_id', e.target.elements.whchat?.value.trim() || '')
          }} style={{ display: 'flex', gap: 6, marginTop: 8 }}>
            <input
              name="whurl"
              defaultValue={settings?.webhook_url ?? ''}
              placeholder={t('wh_url_ph')}
              aria-label={t('wh_url')}
              style={{ flex: 1, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '6px 10px', fontSize: 11, outline: 'none' }}
            />
            {(settings?.webhook_url || '').includes('telegram') && (
              <input
                name="whchat"
                defaultValue={settings?.telegram_chat_id ?? ''}
                placeholder={t('wh_chat_ph')}
                aria-label={t('wh_chat')}
                style={{ width: 90, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '6px 10px', fontSize: 11, outline: 'none' }}
              />
            )}
            <button type="submit" style={{
              background: 'var(--bg)', border: '1px solid var(--border)',
              borderRadius: 6, color: 'var(--text-dim)', padding: '6px 12px',
              fontSize: 10, cursor: 'pointer',
            }}>{t('save')}</button>
          </form>
          <div style={{ ...hint, marginTop: 4 }}>{t('wh_privacy')}</div>
        </div>

        {/* Syslog output / Sortie syslog */}
        <div style={{ ...row, display: 'block' }}>
          <div style={label}>{t('sl_title')}</div>
          <div style={hint}>{t('sl_hint')}</div>
          <form onSubmit={e => {
            e.preventDefault()
            save('syslog_addr', e.target.elements.sladdr.value.trim())
          }} style={{ display: 'flex', gap: 6, marginTop: 8 }}>
            <input
              name="sladdr"
              defaultValue={settings?.syslog_addr ?? ''}
              placeholder={t('sl_ph')}
              aria-label={t('sl_title')}
              style={{ flex: 1, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '6px 10px', fontSize: 11, outline: 'none' }}
            />
            <button type="submit" style={{
              background: 'var(--bg)', border: '1px solid var(--border)',
              borderRadius: 6, color: 'var(--text-dim)', padding: '6px 12px',
              fontSize: 10, cursor: 'pointer',
            }}>{t('save')}</button>
          </form>
        </div>

        {/* Ask-on-connect (NFQUEUE) / Ask-on-connect (NFQUEUE) */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div style={label}>{t('ask_title')}</div>
              <div style={hint}>{t('ask_hint')}</div>
            </div>
            <button
              onClick={() => {
                const v = !settings?.ask_enabled
                setSettings(s => ({ ...s, ask_enabled: v }))
                save('ask_enabled', v)
              }}
              role="switch" aria-checked={!!settings?.ask_enabled}
              style={{
                width: 36, height: 20, borderRadius: 10, border: 'none',
                background: settings?.ask_enabled ? '#3b82f6' : 'var(--bg)',
                outline: '1px solid var(--border)', cursor: 'pointer',
                position: 'relative', flexShrink: 0,
              }}>
              <div style={{
                width: 14, height: 14, borderRadius: '50%', background: 'var(--text)',
                position: 'absolute', top: 3, left: settings?.ask_enabled ? 19 : 3,
                transition: 'left 0.15s',
              }} />
            </button>
          </div>
          {settings?.ask_enabled && (
            <div style={{ display: 'flex', gap: 8, marginTop: 8, alignItems: 'center' }}>
              <select
                value={settings?.ask_timeout ?? 15}
                onChange={e => {
                  const v = +e.target.value
                  setSettings(s => ({ ...s, ask_timeout: v }))
                  save('ask_timeout', v)
                }}
                aria-label={t('ask_timeout')}
                style={{ background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '4px 8px', fontSize: 11 }}
              >
                {[10, 15, 30, 60].map(v => (
                  <option key={v} value={v}>{t('ask_timeout')}: {v}s</option>
                ))}
              </select>
              <label style={{ ...hint, display: 'flex', gap: 5, alignItems: 'center', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={!!settings?.ask_failopen}
                  onChange={e => {
                    setSettings(s => ({ ...s, ask_failopen: e.target.checked }))
                    save('ask_failopen', e.target.checked)
                  }}
                />
                {t('ask_failopen')}
              </label>
            </div>
          )}
          {askStatus && !askStatus.available && (
            <div style={{ ...hint, marginTop: 4 }}>{t('ask_unavailable')}: {askStatus.reason}</div>
          )}
          {askStatus?.available && askStatus?.running === false && settings?.ask_enabled && (
            <div style={{ ...hint, marginTop: 4 }}>{t('ask_not_running')}</div>
          )}
        </div>

        {/* IOC peer sync / Sync IOC entre pairs */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div style={label}>{t('gs_title')}</div>
              <div style={hint}>{t('gs_hint')}</div>
            </div>
            <button
              onClick={() => {
                const v = !settings?.gossip_enabled
                setSettings(s => ({ ...s, gossip_enabled: v }))
                save('gossip_enabled', v)
              }}
              role="switch" aria-checked={!!settings?.gossip_enabled}
              style={{
                width: 36, height: 20, borderRadius: 10, border: 'none',
                background: settings?.gossip_enabled ? '#3b82f6' : 'var(--bg)',
                outline: '1px solid var(--border)', cursor: 'pointer',
                position: 'relative', flexShrink: 0,
              }}>
              <div style={{
                width: 14, height: 14, borderRadius: '50%', background: 'var(--text)',
                position: 'absolute', top: 3, left: settings?.gossip_enabled ? 19 : 3,
                transition: 'left 0.15s',
              }} />
            </button>
          </div>
          <form onSubmit={e => {
            e.preventDefault()
            const peers = e.target.elements.gpeers.value
              .split(/[\s,]+/).map(s => s.trim()).filter(Boolean).slice(0, 32)
            setSettings(s => ({ ...s, gossip_peers: peers }))
            save('gossip_peers', peers)
          }} style={{ display: 'flex', gap: 6, marginTop: 8 }}>
            <input
              name="gpeers"
              defaultValue={(settings?.gossip_peers || []).join(', ')}
              placeholder={t('gs_peers_ph')}
              aria-label={t('gs_title')}
              style={{ flex: 1, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '6px 10px', fontSize: 11, outline: 'none' }}
            />
            <button type="submit" style={{
              background: 'var(--bg)', border: '1px solid var(--border)',
              borderRadius: 6, color: 'var(--text-dim)', padding: '6px 12px',
              fontSize: 10, cursor: 'pointer',
            }}>{t('save')}</button>
          </form>
          <div style={{ ...hint, marginTop: 4 }}>{t('gs_privacy')}</div>
        </div>

        {/* Volume kill-switch / Kill-switch de volume */}
        <div style={{ ...row, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <div style={label}>{t('ks_title')}</div>
            <div style={hint}>{t('ks_hint')}</div>
          </div>
          <button
            onClick={() => {
              const v = !settings?.kill_switch_enabled
              setSettings(s => ({ ...s, kill_switch_enabled: v }))
              save('kill_switch_enabled', v)
            }}
            role="switch" aria-checked={!!settings?.kill_switch_enabled}
            style={{
              width: 36, height: 20, borderRadius: 10, border: 'none',
              background: settings?.kill_switch_enabled ? '#3b82f6' : 'var(--bg)',
              outline: '1px solid var(--border)', cursor: 'pointer',
              position: 'relative', flexShrink: 0,
            }}>
            <div style={{
              width: 14, height: 14, borderRadius: '50%', background: 'var(--text)',
              position: 'absolute', top: 3, left: settings?.kill_switch_enabled ? 19 : 3,
              transition: 'left 0.15s',
            }} />
          </button>
        </div>

        {/* Integrity watch / Veille d'intégrité */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div style={label}>{t('iw_title')}</div>
              <div style={hint}>{t('iw_hint')}</div>
            </div>
            <button
              onClick={() => {
                const v = settings?.integrity_watch === false
                setSettings(s => ({ ...s, integrity_watch: v }))
                save('integrity_watch', v)
              }}
              role="switch" aria-checked={settings?.integrity_watch !== false}
              style={{
                width: 36, height: 20, borderRadius: 10, border: 'none',
                background: settings?.integrity_watch !== false ? '#3b82f6' : 'var(--bg)',
                outline: '1px solid var(--border)', cursor: 'pointer',
                position: 'relative', flexShrink: 0,
              }}>
              <div style={{
                width: 14, height: 14, borderRadius: '50%', background: 'var(--text)',
                position: 'absolute', top: 3, left: settings?.integrity_watch !== false ? 19 : 3,
                transition: 'left 0.15s',
              }} />
            </button>
          </div>
          <div style={{ ...hint, marginTop: 4 }}>{t('iw_privacy')}</div>
        </div>

        {/* eBPF probe / Sonde eBPF */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div style={label}>{t('ebpf_title')}</div>
              <div style={hint}>{t('ebpf_hint')}</div>
            </div>
            <button
              onClick={() => {
                const v = settings?.ebpf_probe === false
                setSettings(s => ({ ...s, ebpf_probe: v }))
                save('ebpf_probe', v)
              }}
              role="switch" aria-checked={settings?.ebpf_probe !== false}
              style={{
                width: 36, height: 20, borderRadius: 10, border: 'none',
                background: settings?.ebpf_probe !== false ? '#3b82f6' : 'var(--bg)',
                outline: '1px solid var(--border)', cursor: 'pointer',
                position: 'relative', flexShrink: 0,
              }}>
              <div style={{
                width: 14, height: 14, borderRadius: '50%', background: 'var(--text)',
                position: 'absolute', top: 3, left: settings?.ebpf_probe !== false ? 19 : 3,
                transition: 'left 0.15s',
              }} />
            </button>
          </div>
          <div style={{ ...hint, marginTop: 4 }}>{t('ebpf_privacy')}</div>
        </div>

        {/* Local SLM (Ollama) / SLM local (Ollama) */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div style={label}>{t('slm_title')}</div>
              <div style={hint}>{t('slm_hint')}</div>
            </div>
            <button
              onClick={() => {
                const v = !settings?.slm_enabled
                setSettings(s => ({ ...s, slm_enabled: v }))
                save('slm_enabled', v)
              }}
              role="switch" aria-checked={!!settings?.slm_enabled}
              style={{
                width: 36, height: 20, borderRadius: 10, border: 'none',
                background: settings?.slm_enabled ? '#3b82f6' : 'var(--bg)',
                outline: '1px solid var(--border)', cursor: 'pointer',
                position: 'relative', flexShrink: 0,
              }}>
              <div style={{
                width: 14, height: 14, borderRadius: '50%', background: 'var(--text)',
                position: 'absolute', top: 3, left: settings?.slm_enabled ? 19 : 3,
                transition: 'left 0.15s',
              }} />
            </button>
          </div>
          {settings?.slm_enabled && (
            <>
              {/* EN: Backend choice — `ollama` reaches a loopback server;
                      `embedded` loads a user-provided GGUF via
                      llama-cpp-python (zero network at all).
                  FR: Choix du backend — `ollama` joint un serveur
                      loopback ; `embedded` charge un GGUF fourni par
                      l'utilisateur via llama-cpp-python (zéro réseau). */}
              <div style={{ display: 'flex', gap: 6, marginTop: 8 }}>
                {['ollama', 'embedded'].map(m => (
                  <button key={m} onClick={() => {
                    setSettings(s => ({ ...s, slm_mode: m }))
                    save('slm_mode', m)
                  }} style={{
                    flex: 1, background: (settings?.slm_mode ?? 'ollama') === m ? '#3b82f6' : 'var(--bg)',
                    border: '1px solid var(--border)', borderRadius: 6,
                    color: (settings?.slm_mode ?? 'ollama') === m ? '#fff' : 'var(--text-dim)',
                    padding: '5px 0', fontSize: 10, cursor: 'pointer', fontWeight: 600,
                  }}>{m === 'ollama' ? t('slm_mode_ollama') : t('slm_mode_embedded')}</button>
                ))}
              </div>
              {(settings?.slm_mode ?? 'ollama') === 'embedded' ? (
                <form onSubmit={e => {
                  e.preventDefault()
                  save('slm_model_path', e.target.elements.slmp.value.trim())
                }} style={{ display: 'flex', gap: 6, marginTop: 6 }}>
                  <input
                    name="slmp"
                    defaultValue={settings?.slm_model_path ?? ''}
                    placeholder={t('slm_path_ph')}
                    aria-label={t('slm_model_path')}
                    style={{ flex: 1, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '6px 10px', fontSize: 11, outline: 'none' }}
                  />
                  <button type="submit" style={{
                    background: 'var(--bg)', border: '1px solid var(--border)',
                    borderRadius: 6, color: 'var(--text-dim)', padding: '6px 12px',
                    fontSize: 10, cursor: 'pointer',
                  }}>{t('save')}</button>
                </form>
              ) : (
                <form onSubmit={e => {
                  e.preventDefault()
                  save('slm_endpoint', e.target.elements.slme.value.trim())
                  save('slm_model', e.target.elements.slmm.value.trim())
                }} style={{ display: 'flex', gap: 6, marginTop: 6 }}>
                  <input
                    name="slme"
                    defaultValue={settings?.slm_endpoint ?? ''}
                    placeholder="http://127.0.0.1:11434"
                    aria-label={t('slm_endpoint')}
                    style={{ flex: 2, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '6px 10px', fontSize: 11, outline: 'none' }}
                  />
                  <input
                    name="slmm"
                    defaultValue={settings?.slm_model ?? ''}
                    placeholder="llama3.2"
                    aria-label={t('slm_model')}
                    style={{ flex: 1, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '6px 10px', fontSize: 11, outline: 'none' }}
                  />
                  <button type="submit" style={{
                    background: 'var(--bg)', border: '1px solid var(--border)',
                    borderRadius: 6, color: 'var(--text-dim)', padding: '6px 12px',
                    fontSize: 10, cursor: 'pointer',
                  }}>{t('save')}</button>
                </form>
              )}
            </>
          )}
          <div style={{ ...hint, marginTop: 4 }}>{t('slm_privacy')}</div>
        </div>

        {/* Remote pairing / Pairing distant */}
        <div style={{ ...row, display: 'block' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div style={label}>{t('pair_title')}</div>
              <div style={hint}>{t('pair_hint')}</div>
            </div>
            <button
              onClick={() => setPairingOn(!(pairing?.persisted_bind))}
              role="switch" aria-checked={!!pairing?.persisted_bind}
              style={{
                width: 36, height: 20, borderRadius: 10, border: 'none',
                background: pairing?.persisted_bind ? '#3b82f6' : 'var(--bg)',
                outline: '1px solid var(--border)', cursor: 'pointer',
                position: 'relative', flexShrink: 0,
              }}>
              <div style={{
                width: 14, height: 14, borderRadius: '50%', background: 'var(--text)',
                position: 'absolute', top: 3, left: pairing?.persisted_bind ? 19 : 3,
                transition: 'left 0.15s',
              }} />
            </button>
          </div>
          {pairing?.persisted_bind && (
            <div style={{ ...hint, marginTop: 6 }}>
              {t('pair_lan_ips', (pairing.lan_ips || []).join(', ') || '—')}
              {' · '}{t('pair_port', pairing.port)}
              {pairing.restart_required && (
                <div style={{ color: '#f59e0b', marginTop: 3 }}>{t('pair_restart')}</div>
              )}
            </div>
          )}
          <div style={{ ...hint, marginTop: 4 }}>{t('pair_privacy')}</div>
        </div>

        {/* Sandbox detonation / Détonation en sandbox */}
        <div style={{ ...row, display: 'block' }}>
          <div style={label}>{t('sb_title')}</div>
          <div style={hint}>{t('sb_hint')}</div>
          <form onSubmit={detonate} style={{ display: 'flex', gap: 6, marginTop: 8 }}>
            <input value={sbPath} onChange={e => setSbPath(e.target.value)}
              placeholder={t('sb_path_ph')} aria-label={t('sb_path')}
              style={{ flex: 1, background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, color: 'var(--text)', padding: '6px 10px', fontSize: 11, outline: 'none' }} />
            <button type="submit" disabled={!sbPath.trim() || sbResult?.running} style={{
              background: sbPath.trim() ? '#3b82f6' : 'var(--bg)', border: 'none',
              borderRadius: 6, color: sbPath.trim() ? '#fff' : 'var(--text-faint)',
              padding: '6px 12px', fontSize: 10, cursor: 'pointer', fontWeight: 600,
            }}>{sbResult?.running ? '…' : t('sb_run')}</button>
          </form>
          {sbResult && !sbResult.running && (
            <div style={{ ...hint, marginTop: 4, color: sbResult.ok ? '#4ade80' : '#f59e0b' }}>
              {sbResult.ok
                ? t('sb_done', sbResult.exit_code ?? '?')
                : (sbResult.error || t('sb_failed'))}
              {sbResult.stderr && (
                <div style={{ fontFamily: 'monospace', marginTop: 2, color: 'var(--text-muted)' }}>
                  {String(sbResult.stderr).slice(0, 200)}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Updates (Electron only) / Mises à jour (Electron seul) */}
        {window.wiretap?.getUpdateStatus && (
          <div style={{ ...row, display: 'block' }}>
            <div style={label}>{t('update_title')}</div>
            <div style={hint}>
              {updStatus?.state === 'checking'   && t('update_checking')}
              {updStatus?.state === 'available'  && t('update_available', updStatus.version)}
              {updStatus?.state === 'downloading' && t('update_downloading', updStatus.percent ?? 0)}
              {updStatus?.state === 'downloaded' && t('update_ready', updStatus.version)}
              {updStatus?.state === 'none'       && t('update_none')}
              {updStatus?.state === 'error'      && t('update_error')}
              {(!updStatus || updStatus.state === 'idle' || updStatus.state === 'dev') && t('update_idle')}
            </div>
            <div style={{ display: 'flex', gap: 6, marginTop: 8, alignItems: 'center' }}>
              {updStatus?.state === 'downloaded' ? (
                <button onClick={() => window.wiretap.installUpdate()} style={{
                  background: '#3b82f6', border: 'none', borderRadius: 6,
                  color: '#fff', padding: '6px 12px', fontSize: 11,
                  cursor: 'pointer', fontWeight: 600,
                }}>{t('update_restart')}</button>
              ) : (
                <button onClick={() => window.wiretap.checkUpdates()} style={{
                  background: 'var(--bg)', border: '1px solid var(--border)',
                  borderRadius: 6, color: 'var(--text-dim)',
                  padding: '6px 12px', fontSize: 11, cursor: 'pointer',
                }}>{t('update_check_btn')}</button>
              )}
              <label style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 10, color: 'var(--text-muted)', cursor: 'pointer' }}>
                <input type="checkbox" checked={updCheck}
                  onChange={async e => setUpdCheck(await window.wiretap.setUpdateCheck(e.target.checked))} />
                {t('update_auto')}
              </label>
            </div>
            <div style={{ ...hint, marginTop: 4 }}>{t('update_privacy')}</div>
          </div>
        )}

        {/* GeoIP / GeoIP */}
        <div style={{ ...row, display: 'block' }}>
          <div style={label}>{t('geo_title')}</div>
          <div style={hint}>
            {geoStatus?.databases?.length
              ? t('geo_present', geoStatus.databases.join(', '))
              : t('geo_none')}
          </div>
          <button onClick={downloadGeo} style={{
            marginTop: 8, display: 'flex', alignItems: 'center', gap: 6,
            background: 'var(--bg)', border: '1px solid #3b82f6', borderRadius: 6,
            color: 'var(--blue-text)', padding: '6px 12px', fontSize: 11, cursor: 'pointer',
          }}>
            <Download size={11} /> {t('geo_download_btn')}
          </button>
          <div style={{ ...hint, marginTop: 4 }}>{t('geo_consent')}</div>
          {geoMsg && <div style={{ fontSize: 10, color: 'var(--blue-text)', marginTop: 4 }}>{geoMsg}</div>}
        </div>

        {/* Diagnostics / Diagnostic */}
        <div style={row}>
          <div>
            <div style={label}>{t('diag_title')}</div>
            <div style={hint}>{t('diag_hint')}</div>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            {window.wiretap?.openLogs && (
              <button onClick={openLogs} aria-label={t('diag_open_logs')} style={{
                background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6,
                color: 'var(--text-dim)', padding: '5px 10px', fontSize: 11, cursor: 'pointer',
                display: 'flex', alignItems: 'center', gap: 4,
              }}>
                <FolderOpen size={11} /> {t('diag_open_logs')}
              </button>
            )}
            <button onClick={exportDiagnostics} style={{
              background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6,
              color: 'var(--text-dim)', padding: '5px 10px', fontSize: 11, cursor: 'pointer',
            }}>
              {t('diag_export')}
            </button>
          </div>
        </div>

        <div style={{ fontSize: 10, color: 'var(--text-faint)', marginTop: 12, display: 'flex', alignItems: 'center', gap: 4 }}>
          <ShieldCheck size={11} /> {t('settings_note')}
        </div>
      </div>
    </div>
  )
}
