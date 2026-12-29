import { useCallback, useEffect, useMemo, useState } from 'react'
import { LayerBars, LayerTrack, TrendLines, layerNames, type LayerBreakdown, type TrendPoint } from './charts'
import { ms, pct, plural, statusText, typeName } from './format'
import { statusClass } from './ScenarioSteps'

type Bucket = { at:string; passed:number; failed:number }
type OverviewTarget = { id:string; name:string; type:string; base_url:string; latest_status:string; last_checked_at?:string|null; unmonitored_since?:string|null; runs:number; uptime_percent:number; average_latency_ms:number; slo:{target_uptime_percent:number;window_hours:number;state:string}|null; buckets:Bucket[] }
type OverviewData = { generated_at:string; window_hours:number; totals:{targets:number;passing:number;failing:number;unmonitored:number;no_data:number;runs:number;failed_runs:number;uptime_percent:number;average_latency_ms:number;slo_breached:number;slo_at_risk:number}; targets:OverviewTarget[] }
type OverviewIncident = { id:string; target_id:string; target_name:string; failed_layer:number; status:string; owner?:string; failure_count?:number; created_at:string; last_seen_at?:string }

export const REFRESH_MS = 60_000
const statusRank: Record<string,number> = { fail:0, unmonitored:1, unknown:2, pass:3 }
// The last status may no longer be true once results have stopped.
const shownStatus = (t:OverviewTarget) => t.unmonitored_since ? 'unmonitored' : t.latest_status

function host(url:string) { try { return new URL(url).host } catch { return url } }
function ago(value?:string|null, now=Date.now()) {
  if (!value) return 'never'
  const s = Math.max(0, Math.round((now - new Date(value).getTime()) / 1000))
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s/60)}m ago`
  if (s < 86400) return `${Math.floor(s/3600)}h ago`
  return `${Math.floor(s/86400)}d ago`
}
function bucketClass(b:Bucket) { return b.failed && b.passed ? 'mixed' : b.failed ? 'fail' : b.passed ? 'pass' : 'none' }

export default function Overview({scenarioLabels,fetchJSON,incidents,onOpenTarget,onOpenIncidents,onStatuses}:{scenarioLabels:Record<string,string>;fetchJSON:(path:string)=>Promise<any>;incidents:OverviewIncident[];onOpenTarget:(id:string)=>void;onOpenIncidents:()=>void;onStatuses?:(statuses:Record<string,string>)=>void}) {
  const [data,setData] = useState<OverviewData|null>(null), [trends,setTrends] = useState<TrendPoint[]>([]), [layers,setLayers] = useState<LayerBreakdown[]>([])
  const [error,setError] = useState(''), [loading,setLoading] = useState(false), [now,setNow] = useState(Date.now())

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [overview,trend,layerData] = await Promise.all([fetchJSON('/overview'), fetchJSON('/analytics/trends?hours=24'), fetchJSON('/analytics/layers?hours=24')])
      setData(overview); setTrends(trend.points ?? []); setLayers(layerData.layers ?? []); setError('')
      onStatuses?.(Object.fromEntries((overview.targets as OverviewTarget[]).filter(t=>t.latest_status!=='unknown').map(t=>[t.id,t.latest_status])))
    } catch (e) { setError((e as Error).message) } finally { setLoading(false) }
  }, [fetchJSON, onStatuses])

  useEffect(() => { load(); const id = window.setInterval(load, REFRESH_MS); return () => window.clearInterval(id) }, [load])
  useEffect(() => { const id = window.setInterval(() => setNow(Date.now()), 5_000); return () => window.clearInterval(id) }, [])

  const active = useMemo(() => incidents.filter(i => i.status !== 'resolved'), [incidents])
  const openCount = active.filter(i => i.status === 'open').length
  const sorted = useMemo(() => [...(data?.targets ?? [])].sort((a,b) => (statusRank[shownStatus(a)] ?? 2) - (statusRank[shownStatus(b)] ?? 2) || a.uptime_percent - b.uptime_percent || a.name.localeCompare(b.name)), [data])

  if (!data) return <section className="overview">{error ? <div className="ov-banner fail"><span className="status-dot"/><div><h2>Could not load the overview</h2><p>{error}</p></div><button className="secondary compact" onClick={load}>Retry</button></div> : <p className="muted">Loading…</p>}</section>

  const t = data.totals
  const tone = t.failing > 0 || openCount > 0 ? 'fail' : t.unmonitored > 0 ? 'warn' : t.targets === 0 || t.passing === 0 ? 'unknown' : t.slo_breached > 0 || t.slo_at_risk > 0 || active.length > 0 ? 'warn' : 'pass'
  const headline = t.targets === 0 ? 'No targets yet'
    : t.failing > 0 ? `${t.failing} of ${plural(t.targets,'target')} failing`
    : t.unmonitored > 0 ? `${plural(t.unmonitored,'target')} not being monitored`
    : t.passing === 0 ? 'Waiting for the first results'
    : t.passing === 1 ? 'The one checked target is passing' : `All ${t.passing} checked targets are passing`
  const subline = [t.unmonitored ? (t.failing ? `${t.unmonitored} not being monitored` : 'The agent has stopped sending results') : '', openCount ? plural(openCount,'open incident') : '', active.length - openCount ? `${active.length - openCount} acknowledged` : '', t.no_data && t.targets ? `${t.no_data} without a recent result` : ''].filter(Boolean).join(' · ') || 'No active incidents'

  return <section className="overview">
    <div className={`ov-banner ${tone}`} role="status">
      <span className="status-dot"/>
      <div><h2>{headline}</h2><p>{subline}</p></div>
      <small>{error ? `Refresh failed: ${error}` : `Updated ${ago(data.generated_at, now)}`}</small>
      <button className="secondary compact" onClick={load} disabled={loading}>{loading ? 'Refreshing…' : 'Refresh'}</button>
    </div>

    <div className="stats">
      <article><small>Uptime, last 24 hours</small><strong className={t.runs && t.uptime_percent < 95 ? 'bad' : ''}>{t.runs ? pct(t.uptime_percent) : '–'}</strong><span>{t.failed_runs} of {plural(t.runs,'run')} failed</span></article>
      <article><small>Average latency</small><strong>{t.runs ? ms(t.average_latency_ms) : '–'}</strong><span>Per run, all layers</span></article>
      <article><small>Active incidents</small><strong className={openCount?'bad':''}>{active.length}</strong><span>{openCount} open, {active.length-openCount} acknowledged</span></article>
      <article><small>Objectives at risk</small><strong className={t.slo_breached?'bad':t.slo_at_risk?'warn':''}>{t.slo_breached + t.slo_at_risk}</strong><span>{t.slo_breached} breached, {t.slo_at_risk} at risk</span></article>
    </div>

    <section className="panel">
      <div className="section-heading"><h2>Targets</h2><div className="legend"><span><i className="pass"/>Passed</span><span><i className="mixed"/>Some failed</span><span><i className="fail"/>Failed</span><span><i/>No runs</span></div></div>
      {sorted.length === 0 ? <p className="muted">Add one on the Targets page to start monitoring.</p> : <div className="target-table">
        {sorted.map(target => <button key={target.id} className="target-row" onClick={() => onOpenTarget(target.id)}>
          <span className={`status-dot ${statusClass(shownStatus(target))}`} role="img" aria-label={statusText(shownStatus(target))}/>
          <span className="target-name"><strong>{target.name}</strong><small>{scenarioLabels[target.id] ?? (host(target.base_url) || typeName(target.type))}</small></span>
          <span className="strip" role="img" aria-label={`Last 24 hours: ${target.buckets.filter(b=>b.failed).length} hours with failures`}>{target.buckets.map(b => <i key={b.at} className={bucketClass(b)} title={`${new Date(b.at).toLocaleString([], {month:'short',day:'numeric',hour:'numeric'})}: ${b.passed} passed, ${b.failed} failed`}/>)}</span>
          <span className="figure">{target.runs ? pct(target.uptime_percent) : '–'}<small>uptime</small></span>
          <span className="figure">{target.runs ? ms(target.average_latency_ms) : '–'}<small>average</small></span>
          <span className="figure">{ago(target.last_checked_at, now)}<small className={target.slo?.state==='breached'?'bad':target.slo?.state==='at_risk'?'warn':''}>{target.slo && target.slo.state !== 'no_data' ? `SLO ${target.slo.state.replace('_',' ')}` : 'last run'}</small></span>
        </button>)}
      </div>}
    </section>

    <div className="split">
      <section className="panel"><div className="section-heading"><h2>Uptime and latency</h2><small>Last 24 hours, all targets</small></div><TrendLines data={trends} hours={24}/></section>
      <section className="panel"><div className="section-heading"><h2>Where failures happen</h2><small>Last 24 hours</small></div><LayerBars layers={layers}/></section>
    </div>

    <section className="panel">
      <div className="section-heading"><h2>Active incidents</h2>{active.length > 0 && <button className="secondary compact" onClick={onOpenIncidents}>View all incidents</button>}</div>
      {active.length === 0 ? <p className="muted">Nothing needs attention</p> : <div className="list">
        {active.slice(0,5).map(incident => <button className="incident-row" key={incident.id} onClick={() => onOpenTarget(incident.target_id)}>
          <span className={`status incident-state ${incident.status}`}>{statusText(incident.status)}</span>
          <strong>{incident.target_name}</strong>
          <span><LayerTrack failed={incident.failed_layer}/>L{incident.failed_layer} {layerNames[incident.failed_layer]}{incident.failure_count && incident.failure_count > 1 ? `, ${incident.failure_count} times` : ''}</span>
          <small>{incident.owner || 'Nobody on it yet'}</small>
          <small>{ago(incident.last_seen_at || incident.created_at, now)}</small>
        </button>)}
      </div>}
    </section>
  </section>
}
