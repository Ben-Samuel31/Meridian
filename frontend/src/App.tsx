import { type FormEvent, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { LikelyCauses, type Cause } from './LikelyCauses'
import { every, formatDate, ms, pct, plural, statusText, typeName } from './format'
import { LayerBars, LayerTrack, TrendLines, layerNames, type LayerBreakdown, type TrendPoint } from './charts'
import Overview, { REFRESH_MS } from './Overview'
import { CENTRALWATCH, CentralWatchFields, emptyCentralWatch, useCentralWatchLabels, type CentralWatch } from './CentralWatchFields'
import { ScenarioSteps, statusClass, type ScenarioStep } from './ScenarioSteps'

const API = import.meta.env.VITE_API_URL || 'http://localhost:8080'
type Target = { id:string; name:string; base_url:string; type:string; schedule_interval_seconds:number; created_at:string; agent_id?:string; unmonitored_since?:string }
type BaselineChange = { path:string; change:'added'|'removed'|'type_changed'; before?:string; after?:string }
type Diagnostics = { expected_status?:number; actual_status?:number; expected_shape?:Record<string,unknown>; response_preview?:unknown; baseline_captured?:boolean; baseline_changes?:BaselineChange[] }
type Result = { layer:number; status:string; latency_ms:number; error_message?:string; checked_at?:string; diagnostics?:Diagnostics }
type Run = { id:string; target_id:string; overall_status:string; started_at:string; finished_at?:string; results?:Result[]; verdict?:string; steps?:ScenarioStep[]; error_reason?:string }
type Incident = { id:string; target_id:string; run_id:string; target_name:string; failed_layer:number; attributed_to:string; deploy_delta_mins:number; created_at:string; nearest_deploy_id?:string; status:'open'|'acknowledged'|'resolved'; owner?:string; failure_count?:number; first_seen_at?:string; last_seen_at?:string; acknowledged_at?:string; resolved_at?:string; acknowledgement_note?:string; resolution_note?:string; causes?:Cause[] }
type AlertRule = { id:string; target_id:string; name:string; min_failure_count:number; webhook_configured:boolean; webhook_hint:string; email_to?:string; enabled:boolean }
type AnalyticsTarget = { target_id:string; target_name:string; runs:number; passed:number; failed:number; uptime_percent:number; average_latency_ms:number }
type SLO = { target_uptime_percent:number; window_hours:number; actual_uptime_percent?:number; runs?:number; failed_runs?:number; error_budget_allowed?:number; error_budget_remaining?:number; state?:string }
type CurrentUser = { id:string; email:string; role:'admin'|'operator'|'viewer' }
type AuditEvent = { id:string; actor_email:string; action:string; resource_type:string; resource_id?:string; summary:string; created_at:string }
type ManagedUser = { id:string; email:string; role:'admin'|'operator'|'viewer'; created_at:string }
type APIToken = { id:string; name:string; target_id?:string; scopes:string[]; expires_at?:string; revoked_at?:string; last_used_at?:string; created_at:string }
type PrivateAgent = { id:string; name:string; last_seen_at?:string; revoked_at?:string; assigned_targets:number; created_at:string }
type Workflow = { id:string; target_id:string; target_name:string; name:string; steps:{name:string;method:string;path:string;body?:string;expected_status:number;save_as?:string}[] }
type AdminPanel = 'alerts'|'agents'|'tokens'|'users'|'audit'

async function request(path:string, token:string, options:RequestInit={}) {
  const response = await fetch(API + path, { ...options, headers: {'Content-Type':'application/json', ...(token ? {Authorization:`Bearer ${token}`} : {}), ...(options.headers || {})} })
  const data = await response.json().catch(() => ({}))
  if (!response.ok) throw Object.assign(new Error(data.error || `Request failed (${response.status})`), { status: response.status, code: data.code as string | undefined })
  return data
}

const defaultConfig = (type:string) => ({ l1:{timeout_ms:3000}, l2:{auth_type:'none'}, l3:{type,method:'GET',expected_status:200,query:type==='graphql'?'{ __typename }':'',expected_shape:{}}, l4:{assertions:[]} })
const displayLayerStatus = (result:Result) => result.status === 'pass' && result.error_message === 'auth check not configured' ? 'not_configured' : result.status
const runSummary = (run:Run) => {
  if (run.overall_status === 'error') return `Agent couldn't run this${run.error_reason ? `: ${run.error_reason}` : ''}`
  const failed = run.results?.find(result => result.status === 'fail')
  if (failed) return failed.error_message || `${layerNames[failed.layer]} check failed`
  if (run.overall_status === 'running') return 'Check in progress'
  return run.overall_status === 'pass' ? 'All configured checks passed' : 'Probe did not complete'
}

export default function App() {
  const [token,setToken] = useState(localStorage.getItem('meridian_token') || ''), [page,setPage] = useState<'overview'|'targets'|'workflows'|'analytics'|'incidents'|'admin'|'operations'>('overview'), [showMFA,setShowMFA] = useState(false), [mfaEnabled,setMFAEnabled] = useState(false)
  const [adminPanel,setAdminPanel] = useState<AdminPanel | null>(null)
  const [user,setUser] = useState<CurrentUser | null>(null), [audit,setAudit] = useState<AuditEvent[]>([]), [showAudit,setShowAudit] = useState(false), [users,setUsers] = useState<ManagedUser[]>([]), [showUsers,setShowUsers] = useState(false), [apiTokens,setAPITokens] = useState<APIToken[]>([]), [showTokens,setShowTokens] = useState(false), [agents,setAgents] = useState<PrivateAgent[]>([]), [showAgents,setShowAgents] = useState(false), [workflows,setWorkflows] = useState<Workflow[]>([]), [showWorkflows,setShowWorkflows] = useState(false)
  const [email,setEmail] = useState(''), [password,setPassword] = useState(''), [mfaChallenge,setMFAChallenge] = useState(''), [mfaCode,setMFACode] = useState('')
  const [error,setError] = useState(''), [notice,setNotice] = useState(''), [busy,setBusy] = useState('')
  const [targets,setTargets] = useState<Target[]>([]), [selected,setSelected] = useState<Target | null>(null), [runs,setRuns] = useState<Run[]>([]), [activeRun,setActiveRun] = useState<Run | null>(null), [incidents,setIncidents] = useState<Incident[]>([]), [alertRules,setAlertRules] = useState<AlertRule[]>([]), [showAlertRules,setShowAlertRules] = useState(false), [showAnalytics,setShowAnalytics] = useState(false), [analytics,setAnalytics] = useState<AnalyticsTarget[]>([]), [trends,setTrends] = useState<TrendPoint[]>([]), [layers,setLayers] = useState<LayerBreakdown[]>([]), [analyticsHours,setAnalyticsHours] = useState(24), [showAllRuns,setShowAllRuns] = useState(false)
  const [targetStatuses,setTargetStatuses] = useState<Record<string,string>>({}), [showAllTargets,setShowAllTargets] = useState(false), [selectedTargetIDs,setSelectedTargetIDs] = useState<string[]>([])
  const [name,setName] = useState(''), [baseUrl,setBaseUrl] = useState(''), [type,setType] = useState('rest')
  const [newScenario,setNewScenario] = useState<CentralWatch>(emptyCentralWatch), [scenario,setScenario] = useState<CentralWatch>(emptyCentralWatch)
  const [configText,setConfigText] = useState(JSON.stringify(defaultConfig('rest'), null, 2)), [interval,setInterval] = useState('0'), [slo,setSLO] = useState<SLO | null | undefined>(null), [sloTarget,setSLOTarget] = useState('99.9'), [sloWindow,setSLOWindow] = useState('720')
  const load = async () => {
    if (!token) return
    try {
      const [loadedTargets,loadedIncidents,loadedRules,currentUser] = await Promise.all([request('/targets',token), request('/incidents',token), request('/alert-rules',token), request('/auth/me',token)])
      setTargets(loadedTargets); setSelected(current => current && (loadedTargets.find((t:Target) => t.id===current.id) ?? current)); setIncidents(loadedIncidents); setAlertRules(loadedRules); setUser(currentUser)
    } catch(e) { setError((e as Error).message) }
  }
  useEffect(() => { load() }, [token])
  useEffect(() => { const params=new URLSearchParams(window.location.search),ssoToken=params.get('sso_token');if(ssoToken){localStorage.setItem('meridian_token',ssoToken);setToken(ssoToken);window.history.replaceState({},'',window.location.pathname)}if(params.get('sso_error'))setError('Single sign-on could not complete. Contact your Meridian administrator if access should be enabled.') }, [])
  useEffect(() => { setNotice(''); if (page!=='workflows') setShowWorkflows(false); if (page!=='analytics') setShowAnalytics(false) }, [page])
  useEffect(() => {
    const onKey = (e:KeyboardEvent) => { if (e.key==='Escape') { setShowMFA(false); setShowAllTargets(false); setShowAllRuns(false) } }
    window.addEventListener('keydown', onKey); return () => window.removeEventListener('keydown', onKey)
  }, [])
  const login = async (e:FormEvent) => { e.preventDefault(); setError(''); setBusy('login'); try { const data=await request('/auth/login','',{method:'POST',body:JSON.stringify({email,password})}); if(data.mfa_required){setMFAChallenge(data.challenge);return}; localStorage.setItem('meridian_token',data.token); setUser(data.user); setToken(data.token) } catch(e) { setError((e as Error).message) } finally { setBusy('') } }
  const verifyMFA = async (e:FormEvent) => { e.preventDefault(); setError(''); setBusy('mfa'); try { const data=await request('/auth/mfa/verify','',{method:'POST',body:JSON.stringify({challenge:mfaChallenge,code:mfaCode})}); localStorage.setItem('meridian_token',data.token); setUser(data.user); setToken(data.token); setMFAChallenge(''); setMFACode('') } catch(e) { setError((e as Error).message) } finally { setBusy('') } }
  const signOut = async () => { try { await request('/auth/logout',token,{method:'POST'}) } catch { /* Clear the local credential even when the session already expired. */ } finally { localStorage.removeItem('meridian_token'); setUser(null); setToken('') } }
  const canAdmin = user?.role==='admin', canOperate = canAdmin || user?.role==='operator'
  const [toast,setToast] = useState<{tone:'warning';title:string;message:string}|null>(null)
  useEffect(() => { if (!toast) return; const id = window.setTimeout(() => setToast(null), 6000); return () => window.clearTimeout(id) }, [toast])
  const fetchJSON = useCallback((path:string) => request(path,token), [token])
  const [scenarioLabels,setScenarioLabel] = useCentralWatchLabels(targets, fetchJSON)
  const whereOf = (target:Target) => target.type===CENTRALWATCH ? scenarioLabels[target.id] ?? '' : safeHost(target.base_url)
  const loadIncidents = useCallback(async () => {
    if (!token) return
    try { setIncidents(await request('/incidents',token)) } catch(e) { setError((e as Error).message) }
  }, [token])
  // The overview refreshes itself and shows incidents too, so both stay in step.
  const overviewLoaded = useCallback((statuses:Record<string,string>) => { setTargetStatuses(previous => ({...previous,...statuses})); loadIncidents(); request('/targets',token).then(setTargets, () => {}) }, [loadIncidents,token])
  useEffect(() => { if (page!=='incidents') return; loadIncidents(); const id = window.setInterval(loadIncidents, REFRESH_MS); return () => window.clearInterval(id) }, [page,loadIncidents])
  const resetAdminPanels = () => { setShowAlertRules(false); setShowAgents(false); setShowTokens(false); setShowUsers(false); setShowAudit(false) }
  const openAdminPanel = async (panel:AdminPanel) => {
    resetAdminPanels()
    try {
      if (panel==='agents') setAgents(await request('/agents',token))
      if (panel==='tokens') setAPITokens(await request('/api-tokens',token))
      if (panel==='users') setUsers(await request('/users',token))
      if (panel==='audit') setAudit(await request('/audit-events',token))
      setAdminPanel(panel)
      if (panel==='alerts') setShowAlertRules(true)
      if (panel==='agents') setShowAgents(true)
      if (panel==='tokens') setShowTokens(true)
      if (panel==='users') setShowUsers(true)
      if (panel==='audit') setShowAudit(true)
    } catch (e) { setError(`Administration: ${(e as Error).message}`) }
  }
  // Replies for a target that is no longer selected must not reach its forms.
  const selectedID = useRef('')
  // Everything the detail panel holds is reset here. An undefined SLO means this
  // target's objective is not known yet, so it cannot be saved over.
  const choose = (target:Target) => {
    selectedID.current = target.id; setSelected(target); setRuns([]); setActiveRun(null); setScenario(emptyCentralWatch); setConfigText('')
    setInterval(String(target.schedule_interval_seconds || 0)); setSLO(undefined); setSLOTarget('99.9'); setSLOWindow('720')
  }
  const selectTarget = async (target:Target) => {
    const stale = () => selectedID.current !== target.id
    setError(''); choose(target); setBusy(`target-${target.id}`)
    try {
      const [detail,loadedRuns] = await Promise.all([request(`/targets/${target.id}`,token), request(`/targets/${target.id}/runs`,token)])
      if (detail.config?.centralwatch) setScenarioLabel(target.id, detail.config.centralwatch)
      if (stale()) return
      setSelected(detail.target); setTargets(previous => previous.map(t => t.id===target.id ? detail.target : t))
      setRuns(loadedRuns); setScenario(detail.config?.centralwatch || emptyCentralWatch); setConfigText(JSON.stringify(detail.config || defaultConfig(target.type),null,2)); setInterval(String(detail.target.schedule_interval_seconds || 0))
      const finished = loadedRuns.find((run:Run) => run.overall_status !== 'running')
      if (finished) setTargetStatuses(previous => ({...previous,[target.id]:finished.overall_status}))
      try { const value=await request(`/targets/${target.id}/slo`,token); if (stale()) return; setSLO(value); setSLOTarget(String(value.target_uptime_percent)); setSLOWindow(String(value.window_hours)) } catch(e) { if (stale()) return; if ((e as Error & {status?:number}).status===404) setSLO(null); else setError(`SLO: ${(e as Error).message}`) }
    } catch(e) { if (!stale()) setError((e as Error).message) } finally { if (!stale()) setBusy('') }
  }
  const create = async (e:FormEvent) => {
    e.preventDefault(); setError('')
    const trimmedName = name.trim(), existing = targets.find(t => t.name.trim().toLowerCase() === trimmedName.toLowerCase())
    if (existing) { setToast({tone:'warning',title:'Duplicate target name',message:`A target named "${existing.name}" already exists. Choose a different name.`}); return }
    setBusy('create')
    try {
      const agentOnly=type===CENTRALWATCH
      const target=await request('/targets',token,{method:'POST',body:JSON.stringify(agentOnly?{name:trimmedName,type,centralwatch:newScenario}:{name:trimmedName,base_url:baseUrl,type})})
      const config=defaultConfig(type)
      // The server saves a CentralWatch scenario together with its target.
      if (!agentOnly) await request(`/targets/${target.id}/config`,token,{method:'PUT',body:JSON.stringify(config)})
      setTargets(previous => [target,...previous]); setName(''); setBaseUrl(''); choose(target); setSLO(null); setConfigText(JSON.stringify(config,null,2)); if (agentOnly) { setScenario(newScenario); setNewScenario(emptyCentralWatch) } setNotice(agentOnly?`${target.name} was added. Assign a CentralWatch agent and set an interval.`:`${target.name} was added. Configure it, then run a probe.`)
    } catch(e) { const err = e as Error & {status?:number}; if (err.status === 409) setToast({tone:'warning',title:'Duplicate target name',message:err.message}); else setError(err.message) } finally { setBusy('') }
  }
  const showRun = async (run:Run) => {
    const stale = () => selectedID.current !== run.target_id
    if (stale()) return
    setError(''); setActiveRun(run); setBusy(`run-${run.id}`)
    try { const full=await request(`/runs/${run.id}`,token); if (!stale()) setActiveRun(full) } catch(e) { if (!stale()) setError((e as Error).message) } finally { if (!stale()) setBusy('') }
  }
  const probe = async () => {
    if(!selected) return
    const stale = () => selectedID.current !== selected.id
    setError(''); setBusy('probe')
    try {
      const run=await request(`/targets/${selected.id}/probe`,token,{method:'POST'})
      setTargetStatuses(previous => ({...previous,[selected.id]:run.overall_status}))
      if (!stale()) { setRuns(previous => [run,...previous]); setActiveRun(run); setNotice(run.overall_status === 'pass' ? 'Probe passed all configured checks.' : 'Probe finished with a failure. Review the layer details below.') }
      await load()
    } catch(e) { if (!stale()) setError((e as Error).message) } finally { if (!stale()) setBusy('') }
  }
  const saveConfig = async () => {
    if(!selected) return
    let config: unknown
    try { config = selected.type===CENTRALWATCH ? {centralwatch:scenario} : JSON.parse(configText) } catch { setError('Configuration: invalid JSON. Check commas, quotes, and braces.'); return }
    setError(''); setBusy('config')
    try { const saved=await request(`/targets/${selected.id}/config`,token,{method:'PUT',body:JSON.stringify(config)}); if(saved.centralwatch){if(selectedID.current===selected.id)setScenario(saved.centralwatch);setScenarioLabel(selected.id,saved.centralwatch)} setNotice('Probe configuration saved.') } catch(e) { setError(`Configuration: ${(e as Error).message}`) } finally { setBusy('') }
  }
  const saveSchedule = async () => {
    if(!selected) return
    setError(''); setBusy('schedule')
    try { const updated=await request(`/targets/${selected.id}/schedule`,token,{method:'PUT',body:JSON.stringify({interval_seconds:Number(interval)})}); setTargets(previous=>previous.map(target=>target.id===updated.id?updated:target)); if(selectedID.current===updated.id){setSelected(updated); setInterval(String(updated.schedule_interval_seconds))} setNotice(!updated.schedule_interval_seconds ? 'Recurring probes disabled.' : updated.type!==CENTRALWATCH ? `Probe scheduled ${every(updated.schedule_interval_seconds).toLowerCase()}.` : `Scenario scheduled ${every(updated.schedule_interval_seconds).toLowerCase()}.${updated.agent_id?'':' An agent is still needed: assign a CentralWatch agent.'}`) } catch(e){setError(`Schedule: ${(e as Error).message}`)} finally { setBusy('') }
  }
  const pauseScheduledProbes = async () => {
    if(!selected || !window.confirm(`Pause scheduled probes for ${selected.name}? ${selected.agent_id?'Its agent can still start a run for up to 10 seconds, and finishes a run in progress.':'Any probe currently started by the scheduler will be stopped.'}`)) return
    setError(''); setBusy('pause')
    try { const updated=await request(`/targets/${selected.id}/pause`,token,{method:'POST'}); setTargets(previous=>previous.map(target=>target.id===updated.id?updated:target)); if(selectedID.current===updated.id){setSelected(updated); setInterval('0')} setNotice(updated.agent_id?'Scheduled runs paused. The agent can still start a run for up to 10 seconds, and finishes a run in progress.':'Scheduled probes paused. Any active scheduled probe was stopped.') } catch(e) { setError(`Pause probes: ${(e as Error).message}`) } finally { setBusy('') }
  }
  const deleteTarget = async () => {
    if(!selected || !window.confirm(`Delete ${selected.name}? This permanently removes its configuration, runs, deployment events, and incidents.`)) return
    setError(''); setBusy('delete')
    try { await request(`/targets/${selected.id}`,token,{method:'DELETE'}); setTargets(previous=>previous.filter(target=>target.id!==selected.id)); setSelected(null); setRuns([]); setActiveRun(null); setNotice(`${selected.name} was deleted.`); await load() } catch(e) { setError(`Delete target: ${(e as Error).message}`) } finally { setBusy('') }
  }
  const openIncident = async (incident:Incident) => {
    const target = targets.find(item => item.id === incident.target_id)
    setPage('targets') // the run is shown with its target
    if (target) await selectTarget(target)
    await showRun({id:incident.run_id,target_id:incident.target_id,overall_status:'fail',started_at:incident.created_at})
    document.querySelector('.investigation')?.scrollIntoView()
  }
  const saveSLO = async () => { if(!selected)return; setBusy('slo');setError('');try{await request(`/targets/${selected.id}/slo`,token,{method:'PUT',body:JSON.stringify({target_uptime_percent:Number(sloTarget),window_hours:Number(sloWindow)})});const value=await request(`/targets/${selected.id}/slo`,token);if(selectedID.current===selected.id)setSLO(value);setNotice('Reliability target saved.')}catch(e){setError(`SLO: ${(e as Error).message}`)}finally{setBusy('')} }
  const updateIncident = async (incident:Incident, action:'acknowledge'|'resolve', payload:{owner?:string;note:string}) => {
    setError(''); setBusy(`incident-${incident.id}`)
    try { await request(`/incidents/${incident.id}/${action}`,token,{method:'POST',body:JSON.stringify(payload)}); setNotice(action==='acknowledge' ? `You are now looking after ${incident.target_name}.` : `${incident.target_name} was marked resolved.`); await load() } catch(e) { setError(`Incident: ${(e as Error).message}`) } finally { setBusy('') }
  }
  const statusOf = (target:Target) => target.unmonitored_since ? 'unmonitored' : targetStatuses[target.id]
  const selectedStatus = selected ? statusOf(selected) : undefined
  const healthCopy = useMemo(() => selectedStatus === 'fail' ? 'Needs attention' : selectedStatus === 'pass' ? 'Healthy on last run' : selectedStatus === 'unmonitored' ? 'Not monitored' : selectedStatus === 'error' ? "Agent couldn't run the last check" : 'No recent result', [selectedStatus])
  if (!token) return <LoginScreen email={email} password={password} busy={busy} error={error} mfaChallenge={mfaChallenge} mfaCode={mfaCode} onEmail={setEmail} onPassword={setPassword} onMFACode={setMFACode} onLogin={login} onVerifyMFA={verifyMFA}/>
  const targetRow = (target:Target, onClick:()=>void) => <button key={target.id} className={selected?.id===target.id?'target selected':'target'} onClick={onClick} disabled={busy===`target-${target.id}`}>
    <span className={`status-dot ${statusClass(statusOf(target))}`}/>
    <strong>{target.name}</strong>
    <span className="target-interval">{target.schedule_interval_seconds ? every(target.schedule_interval_seconds) : target.type===CENTRALWATCH ? 'Not scheduled' : 'Manual'}</span>
    <small title={whereOf(target)}>{whereOf(target) || typeName(target.type)}</small>
  </button>
  return <main className={`page-${page}`}>
    <header><div className="brand"><h1>Meridian</h1>{user&&<span className="user-role" title={user.email}>{user.role}</span>}</div><div className="actions">{canAdmin&&<button className={page==='operations'?'quiet active':'quiet'} onClick={()=>setPage('operations')}>Operations</button>}<button className="quiet" onClick={async()=>{try{setMFAEnabled((await request('/auth/mfa/status',token)).enabled);setShowMFA(true)}catch(e){setError(`Security: ${(e as Error).message}`)}}}>Security</button><button className="quiet" onClick={signOut}>Sign out</button></div></header>
    <nav className="app-nav" aria-label="Primary navigation">{(['overview','targets','workflows','analytics','incidents',...(canAdmin?['admin'] as const:[])] as const).map(item=><button key={item} className={page===item?'active':''} onClick={async()=>{setPage(item);if(item==='admin'&&!adminPanel){setAdminPanel('alerts');setShowAlertRules(true)}if(item==='workflows'){setShowWorkflows(true);setWorkflows(await request('/workflows',token))}if(item==='analytics'){setShowAnalytics(true);setBusy('analytics');try{const [data,trend,layerData]=await Promise.all([request(`/analytics?hours=${analyticsHours}`,token),request(`/analytics/trends?hours=${analyticsHours}`,token),request(`/analytics/layers?hours=${analyticsHours}`,token)]);setAnalytics(data.targets);setTrends(trend.points);setLayers(layerData.layers)}finally{setBusy('')}}}}>{item}</button>)}</nav>
    {error&&<div className="alert error" role="alert"><span>{error}</span><button onClick={()=>setError('')} aria-label="Dismiss error">Dismiss</button></div>}
    {toast&&<div className={`toast ${toast.tone}`} role="alert" aria-live="assertive"><span className="toast-icon" aria-hidden="true">!</span><div><strong>{toast.title}</strong><span>{toast.message}</span></div><button className="toast-close" onClick={()=>setToast(null)} aria-label="Dismiss warning">×</button></div>}
    {notice&&<div className="alert success" role="status"><span>{notice}</span><button onClick={()=>setNotice('')} aria-label="Dismiss notice">Dismiss</button></div>}
    {page==='operations'&&canAdmin&&<OperationsDashboard token={token}/>} 
    {page==='overview'&&<Overview scenarioLabels={scenarioLabels} fetchJSON={fetchJSON} incidents={incidents} onStatuses={overviewLoaded} onOpenIncidents={()=>setPage('incidents')} onOpenTarget={id=>{const target=targets.find(t=>t.id===id);setPage('targets');if(target)selectTarget(target)}}/>}
    {page==='admin'&&<section className="panel admin-page"><nav className="admin-menu" aria-label="Administration"><button className={adminPanel==='alerts'?'active':''} onClick={()=>openAdminPanel('alerts')}>Alert rules</button><button className={adminPanel==='agents'?'active':''} onClick={()=>openAdminPanel('agents')}>Agents</button><button className={adminPanel==='tokens'?'active':''} onClick={()=>openAdminPanel('tokens')}>API tokens</button><button className={adminPanel==='users'?'active':''} onClick={()=>openAdminPanel('users')}>Users</button><button className={adminPanel==='audit'?'active':''} onClick={()=>openAdminPanel('audit')}>Audit history</button></nav>
      {showAlertRules&&<AlertRules targets={targets} rules={alertRules} busy={busy} onCreate={async body=>{setBusy('alert-rule');try{await request('/alert-rules',token,{method:'POST',body:JSON.stringify(body)});setNotice('Alert rule saved.');await load()}catch(e){setError(`Alert rule: ${(e as Error).message}`)}finally{setBusy('')}}} onDelete={async id=>{setBusy(`alert-rule-${id}`);try{await request(`/alert-rules/${id}`,token,{method:'DELETE'});setNotice('Alert rule deleted.');await load()}catch(e){setError(`Alert rule: ${(e as Error).message}`)}finally{setBusy('')}}}/>} 
      {showAudit&&<AuditHistory events={audit} loading={busy==='audit'}/>}
      {showUsers&&<UserManagement users={users} currentUserID={user?.id || ''} busy={busy} onCreate={async body=>{setBusy('user');try{await request('/users',token,{method:'POST',body:JSON.stringify(body)});setUsers(await request('/users',token));setNotice('User created.')}catch(e){setError(`User: ${(e as Error).message}`)}finally{setBusy('')}}} onDelete={async id=>{if(!window.confirm('Delete this user? Their dashboard access will be removed immediately.'))return;setBusy(`user-${id}`);try{await request(`/users/${id}`,token,{method:'DELETE'});setUsers(await request('/users',token));setNotice('User deleted.')}catch(e){setError(`User: ${(e as Error).message}`)}finally{setBusy('')}}}/>} 
      {showTokens&&<APITokenManagement targets={targets} tokens={apiTokens} busy={busy} onCreate={async body=>{setBusy('api-token');try{const created=await request('/api-tokens',token,{method:'POST',body:JSON.stringify(body)});setAPITokens(await request('/api-tokens',token));return created.token}catch(e){setError(`API token: ${(e as Error).message}`);return ''}finally{setBusy('')}}} onRevoke={async id=>{setBusy(`api-token-${id}`);try{await request(`/api-tokens/${id}/revoke`,token,{method:'POST'});setAPITokens(await request('/api-tokens',token));setNotice('API token revoked.')}catch(e){setError(`API token: ${(e as Error).message}`)}finally{setBusy('')}}}/>} 
      {showAgents&&<AgentManagement agents={agents} targets={targets} busy={busy} onCreate={async name=>{setBusy('agent');try{const created=await request('/agents',token,{method:'POST',body:JSON.stringify({name})});setAgents(await request('/agents',token));return created.agent_key}catch(e){setError(`Agent: ${(e as Error).message}`);return ''}finally{setBusy('')}}} onAssign={async(targetID,agentID)=>{setBusy('agent-assignment');try{await request(`/targets/${targetID}/agent`,token,{method:'PUT',body:JSON.stringify({agent_id:agentID})});setAgents(await request('/agents',token));setNotice(agentID?'Target assigned to agent.':targets.find(t=>t.id===targetID)?.type===CENTRALWATCH?'The scenario has stopped until an agent is assigned.':'Target returned to Meridian.');await load()}catch(e){setError(`Agent assignment: ${(e as Error).message}`)}finally{setBusy('')}}} onRevoke={async id=>{if(!window.confirm('Revoke this agent? It will immediately lose access.'))return;setBusy(`agent-${id}`);try{await request(`/agents/${id}`,token,{method:'DELETE'});setAgents(await request('/agents',token));setNotice('Agent revoked.');await load()}catch(e){setError(`Agent: ${(e as Error).message}`)}finally{setBusy('')}}}/>} 
    </section>}
    {showMFA&&<MFASettings enabled={mfaEnabled} onClose={()=>setShowMFA(false)} onSetup={()=>request('/auth/mfa/setup',token,{method:'POST'})} onConfirm={async code=>{const result=await request('/auth/mfa/confirm',token,{method:'POST',body:JSON.stringify({code})});setMFAEnabled(true);return result}} onDisable={async code=>{await request('/auth/mfa/disable',token,{method:'POST',body:JSON.stringify({code})});setMFAEnabled(false)}}/>}
    {showWorkflows&&<WorkflowManager targets={targets.filter(t=>t.type!==CENTRALWATCH)} workflows={workflows} onCreate={async body=>{await request('/workflows',token,{method:'POST',body:JSON.stringify(body)});setWorkflows(await request('/workflows',token))}} onRun={async id=>{const run=await request(`/workflows/${id}/run`,token,{method:'POST'});setNotice(`Workflow ${statusText(run.status).toLowerCase()}`);return run}} onDelete={async id=>{if(!window.confirm('Delete this workflow?'))return;await request(`/workflows/${id}`,token,{method:'DELETE'});setWorkflows(await request('/workflows',token));setNotice('Workflow deleted.')}}/>}
    {showAllTargets&&<div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Manage targets"><section className="panel modal"><div className="section-heading"><h2>Manage targets</h2><div className="member-actions">{selectedTargetIDs.length>0&&<button className="danger" onClick={async()=>{if(!window.confirm(`Delete ${plural(selectedTargetIDs.length,'target')}? This permanently removes their runs and incidents.`))return;await Promise.all(selectedTargetIDs.map(id=>request(`/targets/${id}`,token,{method:'DELETE'})));setTargets(current=>current.filter(t=>!selectedTargetIDs.includes(t.id)));setSelectedTargetIDs([]);setNotice('Selected targets deleted.')}}>Delete {plural(selectedTargetIDs.length,'target')}</button>}<button className="secondary" onClick={()=>{setSelectedTargetIDs([]);setShowAllTargets(false)}}>Close</button></div></div><div className="target-list all-targets">{targets.map(target=><div key={target.id} className="target-choice"><input type="checkbox" aria-label={`Select ${target.name}`} checked={selectedTargetIDs.includes(target.id)} onChange={e=>setSelectedTargetIDs(ids=>e.target.checked?[...ids,target.id]:ids.filter(id=>id!==target.id))}/>{targetRow(target,()=>{setShowAllTargets(false);selectTarget(target)})}</div>)}</div></section></div>}
    {showAnalytics&&<Analytics targets={analytics} trends={trends} layers={layers} hours={analyticsHours} loading={busy==='analytics'} onRange={async (hours,targetID='')=>{setAnalyticsHours(hours);setBusy('analytics');const filter=targetID?`&target_id=${targetID}`:'';try{const [data,trend,layerData]=await Promise.all([request(`/analytics?hours=${hours}`,token),request(`/analytics/trends?hours=${hours}${filter}`,token),request(`/analytics/layers?hours=${hours}${filter}`,token)]);setAnalytics(data.targets);setTrends(trend.points);setLayers(layerData.layers)}catch(e){setError(`Analytics: ${(e as Error).message}`)}finally{setBusy('')}}}/>} 
    <section className="grid" hidden={page!=='targets'}><aside className="panel"><div className="section-heading"><h2>Targets <span className="count">{targets.length}</span></h2>{canAdmin&&targets.length>1&&<button className="secondary compact" onClick={()=>setShowAllTargets(true)}>Manage</button>}</div><details className="add-target" key={String(targets.length===0)} open={targets.length===0}><summary>Add target</summary><form className="stack" onSubmit={create}><label>Target name<input placeholder="e.g. GitHub API" value={name} onChange={e=>setName(e.target.value)} required/></label>{type===CENTRALWATCH?<CentralWatchFields value={newScenario} onChange={setNewScenario}/>:<label>Base URL<input placeholder="https://api.example.com" value={baseUrl} onChange={e=>setBaseUrl(e.target.value)} required/></label>}<label>Protocol<select value={type} onChange={e=>setType(e.target.value)}><option value="rest">REST</option><option value="graphql">GraphQL</option><option value={CENTRALWATCH}>CentralWatch scenario</option></select></label><button disabled={busy==='create'}>{busy==='create'?'Adding…':'Add target'}</button></form></details><div className="target-list">{targets.map(target=>targetRow(target,()=>selectTarget(target)))}</div></aside>
      <section className="panel detail">{selected ? <><div className="detail-title"><div><h2>{selected.name} <span className={`health ${statusClass(selectedStatus)}`}>{healthCopy}</span></h2><p>{typeName(selected.type)} · {selected.type===CENTRALWATCH?whereOf(selected):selected.base_url}</p>{selected.type===CENTRALWATCH&&!selected.agent_id&&<p>Assign a CentralWatch agent to start monitoring.</p>}{selected.unmonitored_since&&<p>No results since {formatDate(selected.unmonitored_since)}. Make sure {selected.type===CENTRALWATCH?'CentralWatch is open and connected':'its agent is running'}, and look for an error in the last run below.</p>}</div><div className="actions">{canOperate&&selected.type!==CENTRALWATCH&&<button onClick={probe} disabled={busy==='probe'}>{busy==='probe'?'Running probe…':'Run probe'}</button>}{canAdmin&&<button className="danger-quiet" onClick={deleteTarget} disabled={busy==='delete'}>{busy==='delete'?'Deleting…':'Delete target'}</button>}</div></div>
        {canAdmin&&<section className="setting-row"><div><h3>Schedule</h3><p>{selected.schedule_interval_seconds?`Runs ${every(selected.schedule_interval_seconds).toLowerCase()}. Set 0 to turn it off.`:'Not scheduled yet'}</p></div><label>Seconds between runs<input type="number" min="0" step="30" value={interval} onChange={e=>setInterval(e.target.value)} /></label><div className="actions"><button className="secondary" onClick={saveSchedule} disabled={busy==='schedule'}>{busy==='schedule'?'Saving…':'Save schedule'}</button><button className="secondary" onClick={pauseScheduledProbes} disabled={busy==='pause' || !selected.schedule_interval_seconds}>{busy==='pause'?'Pausing…':'Pause'}</button></div></section>}
        <section className="setting-row"><div><h3>Service-level objective</h3>{slo?<p className={`slo-status ${slo.state}`}>{!slo.runs?'No runs in this window yet':`${statusText(slo.state || '')} · ${pct(slo.actual_uptime_percent ?? 0)} uptime · ${Math.max(0,slo.error_budget_remaining ?? 0).toFixed(1)} failures left in the budget`}</p>:<p>The share of runs that should pass.</p>}</div><label>Target uptime (%)<input value={sloTarget} onChange={e=>setSLOTarget(e.target.value)} type="number" min="0.001" max="99.999" step="0.001" /></label><label>Window<select value={sloWindow} onChange={e=>setSLOWindow(e.target.value)}><option value="24">24 hours</option><option value="168">7 days</option><option value="720">30 days</option></select></label><div className="actions"><button className="secondary" onClick={saveSLO} disabled={busy==='slo'||slo===undefined}>{busy==='slo'?'Saving…':'Save SLO'}</button></div></section>
        {canAdmin&&selected.type===CENTRALWATCH&&<details className="config"><summary>Edit scenario <span>Service, scenario and environment</span></summary><form className="stack" onSubmit={e=>{e.preventDefault();saveConfig()}}><CentralWatchFields value={scenario} onChange={setScenario}/><button disabled={busy==='config'}>{busy==='config'?'Saving…':'Save scenario'}</button></form></details>}
        {canAdmin&&selected.type!==CENTRALWATCH&&<details className="config"><summary>Edit probe configuration <span>Timeout, sign-in, contract and assertions</span></summary><textarea aria-label="Probe configuration JSON" value={configText} onChange={e=>setConfigText(e.target.value)} spellCheck="false" /><div className="section-heading"><small className="muted">The JSON is checked before it is saved.</small><button onClick={saveConfig} disabled={busy==='config'}>{busy==='config'?'Saving…':'Save configuration'}</button></div></details>}
        <section className="investigation"><div className="section-heading"><h3>{activeRun ? 'Run details' : 'Recent runs'}</h3>{activeRun&&<button className="secondary compact" onClick={()=>setActiveRun(null)}>Back to runs</button>}</div>{activeRun?<RunDetails run={activeRun}/>:<RunList runs={runs} emptyText={selected.type===CENTRALWATCH?'No runs yet. Results appear when the assigned CentralWatch agent reports them.':undefined} loading={busy.startsWith('run-')} onSelect={showRun} onViewAll={()=>setShowAllRuns(true)}/>}</section>
      </> : <div className="empty"><h2>{targets.length?'Select a target':'Add your first target'}</h2><p>{targets.length?'Its schedule, objective and recent runs show here.':'A target is one API or CentralWatch scenario that Meridian keeps an eye on.'}</p></div>}</section></section>
    <section className="panel incidents" hidden={page!=='incidents'}><div><h2>Incidents</h2><p>Open means nobody has picked it up yet. Acknowledged means someone is investigating.</p></div>{incidents.length===0?<p className="muted">No incidents. When a check fails, the likely cause shows here.</p>:incidents.map(incident=><IncidentCard key={incident.id} incident={incident} busy={busy===`incident-${incident.id}`} onOpen={()=>openIncident(incident)} onUpdate={updateIncident}/>)}</section>
    {showAllRuns&&<div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="All runs"><section className="panel modal"><div className="section-heading"><h2>Runs of {selected?.name || 'this target'}</h2><button className="secondary" onClick={()=>setShowAllRuns(false)}>Close</button></div><RunList runs={runs} loading={busy.startsWith('run-')} onSelect={run=>{setShowAllRuns(false);showRun(run)}} /></section></div>}
  </main>
}

function OperationsDashboard({token}:{token:string}) {
  const [status,setStatus]=useState<any>(null),[error,setError]=useState(''),[busy,setBusy]=useState(false)
  const load=async()=>{try{setError('');setStatus(await request('/operations/status',token))}catch(e){setError((e as Error).message)}}
  useEffect(()=>{load()},[])
  const cleanup=async()=>{setBusy(true);try{await request('/operations/retention/run',token,{method:'POST'});await load()}catch(e){setError((e as Error).message)}finally{setBusy(false)}}
  return <section className="panel">
    <PanelHeading title="Operations" text="The health of Meridian itself"><button className="secondary" onClick={load}>Refresh</button></PanelHeading>
    {error?<p className="error">{error}</p>:!status?<p className="muted">Loading…</p>:<>
      <div className="stats">
        <article><small>Overall status</small><strong className={status.status==='healthy'?'':'bad'}>{statusText(status.status)}</strong><span>PostgreSQL and MongoDB</span></article>
        <article><small>Scheduled by Meridian</small><strong>{status.scheduler.scheduled_targets}</strong><span>{plural(status.scheduler.active_probes,'probe')} running</span></article>
        <article><small>Alert rules</small><strong>{status.alerts.enabled_rules}</strong><span>{status.alerts.smtp_configured?'Email is set up':'Email is not set up'}</span></article>
        <article><small>Private agents</small><strong>{status.agents.active}</strong><span>{plural(status.targets,'target')} in total</span></article>
      </div>
      <section className="setting-row"><div><h3>Data is kept for {plural(status.retention.days,'day')}</h3><p>Older runs, incidents, workflow runs, audit events and expired sign-ins are removed daily. {status.retention.last_error?`The last cleanup failed: ${status.retention.last_error}`:status.retention.last_run_at?`Last cleanup ${formatDate(status.retention.last_run_at)}.`:'The first cleanup runs shortly after Meridian starts.'}</p></div><div className="actions"><button className="secondary" onClick={cleanup} disabled={busy}>{busy?'Cleaning…':'Run cleanup now'}</button></div></section>
    </>}
  </section>
}

function PanelHeading({title,text,children}:{title:string;text?:string;children?:ReactNode}) {
  return <div className="section-heading"><div><h2>{title}</h2>{text&&<p>{text}</p>}</div>{children}</div>
}

// A key or token that is shown a single time.
function OnceOnly({title,value}:{title:string;value:string}) {
  return <div className="alert success"><div><strong>{title}</strong><code>{value}</code><small>It cannot be shown again.</small></div><button onClick={()=>navigator.clipboard?.writeText(value)}>Copy</button></div>
}

function MFASettings({enabled,onClose,onSetup,onConfirm,onDisable}:{enabled:boolean;onClose:()=>void;onSetup:()=>Promise<{secret:string;otpauth_url:string}>;onConfirm:(code:string)=>Promise<{recovery_codes:string[]}>;onDisable:(code:string)=>Promise<void>}) {
  const [setup,setSetup]=useState<{secret:string;otpauth_url:string}|null>(null),[code,setCode]=useState(''),[recovery,setRecovery]=useState<string[]>([]),[error,setError]=useState(''),[busy,setBusy]=useState(false)
  const begin=async()=>{setBusy(true);setError('');try{setSetup(await onSetup())}catch(e){setError((e as Error).message)}finally{setBusy(false)}}
  const confirm=async(e:FormEvent)=>{e.preventDefault();setBusy(true);setError('');try{setRecovery((await onConfirm(code)).recovery_codes);setSetup(null);setCode('')}catch(e){setError((e as Error).message)}finally{setBusy(false)}}
  const disable=async(e:FormEvent)=>{e.preventDefault();setBusy(true);setError('');try{await onDisable(code);onClose()}catch(e){setError((e as Error).message)}finally{setBusy(false)}}
  return <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Security settings"><section className="panel modal narrow">
    <PanelHeading title="Multi-factor authentication" text="Protect this account with an authenticator app"><button className="secondary" onClick={onClose}>Close</button></PanelHeading>
    {recovery.length>0?<div className="alert success"><div><strong>Save these recovery codes now</strong><code>{recovery.join(' · ')}</code><small>Each code works once. They cannot be shown again.</small></div></div>
      :setup?<><p>Add a new account in your authenticator app with this setup key:</p><code className="mfa-secret">{setup.secret}</code><p className="muted">Or use this address: <span className="breakable">{setup.otpauth_url}</span></p><form className="stack" onSubmit={confirm}><label>Six-digit code<input required autoFocus inputMode="numeric" autoComplete="one-time-code" value={code} onChange={e=>setCode(e.target.value)} /></label><button disabled={busy}>{busy?'Checking…':'Turn on MFA'}</button></form></>
      :enabled?<form className="stack" onSubmit={disable}><p className="success-message">MFA is on for this account</p><label>Authenticator or recovery code<input required value={code} onChange={e=>setCode(e.target.value)} /></label><button className="danger" disabled={busy}>{busy?'Turning off…':'Turn off MFA'}</button></form>
      :<button onClick={begin} disabled={busy}>{busy?'Preparing…':'Set up MFA'}</button>}
    {error&&<p className="error" role="alert">{error}</p>}
  </section></div>
}

function LoginScreen({email,password,busy,error,mfaChallenge,mfaCode,onEmail,onPassword,onMFACode,onLogin,onVerifyMFA}:{email:string;password:string;busy:string;error:string;mfaChallenge:string;mfaCode:string;onEmail:(value:string)=>void;onPassword:(value:string)=>void;onMFACode:(value:string)=>void;onLogin:(event:FormEvent)=>Promise<void>;onVerifyMFA:(event:FormEvent)=>Promise<void>}) {
  const resetToken = new URLSearchParams(window.location.search).get('reset_token') || ''
  const [mode,setMode]=useState<'login'|'request'|'reset'>(resetToken?'reset':'login'),[message,setMessage]=useState(''),[newPassword,setNewPassword]=useState(''),[confirmPassword,setConfirmPassword]=useState(''),[working,setWorking]=useState(false),[localError,setLocalError]=useState(''),[ssoEnabled,setSSOEnabled]=useState(false)
  useEffect(()=>{request('/auth/oidc/config','').then(value=>setSSOEnabled(Boolean(value.enabled))).catch(()=>setSSOEnabled(false))},[])
  const requestReset=async(e:FormEvent)=>{e.preventDefault();setWorking(true);setLocalError('');try{const result=await request('/auth/password-reset/request','',{method:'POST',body:JSON.stringify({email})});setMessage(result.status)}catch(e){setLocalError((e as Error).message)}finally{setWorking(false)}}
  const confirmReset=async(e:FormEvent)=>{e.preventDefault();if(newPassword!==confirmPassword){setLocalError('Passwords do not match.');return};setWorking(true);setLocalError('');try{const result=await request('/auth/password-reset/confirm','',{method:'POST',body:JSON.stringify({token:resetToken,password:newPassword})});setMessage(result.status);window.history.replaceState({},'',window.location.pathname);setMode('login')}catch(e){setLocalError((e as Error).message)}finally{setWorking(false)}}
  const screen = (title:string, text:string, form:ReactNode) => <main className="login"><section><p className="wordmark">Meridian</p><h1>{title}</h1><p>{text}</p>{form}</section></main>
  const outcome = <>{message&&<p className="success-message" role="status">{message}</p>}{(localError||(mode==='login'&&error))&&<p className="error" role="alert">{localError||error}</p>}</>
  if (mfaChallenge) return screen('Verify it is you','Enter the six-digit code from your authenticator app, or one of your recovery codes.',
    <form onSubmit={onVerifyMFA}><label>Authentication code<input required autoFocus autoComplete="one-time-code" value={mfaCode} onChange={e=>onMFACode(e.target.value)} /></label><button disabled={busy==='mfa'}>{busy==='mfa'?'Verifying…':'Verify and sign in'}</button>{error&&<p className="error" role="alert">{error}</p>}</form>)
  if (mode==='login') return screen('Know what broke','Layered API probes, deployment attribution and release gates',
    <form onSubmit={onLogin}><label>Email<input required type="email" autoComplete="username" value={email} onChange={e=>onEmail(e.target.value)} /></label><label>Password<input required type="password" autoComplete="current-password" value={password} onChange={e=>onPassword(e.target.value)} /></label><button disabled={busy==='login'}>{busy==='login'?'Signing in…':'Sign in'}</button>{ssoEnabled&&<button className="secondary" type="button" onClick={()=>{window.location.href=API+'/auth/oidc/login'}}>Sign in with SSO</button>}<button className="quiet" type="button" onClick={()=>{setLocalError('');setMessage('');setMode('request')}}>Forgot password?</button>{outcome}</form>)
  if (mode==='request') return screen('Reset your password','Meridian will email you a link that works for a limited time.',
    <form onSubmit={requestReset}><label>Email<input required type="email" autoComplete="username" value={email} onChange={e=>onEmail(e.target.value)} /></label><button disabled={working}>{working?'Sending…':'Send reset link'}</button><button className="quiet" type="button" onClick={()=>setMode('login')}>Back to sign in</button>{outcome}</form>)
  return screen('Set a new password','Use at least 12 characters.',
    <form onSubmit={confirmReset}><label>New password<input required minLength={12} type="password" autoComplete="new-password" value={newPassword} onChange={e=>setNewPassword(e.target.value)} /></label><label>Confirm password<input required minLength={12} type="password" autoComplete="new-password" value={confirmPassword} onChange={e=>setConfirmPassword(e.target.value)} /></label><button disabled={working}>{working?'Saving…':'Set new password'}</button>{outcome}</form>)
}

function RunList({runs,emptyText='No runs yet. Run a probe to set a baseline.',loading,onSelect,onViewAll}:{runs:Run[];emptyText?:string;loading:boolean;onSelect:(run:Run)=>void;onViewAll?:()=>void}) {
  if (!runs.length) return <p className="muted">{emptyText}</p>
  const visible = onViewAll ? runs.slice(0,5) : runs
  return <><div className="list">{visible.map(run=><button className={`run ${statusClass(run.overall_status)}`} key={run.id} disabled={loading} onClick={()=>onSelect(run)}><span className={`status ${statusClass(run.overall_status)}`}>{statusText(run.overall_status)}</span><span className="run-text">{runSummary(run)}</span><time dateTime={run.started_at}>{formatDate(run.started_at)}</time></button>)}</div>{onViewAll&&runs.length>5&&<button className="secondary view-all" onClick={onViewAll}>View all {runs.length} runs</button>}</>
}

function IncidentCard({incident,busy,onOpen,onUpdate}:{incident:Incident;busy:boolean;onOpen:()=>void;onUpdate:(incident:Incident,action:'acknowledge'|'resolve',payload:{owner?:string;note:string})=>void}) {
  const [owner,setOwner] = useState(incident.owner || '')
  const [note,setNote] = useState('')
  const resolved = incident.status === 'resolved', times = incident.failure_count || 1
  const first = formatDate(incident.first_seen_at || incident.created_at), last = formatDate(incident.last_seen_at || incident.created_at)
  const evidence = <>
    {incident.causes?.length ? <LikelyCauses causes={incident.causes}/> : <p>{incident.nearest_deploy_id?`Started ${plural(incident.deploy_delta_mins,'minute')} after a deployment`:'No deployment was recorded shortly before this failure'}</p>}
    <p className="muted">{first===last ? `Seen ${first}` : `First seen ${first} · last seen ${last}`}</p>
    {incident.resolution_note&&<p>{incident.resolution_note}</p>}
  </>
  return <article className={`incident-card ${incident.status}`}>
    <div className="incident-heading"><span className={`status incident-state ${incident.status}`}>{statusText(incident.status)}</span><div><h3>{incident.target_name}</h3><small><LayerTrack failed={incident.failed_layer}/>L{incident.failed_layer} {layerNames[incident.failed_layer]} failed {times===1?'once':`${times} times`}{resolved&&` · resolved ${formatDate(incident.resolved_at)}`}</small></div><button className="secondary compact" onClick={onOpen}>View failed run</button></div>
    {resolved ? <details><summary>Cause and timeline</summary>{evidence}</details> : evidence}
    {incident.status==='open'&&<form className="incident-workflow" onSubmit={e=>{e.preventDefault();onUpdate(incident,'acknowledge',{owner,note})}}><label>Who is looking into this?<input required value={owner} onChange={e=>setOwner(e.target.value)} placeholder="Name or team" /></label><label>Note (optional)<input value={note} onChange={e=>setNote(e.target.value)} placeholder="Checking the latest deployment" /></label><button disabled={busy || !owner.trim()}>{busy?'Saving…':'Acknowledge'}</button></form>}
    {incident.status==='acknowledged'&&<form className="incident-workflow" onSubmit={e=>{e.preventDefault();onUpdate(incident,'resolve',{note})}}><p><strong>{incident.owner || 'A teammate'}</strong> is investigating</p><label>What fixed it? (optional)<input value={note} onChange={e=>setNote(e.target.value)} /></label><button disabled={busy}>{busy?'Saving…':'Mark as resolved'}</button></form>}
  </article>
}

function AlertRules({targets,rules,busy,onCreate,onDelete}:{targets:Target[];rules:AlertRule[];busy:string;onCreate:(body:Record<string,unknown>)=>Promise<void>;onDelete:(id:string)=>Promise<void>}) {
  const [name,setName]=useState(''), [targetID,setTargetID]=useState(targets[0]?.id || ''), [threshold,setThreshold]=useState('2'), [webhook,setWebhook]=useState(''), [email,setEmail]=useState('')
  const [deliveryRule,setDeliveryRule]=useState<AlertRule|null>(null),[deliveries,setDeliveries]=useState<any[]>([]),[deliveryBusy,setDeliveryBusy]=useState(''),[deliveryError,setDeliveryError]=useState('')
  const submit=async(e:FormEvent)=>{e.preventDefault();await onCreate({name,target_id:targetID,min_failure_count:Number(threshold),webhook_url:webhook,email_to:email,enabled:true});setName('');setWebhook('');setEmail('')}
  const authToken=localStorage.getItem('meridian_token')||''
  const showHistory=async(rule:AlertRule)=>{setDeliveryRule(rule);setDeliveryBusy(`history-${rule.id}`);setDeliveryError('');try{setDeliveries(await request(`/alert-rules/${rule.id}/deliveries`,authToken))}catch(e){setDeliveryError((e as Error).message)}finally{setDeliveryBusy('')}}
  const testRule=async(rule:AlertRule)=>{setDeliveryBusy(`test-${rule.id}`);setDeliveryError('');try{await request(`/alert-rules/${rule.id}/test`,authToken,{method:'POST'});await showHistory(rule)}catch(e){setDeliveryError((e as Error).message)}finally{setDeliveryBusy('')}}
  return <section className="admin-content">
    <PanelHeading title="Alert rules" text="A rule also tells you when an agent stops sending results for its target. Failed deliveries are tried again automatically."/>
    <form className="form-grid" onSubmit={submit}>
      <label>Rule name<input required value={name} onChange={e=>setName(e.target.value)} placeholder="Production API team" /></label>
      <label>Target<select required value={targetID} onChange={e=>setTargetID(e.target.value)}>{targets.map(target=><option key={target.id} value={target.id}>{target.name}</option>)}</select></label>
      <label>Failures before alerting<input required min="1" type="number" value={threshold} onChange={e=>setThreshold(e.target.value)} /></label>
      <label>Slack or Teams webhook URL<input required type="url" value={webhook} onChange={e=>setWebhook(e.target.value)} placeholder="https://" /></label>
      <label>Email recipients (optional)<input value={email} onChange={e=>setEmail(e.target.value)} placeholder="ops@example.com" /><small>Separate several with commas</small></label>
      <button disabled={busy==='alert-rule' || !targets.length}>{busy==='alert-rule'?'Saving…':'Save alert rule'}</button>
    </form>
    <h3>Rules</h3>
    {deliveryError&&!deliveryRule&&<p className="error" role="alert">{deliveryError}</p>}
    {rules.length===0?<p className="muted">No rules yet. Add one to hear about repeated failures.</p>:<div className="list">{rules.map(rule=><article key={rule.id}><div><strong>{rule.name}</strong><small>After {plural(rule.min_failure_count,'failure')} in a row · {rule.webhook_configured?rule.webhook_hint:'no webhook'}{rule.email_to?` · ${rule.email_to}`:''}</small></div><div className="actions"><button className="secondary compact" onClick={()=>testRule(rule)} disabled={deliveryBusy===`test-${rule.id}`}>{deliveryBusy===`test-${rule.id}`?'Sending…':'Send test'}</button><button className="secondary compact" onClick={()=>showHistory(rule)} disabled={deliveryBusy===`history-${rule.id}`}>History</button><button className="danger-quiet compact" onClick={()=>{if(window.confirm(`Delete the alert rule ${rule.name}?`))onDelete(rule.id)}} disabled={busy===`alert-rule-${rule.id}`}>Delete</button></div></article>)}</div>}
    {deliveryRule&&<><div className="section-heading"><h3>Deliveries of {deliveryRule.name}</h3><button className="secondary compact" onClick={()=>setDeliveryRule(null)}>Close</button></div>{deliveryError?<p className="error">{deliveryError}</p>:deliveries.length===0?<p className="muted">Nothing sent yet</p>:<div className="list">{deliveries.map(item=><article key={item.id}><div><strong>{statusText(item.status)}</strong><small>{item.channel} · attempt {item.attempt} · {formatDate(item.created_at)}{item.response_status?` · HTTP ${item.response_status}`:''}</small>{item.error_message&&<small className="error">{item.error_message}</small>}</div></article>)}</div>}</>}
  </section>
}

function AuditHistory({events,loading}:{events:AuditEvent[];loading:boolean}) {
  return <section className="admin-content"><PanelHeading title="Audit history" text="Who changed what. Sensitive values are never recorded."/>{loading?<p className="muted">Loading…</p>:events.length===0?<p className="muted">No changes recorded yet</p>:<div className="list">{events.map(event=><article key={event.id}><div><strong>{event.summary}</strong><small>{event.actor_email} · {statusText(event.action)}</small></div><time dateTime={event.created_at}>{formatDate(event.created_at)}</time></article>)}</div>}</section>
}

function UserManagement({users,currentUserID,busy,onCreate,onDelete}:{users:ManagedUser[];currentUserID:string;busy:string;onCreate:(body:Record<string,string>)=>Promise<void>;onDelete:(id:string)=>Promise<void>}) {
  const makeTemporaryPassword=()=>{const characters='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%';return Array.from(crypto.getRandomValues(new Uint32Array(18)),value=>characters[value%characters.length]).join('')}
  const [email,setEmail]=useState(''),[password,setPassword]=useState(makeTemporaryPassword),[role,setRole]=useState<ManagedUser['role']>('viewer')
  const submit=async(e:FormEvent)=>{e.preventDefault();await onCreate({email,password,role});setEmail('');setPassword(makeTemporaryPassword());setRole('viewer')}
  return <section className="admin-content">
    <PanelHeading title="Users" text="Admins manage settings, operators run probes and handle incidents, viewers only read results"/>
    <form className="form-grid" onSubmit={submit}>
      <label>Email<input required type="email" value={email} onChange={e=>setEmail(e.target.value)} placeholder="name@example.com" /></label>
      <label>Role<select value={role} onChange={e=>setRole(e.target.value as ManagedUser['role'])}><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Admin</option></select></label>
      <label>Temporary password<span className="input-row"><input required minLength={12} type="text" className="mono" value={password} onChange={e=>setPassword(e.target.value)} /><button className="secondary" type="button" onClick={()=>setPassword(makeTemporaryPassword())}>Generate</button></span><small>At least 12 characters</small></label>
      <button disabled={busy==='user'}>{busy==='user'?'Creating…':'Create user'}</button>
    </form>
    <h3>Current team</h3>
    <div className="list">{users.map(member=><article key={member.id}><div><strong>{member.email}</strong><small>{statusText(member.role)} · added {formatDate(member.created_at)}</small></div>{member.id===currentUserID?<small>You</small>:<button className="danger-quiet compact" disabled={busy===`user-${member.id}`} onClick={()=>onDelete(member.id)}>Delete</button>}</article>)}</div>
  </section>
}

function APITokenManagement({targets,tokens,busy,onCreate,onRevoke}:{targets:Target[];tokens:APIToken[];busy:string;onCreate:(body:Record<string,unknown>)=>Promise<string>;onRevoke:(id:string)=>Promise<void>}) {
  const [name,setName]=useState(''),[targetID,setTargetID]=useState(''),[scope,setScope]=useState('gates:run'),[expiresAt,setExpiresAt]=useState(''),[created,setCreated]=useState('')
  const submit=async(e:FormEvent)=>{e.preventDefault();const token=await onCreate({name,target_id:targetID,scopes:[scope],expires_at:expiresAt?new Date(expiresAt).toISOString():''});if(token){setCreated(token);setName('');setTargetID('');setExpiresAt('')}}
  return <section className="admin-content">
    <PanelHeading title="API tokens" text="For CI and scripts, limited to what each one needs"/>
    {created&&<OnceOnly title="Copy this token now" value={created}/>}
    <form className="form-grid" onSubmit={submit}>
      <label>Name<input required value={name} onChange={e=>setName(e.target.value)} placeholder="Production release gate"/></label>
      <label>Target<select value={targetID} onChange={e=>setTargetID(e.target.value)}><option value="">Any target</option>{targets.map(target=><option key={target.id} value={target.id}>{target.name}</option>)}</select></label>
      <label>Permission<select value={scope} onChange={e=>setScope(e.target.value)}><option value="gates:run">Run release gates</option><option value="probes:run">Run probes</option></select></label>
      <label>Expires (optional)<input type="datetime-local" value={expiresAt} onChange={e=>setExpiresAt(e.target.value)}/></label>
      <button disabled={busy==='api-token'}>{busy==='api-token'?'Creating…':'Create token'}</button>
    </form>
    <h3>Issued tokens</h3>
    {tokens.length===0?<p className="muted">No tokens yet</p>:<div className="list">{tokens.map(item=><article key={item.id}><div><strong>{item.name}</strong><small>{item.scopes.join(', ')} · {item.target_id?'one target':'all targets'} · {item.expires_at?`expires ${formatDate(item.expires_at)}`:'does not expire'}</small></div>{item.revoked_at?<small>Revoked</small>:<button className="danger-quiet compact" disabled={busy===`api-token-${item.id}`} onClick={()=>{if(window.confirm(`Revoke the token ${item.name}? Anything using it stops working.`))onRevoke(item.id)}}>Revoke</button>}</article>)}</div>}
  </section>
}

function AgentManagement({agents,targets,busy,onCreate,onAssign,onRevoke}:{agents:PrivateAgent[];targets:Target[];busy:string;onCreate:(name:string)=>Promise<string>;onAssign:(targetID:string,agentID:string)=>Promise<void>;onRevoke:(id:string)=>Promise<void>}) {
  const [name,setName]=useState(''),[key,setKey]=useState(''),[targetID,setTargetID]=useState(targets[0]?.id || ''),[agentID,setAgentID]=useState('')
  const submit=async(e:FormEvent)=>{e.preventDefault();const value=await onCreate(name);if(value){setKey(value);setName('')}}
  return <section className="admin-content">
    <PanelHeading title="Agents" text="An agent runs inside a private network and connects outward, so internal APIs stay private"/>
    {key&&<OnceOnly title="Copy this agent key now" value={key}/>}
    <form className="form-grid" onSubmit={submit}><label>New agent<span className="input-row"><input required value={name} onChange={e=>setName(e.target.value)} placeholder="Production VPC"/><button disabled={busy==='agent'}>{busy==='agent'?'Creating…':'Create agent'}</button></span></label></form>
    {agents.some(agent=>!agent.revoked_at)&&targets.length>0&&<><h3>Assign a target</h3><form className="form-grid" onSubmit={e=>{e.preventDefault();onAssign(targetID,agentID)}}>
      <label>Target<select value={targetID} onChange={e=>setTargetID(e.target.value)}>{targets.map(target=><option key={target.id} value={target.id}>{target.name}</option>)}</select></label>
      <label>Run from<select value={agentID} onChange={e=>setAgentID(e.target.value)}><option value="">{targets.find(t=>t.id===targetID)?.type===CENTRALWATCH?'No agent':'Meridian server'}</option>{agents.filter(agent=>!agent.revoked_at).map(agent=><option key={agent.id} value={agent.id}>{agent.name}</option>)}</select><small>meridian-agent runs REST and GraphQL targets; a CentralWatch agent runs only CentralWatch scenarios.</small></label>
      <button disabled={busy==='agent-assignment'}>{busy==='agent-assignment'?'Saving…':'Save assignment'}</button>
    </form></>}
    <h3>Registered agents</h3>
    {agents.length===0?<p className="muted">No agents yet. Create one, then start the agent with MERIDIAN_URL and MERIDIAN_AGENT_KEY.</p>:<div className="list">{agents.map(agent=><article key={agent.id}><div><strong>{agent.name}</strong><small>{agent.last_seen_at?`Last connected ${formatDate(agent.last_seen_at)}`:'Waiting for its first connection'} · {plural(agent.assigned_targets,'target')}</small></div>{agent.revoked_at?<small>Revoked</small>:<button className="danger-quiet compact" disabled={busy===`agent-${agent.id}`} onClick={()=>onRevoke(agent.id)}>Revoke</button>}</article>)}</div>}
  </section>
}

function WorkflowManager({targets,workflows,onCreate,onRun,onDelete}:{targets:Target[];workflows:Workflow[];onCreate:(body:Record<string,unknown>)=>Promise<void>;onRun:(id:string)=>Promise<unknown>;onDelete:(id:string)=>Promise<void>}) {
  const [name,setName]=useState(''),[target,setTarget]=useState(targets[0]?.id||''),[steps,setSteps]=useState(JSON.stringify([{name:'Step 1',method:'GET',path:'/health',expected_status:200}],null,2)),[error,setError]=useState('')
  const submit=async(e:FormEvent)=>{e.preventDefault();try{await onCreate({name,target_id:target,steps:JSON.parse(steps)});setName('');setError('')}catch(e){setError((e as Error).message||'Could not create workflow')}}
  return <section className="panel">
    <PanelHeading title="Workflows" text="Several requests against one target, run in order"/>
    {targets.length===0?<p className="muted">Add a REST or GraphQL target first. CentralWatch scenarios already have their own steps.</p>:<form className="form-grid" onSubmit={submit}>
      <label>Name<input required value={name} onChange={e=>setName(e.target.value)} placeholder="Place an order"/></label>
      <label>Target<select value={target} onChange={e=>setTarget(e.target.value)}>{targets.map(t=><option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
      <label className="wide">Steps (JSON)<textarea className="mono" rows={9} spellCheck="false" value={steps} onChange={e=>setSteps(e.target.value)}/></label>
      <button>Create workflow</button>{error&&<p className="error wide" role="alert">{error}</p>}
    </form>}
    {workflows.length>0&&<div className="list">{workflows.map(w=><article key={w.id}><div><strong>{w.name}</strong><small>{w.target_name} · {plural(w.steps.length,'step')}</small></div><div className="actions"><button className="secondary compact" onClick={()=>onRun(w.id)}>Run</button><button className="danger-quiet compact" onClick={()=>onDelete(w.id)}>Delete</button></div></article>)}</div>}
  </section>
}

function Analytics({targets,trends,layers,hours,loading,onRange}:{targets:AnalyticsTarget[];trends:TrendPoint[];layers:LayerBreakdown[];hours:number;loading:boolean;onRange:(hours:number,targetID?:string)=>Promise<void>}) {
  const [targetID,setTargetID] = useState('')
  const shown = targetID ? targets.filter(target=>target.target_id===targetID) : targets
  const runs=shown.reduce((sum,target)=>sum+target.runs,0), passed=shown.reduce((sum,target)=>sum+target.passed,0), failing=shown.filter(target=>target.failed>0).length
  return <section className="analytics">
    <div className="section-heading"><h2>Analytics</h2><div className="actions">
      <select aria-label="Target" value={targetID} onChange={e=>{setTargetID(e.target.value);onRange(hours,e.target.value)}}><option value="">All targets</option>{targets.map(target=><option key={target.target_id} value={target.target_id}>{target.target_name}</option>)}</select>
      <div className="segmented" role="group" aria-label="Period">{([[24,'24 hours'],[168,'7 days'],[720,'30 days']] as const).map(([value,label])=><button key={value} aria-pressed={hours===value} onClick={()=>onRange(value,targetID)}>{label}</button>)}</div>
    </div></div>
    <div className="stats">
      <article><small>Uptime</small><strong>{runs?pct(passed*100/runs):'–'}</strong><span>{passed.toLocaleString()} of {plural(runs,'run')} passed</span></article>
      <article><small>Targets</small><strong>{shown.length}</strong><span>{shown.filter(target=>target.runs>0).length} with runs in this period</span></article>
      <article><small>With failures</small><strong className={failing?'bad':''}>{failing}</strong><span>{plural(runs-passed,'failed run')}</span></article>
    </div>
    {loading?<p className="muted">Loading…</p>:<>
      <div className="split"><section className="panel"><h3>Uptime and latency</h3><TrendLines data={trends} hours={hours}/></section><section className="panel"><h3>Where failures happen</h3><LayerBars layers={layers}/></section></div>
      <section className="panel flush"><table><thead><tr><th>Target</th><th className="num">Uptime</th><th className="num">Runs</th><th className="num">Failed</th><th className="num">Average latency</th></tr></thead><tbody>{shown.map(target=><tr key={target.target_id}><td>{target.target_name}</td><td className={target.failed?'num bad':'num'}>{target.runs?pct(target.uptime_percent):'–'}</td><td className="num">{target.runs.toLocaleString()}</td><td className="num">{target.failed.toLocaleString()}</td><td className="num">{target.runs?ms(target.average_latency_ms):'–'}</td></tr>)}</tbody></table></section>
    </>}
  </section>
}

function RunDetails({run}:{run:Run}) {
  const failed = run.results?.find(result=>result.status==='fail')
  return <div className="run-details">
    <div className="run-summary"><span className={`status ${statusClass(run.overall_status)}`}>{statusText(run.overall_status)}</span><div><strong>{runSummary(run)}</strong><small>Started {formatDate(run.started_at)}{run.finished_at?` · finished ${formatDate(run.finished_at)}`:''}</small></div></div>
    {run.verdict&&<p>{run.verdict}</p>}
    {run.overall_status!=='error'&&run.overall_status!=='running'&&<div className="layer-grid">{[1,2,3,4].map(layer=>{
      const result=run.results?.find(item=>item.layer===layer) || {layer,status:'skip',latency_ms:0,error_message:'This layer was not reported'}
      const label=displayLayerStatus(result)
      const text=label==='not_configured' ? '' : result.status==='skip' ? (failed ? `L${failed.layer} failed first` : result.error_message) : result.error_message
      return <article className={`layer-card ${label}`} key={layer}><div><span className="layer-number">L{layer}</span><span className={`status ${label}`}>{statusText(label)}</span></div><h4>{layerNames[layer]}</h4>{text&&<p>{text}</p>}<ContractDiagnostics diagnostics={result.diagnostics}/>{result.latency_ms>0&&<small>{ms(result.latency_ms)}</small>}</article>
    })}</div>}
    {!!run.steps?.length&&<ScenarioSteps steps={run.steps}/>}
  </div>
}

function ContractDiagnostics({diagnostics}:{diagnostics?:Diagnostics}) {
  if (!diagnostics || (!diagnostics.expected_status && !diagnostics.actual_status && !diagnostics.expected_shape && diagnostics.response_preview === undefined && !diagnostics.baseline_captured && !diagnostics.baseline_changes?.length)) return null
  return <details className="diagnostics"><summary>{diagnostics.baseline_changes?.length?'Response changed from baseline':'Expected vs actual'}</summary>{diagnostics.baseline_captured&&<p className="baseline-note">Baseline captured from this successful response.</p>}{diagnostics.baseline_changes?.length ? <div className="baseline-changes">{diagnostics.baseline_changes.map(change=><div key={`${change.path}-${change.change}`}><strong>{change.path || 'Response root'}</strong><span>{change.change==='added'?`Added (${change.after})`:change.change==='removed'?`Removed (was ${change.before})`:`Changed from ${change.before} to ${change.after}`}</span></div>)}</div> : <><div className="diagnostic-status"><span><small>Expected status</small><strong>{diagnostics.expected_status || 'Not recorded'}</strong></span><span><small>Actual status</small><strong>{diagnostics.actual_status || 'No response'}</strong></span></div>{diagnostics.expected_shape && <><small className="diagnostic-label">Expected JSON shape</small><pre>{JSON.stringify(diagnostics.expected_shape,null,2)}</pre></>}{diagnostics.response_preview !== undefined && <><small className="diagnostic-label">Response preview</small><pre>{typeof diagnostics.response_preview === 'string' ? diagnostics.response_preview : JSON.stringify(diagnostics.response_preview,null,2)}</pre></>}</>}</details>
}

function safeHost(url:string) { try { return new URL(url).host } catch { return url } }
