import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis, type YAxisProps } from 'recharts'
import { ms, pct } from './format'

export type TrendPoint = { at:string; uptime_percent:number; average_latency_ms:number; failed:number }
export type LayerBreakdown = { layer:number; name:string; failures:number }
export const layerNames: Record<number,string> = { 1:'Connectivity', 2:'Authentication', 3:'Contract', 4:'Data assertions' }

// The four probe layers in order: passed, the one that failed, and those never reached.
export function LayerTrack({failed}:{failed:number}) {
  return <span className="layer-track" role="img" aria-label={`Failed at layer ${failed} of 4`}>{[1,2,3,4].map(layer => <i key={layer} className={layer<failed?'pass':layer===failed?'fail':''}/>)}</span>
}

const axis = { stroke:'var(--border-strong)', tickLine:false, tick:{ fill:'var(--text-tertiary)', fontSize:11 } } as const
const measures = {
  uptime: { title:'Uptime', field:'uptime_percent', color:'var(--accent)', format:pct, tick:(v:number)=>`${v}%`, domain:[(low:number)=>Math.min(90, Math.floor(low/10)*10), 100], ticks:3 },
  latency: { title:'Average latency', field:'average_latency_ms', color:'var(--text-secondary)', format:ms, tick:ms, domain:[0,'auto'], ticks:4 },
} as const

// Uptime and latency have different units, so each gets its own plot. They share the pointer.
function TrendLine({data,measure,hours}:{data:TrendPoint[];measure:keyof typeof measures;hours:number}) {
  const m = measures[measure]
  const time = (v:string) => new Date(v).toLocaleString([], hours<=24 ? {hour:'numeric'} : {month:'short',day:'numeric'})
  return <figure className="trend"><figcaption>{m.title}</figcaption>
    <ResponsiveContainer width="100%" height={160}>
      <LineChart data={data} syncId="trend" margin={{top:8,right:12,bottom:0,left:0}}>
        <CartesianGrid stroke="var(--border)" vertical={false}/>
        <XAxis dataKey="at" tickFormatter={time} minTickGap={48} {...axis}/>
        <YAxis domain={[...m.domain] as YAxisProps['domain']} width={60} tickCount={m.ticks} tickFormatter={m.tick} {...axis} axisLine={false}/>
        <Tooltip isAnimationActive={false} cursor={{stroke:'var(--text-tertiary)'}} contentStyle={{background:'var(--bg-raised)',border:'1px solid var(--border-strong)',borderRadius:8,fontSize:12}} itemStyle={{color:'var(--text)'}} labelStyle={{color:'var(--text-secondary)'}} labelFormatter={v=>new Date(String(v)).toLocaleString([], {month:'short',day:'numeric',hour:'numeric',minute:'2-digit'})} formatter={v=>m.format(Number(v ?? 0))}/>
        <Line name={m.title} type="linear" dataKey={m.field} stroke={m.color} strokeWidth={2} dot={data.length===1} activeDot={{r:4}} isAnimationActive={false}/>
      </LineChart>
    </ResponsiveContainer>
  </figure>
}

export function TrendLines({data,hours}:{data:TrendPoint[];hours:number}) {
  if (!data.length) return <p className="muted">No runs in this period</p>
  return <div className="trends"><TrendLine data={data} measure="uptime" hours={hours}/><TrendLine data={data} measure="latency" hours={hours}/></div>
}

export function LayerBars({layers}:{layers:LayerBreakdown[]}) {
  const most = Math.max(...layers.map(l=>l.failures), 0)
  if (!most) return <p className="muted">No failures in this period</p>
  return <ul className="layer-bars">{layers.map(l => <li key={l.layer}>
    <span><b>L{l.layer}</b> {layerNames[l.layer] ?? l.name}</span><strong>{l.failures.toLocaleString()}</strong>
    <i><i style={{width:`${l.failures/most*100}%`}}/></i>
  </li>)}</ul>
}
