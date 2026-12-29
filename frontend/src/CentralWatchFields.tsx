import { useEffect, useState } from 'react'

export const CENTRALWATCH = 'centralwatch'
export type CentralWatch = { service:string; scenario:string; environment:string }
export const emptyCentralWatch: CentralWatch = { service:'', scenario:'', environment:'' }
export const centralWatchLabel = (c:CentralWatch) => `${c.service} / ${c.scenario} / ${c.environment}`

const fields = [['service','Service','e.g. Shop'],['scenario','Scenario','e.g. Checkout works'],['environment','Environment','e.g. Production']] as const

export function CentralWatchFields({value,onChange}:{value:CentralWatch;onChange:(value:CentralWatch)=>void}) {
  return <>{fields.map(([key,label,placeholder]) => <label key={key}>{label}<input required placeholder={placeholder} value={value[key]} onChange={e=>onChange({...value,[key]:e.target.value})}/></label>)}</>
}

// These targets have no URL, so lists show the scenario from their config.
// shortcut: one request per target; return the names from the list APIs if workspaces grow large.
export function useCentralWatchLabels(targets:{id:string;type:string}[], fetchJSON:(path:string)=>Promise<any>) {
  const [labels,setLabels] = useState<Record<string,string>>({})
  const setLabel = (id:string, c:CentralWatch) => setLabels(previous => ({...previous,[id]:centralWatchLabel(c)}))
  useEffect(() => {
    targets.filter(t => t.type===CENTRALWATCH && !labels[t.id]).forEach(async t => {
      try { const {config} = await fetchJSON(`/targets/${t.id}`); if (config?.centralwatch) setLabel(t.id, config.centralwatch) } catch { /* the row stays without a label */ }
    })
  }, [targets, fetchJSON])
  return [labels, setLabel] as const
}
