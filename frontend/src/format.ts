// One place for how the dashboard writes values, so every screen agrees.
const sameYear = (d:Date) => d.getFullYear() === new Date().getFullYear()
export const formatDate = (value?:string) => {
  if (!value) return 'Not recorded'
  const d = new Date(value)
  return d.toLocaleString(undefined, { month:'short', day:'numeric', hour:'numeric', minute:'2-digit', second:'2-digit', ...(sameYear(d) ? {} : { year:'numeric' }) })
}
export const pct = (value:number) => `${value.toFixed(value === 100 ? 0 : 2)}%`
export const ms = (value:number) => `${Math.round(value).toLocaleString()} ms`
export const plural = (count:number, word:string) => `${count} ${word}${count===1?'':'s'}`
// 300 → "Every 5 min"
export const every = (seconds:number) => {
  const [size,unit] = seconds % 86400 === 0 ? [86400,'day'] : seconds % 3600 === 0 ? [3600,'hour'] : seconds % 60 === 0 ? [60,'min'] : [1,'sec']
  const n = seconds / size
  return n === 1 && unit !== 'sec' ? `Every ${unit === 'min' ? 'minute' : unit}` : `Every ${n} ${unit}${n > 1 && size >= 3600 ? 's' : ''}`
}
export const typeName = (type:string) => ({ rest:'REST', graphql:'GraphQL', centralwatch:'CentralWatch scenario' })[type] ?? type
export const statusText = (status:string) => ({ pass:'Passed', fail:'Failed', skip:'Skipped', error:'Not run', running:'Running', unknown:'No result', unmonitored:'Not monitored' })[status] ?? status.replace(/_/g,' ').replace(/^./, c => c.toUpperCase())
