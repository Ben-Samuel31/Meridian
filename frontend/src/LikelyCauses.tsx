import './attribution.css'

// Cause is one ranked explanation of an incident, as produced by the
// attribution engine (docs/ATTRIBUTION.md).
export type Cause = {
  kind: 'deployment' | 'widespread' | 'target'
  title: string
  confidence: number
  level: 'high' | 'medium' | 'low'
  reason: string
  deployment_id?: string
  deployment_version?: string
  minutes_before?: number
}

const kindLabel: Record<Cause['kind'], string> = { deployment: 'Deployment', widespread: 'Shared outage', target: 'This target' }

function CauseRow({ cause, rank }: { cause: Cause; rank: number }) {
  return <li className={`cause ${cause.level}`} data-kind={cause.kind}>
    <div className="cause-heading">
      <span className="cause-rank">{rank}</span>
      <div><strong>{cause.title}</strong><small>{kindLabel[cause.kind] ?? cause.kind}</small></div>
      <span className={`cause-level ${cause.level}`} title={`${cause.confidence}% confidence`}>{cause.level} · {cause.confidence}%</span>
    </div>
    <div className="cause-meter" role="meter" aria-label={`${cause.title} confidence`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={cause.confidence}><span style={{ width: `${cause.confidence}%` }} /></div>
    <p>{cause.reason}</p>
  </li>
}

// LikelyCauses shows the most likely cause and, folded away, the others.
export function LikelyCauses({ causes }: { causes: Cause[] }) {
  if (!causes.length) return null
  const [top, ...rest] = causes
  return <section className="likely-causes" aria-label="Likely causes">
    <p className="eyebrow">LIKELY CAUSES</p>
    <ol><CauseRow cause={top} rank={1} /></ol>
    {rest.length > 0 && <details><summary>{rest.length === 1 ? '1 other possible cause' : `${rest.length} other possible causes`}</summary><ol start={2}>{rest.map((cause, i) => <CauseRow key={`${cause.kind}-${cause.deployment_id ?? i}`} cause={cause} rank={i + 2} />)}</ol></details>}
  </section>
}
