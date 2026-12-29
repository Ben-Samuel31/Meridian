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

const levelLabel: Record<Cause['level'], string> = { high: 'High', medium: 'Medium', low: 'Low' }

function CauseRow({ cause, rank }: { cause: Cause; rank: number }) {
  return <li className={`cause ${cause.level}`} data-kind={cause.kind}>
    <div className="cause-heading">
      <span className="cause-rank">{rank}</span>
      <div><strong>{cause.title}</strong>{!cause.title.startsWith(kindLabel[cause.kind]) && <small>{kindLabel[cause.kind] ?? cause.kind}</small>}</div>
      <span className="cause-level"><span className="cause-meter" role="meter" aria-label={`${cause.title} confidence`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={cause.confidence}><i style={{ width: `${cause.confidence}%` }} /></span>{levelLabel[cause.level]} confidence · {cause.confidence}%</span>
    </div>
    <p>{cause.reason}</p>
  </li>
}

// LikelyCauses shows the most likely cause and, folded away, the others.
export function LikelyCauses({ causes }: { causes: Cause[] }) {
  if (!causes.length) return null
  const [top, ...rest] = causes
  return <section className="likely-causes" aria-label="Likely causes">
    <h4>Likely cause</h4>
    <ol><CauseRow cause={top} rank={1} /></ol>
    {rest.length > 0 && <details><summary>{rest.length === 1 ? '1 other possible cause' : `${rest.length} other possible causes`}</summary><ol start={2}>{rest.map((cause, i) => <CauseRow key={`${cause.kind}-${cause.deployment_id ?? i}`} cause={cause} rank={i + 2} />)}</ol></details>}
  </section>
}
