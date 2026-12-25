export type ScenarioStep = { name:string; setup:boolean; status:string; duration_ms:number; http_status?:number; message?:string; checks?:{kind:string;passed:boolean;message?:string}[] | null }

// An error run says nothing about the API, so it takes the neutral colour.
export const statusClass = (status?:string) => !status || status==='error' ? 'unknown' : status

const failures = (step:ScenarioStep) => [
  ...(step.message ? [step.message] : []),
  ...(step.checks ?? []).filter(check => !check.passed).map(check => `${check.kind}: ${check.message || 'failed'}`),
]

export function ScenarioSteps({steps}:{steps:ScenarioStep[]}) {
  return <section className="scenario-steps" aria-label="Scenario steps">
    <p className="eyebrow">STEPS</p>
    <ol>{steps.map((step,i) => <li key={i}>
      <span className={`status-pill ${step.status}`}>{step.status}</span>
      <div><strong>{step.name}</strong>{step.setup&&<small>Setup step</small>}{step.status==='fail'&&failures(step).map((message,j) => <p key={j}>{message}</p>)}</div>
      <small>{step.http_status ? `HTTP ${step.http_status} · ` : ''}{step.duration_ms}ms</small>
    </li>)}</ol>
  </section>
}
