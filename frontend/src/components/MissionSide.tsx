import { shortHash } from '../lib/format'
import type { AssessmentDetail } from '../lib/schemas'
import { type MissionView } from '../lib/mission'
import { StatusMark } from './StatusMark'

type PlanSummaryStep = {
  role?: string
  action?: string
  target?: string
  rationale?: string
}

function approvedPlanSteps(detail: AssessmentDetail): PlanSummaryStep[] {
  const row = detail.audit.find((event) => event.event_type === 'plan.approved')
  const raw = row?.payload?.plan
  return Array.isArray(raw) ? (raw as PlanSummaryStep[]) : []
}

function ScopeSide({ detail }: { detail: AssessmentDetail }) {
  return (
    <section className="side-panel" aria-labelledby="scope-title">
      <div className="side-head">
        <h2 id="scope-title">Authorized scope</h2>
        <span className="side-meta mono">
          {detail.targets.length} target{detail.targets.length === 1 ? '' : 's'}
        </span>
      </div>

      <ul className="scope-targets">
        {detail.targets.map((target) => (
          <li key={target}>
            <span className="scope-mark" aria-hidden="true" />
            <span className="mono">{target}</span>
          </li>
        ))}
      </ul>

      <dl className="scope-facts">
        <div>
          <dt>ports</dt>
          <dd className="mono">
            {detail.ports.length ? detail.ports.join(', ') : 'tool default'}
          </dd>
        </div>
        <div>
          <dt>exclusions</dt>
          <dd className="mono">
            {detail.exclusions.length ? detail.exclusions.join(', ') : 'none'}
          </dd>
        </div>
        <div>
          <dt>risk</dt>
          <dd className="mono">
            {detail.risk_score === null
              ? 'not scored'
              : `${detail.risk_score.toFixed(1)} / 10`}
          </dd>
        </div>
      </dl>

      {Object.keys(detail.run_config?.models ?? {}).length > 0 && (
        <details className="side-details">
          <summary>Run configuration</summary>
          <ul className="runtime-models">
            {Object.entries(
              detail.run_config.models as Record<string, { provider?: string; model?: string }>,
            ).map(([role, cfg]) => (
              <li key={role}>
                <span className="mono runtime-role">{role}</span>
                <span className="mono runtime-model">
                  {cfg.provider} / {cfg.model}
                </span>
              </li>
            ))}
          </ul>
          <dl className="scope-facts">
            {Object.entries(
              (detail.run_config.budgets ?? {}) as Record<string, unknown>,
            ).map(([key, value]) => (
              <div key={key}>
                <dt>{key.replaceAll('_', ' ')}</dt>
                <dd className="mono">
                  {typeof value === 'object' ? JSON.stringify(value) : String(value)}
                </dd>
              </div>
            ))}
            <div>
              <dt>tools by role</dt>
              <dd className="mono">
                {Object.entries(
                  (detail.run_config.tool_counts ?? {}) as Record<string, number>,
                )
                  .map(([role, count]) => `${role}:${count}`)
                  .join(' · ')}
              </dd>
            </div>
            <div>
              <dt>call limits</dt>
              <dd className="mono">
                {Object.entries(
                  (detail.run_config.tool_limits ?? {}) as Record<string, Record<string, number>>,
                )
                  .map(
                    ([role, limits]) =>
                      `${role}: tool ${limits.tool_thread_limit}/${limits.tool_run_limit}`,
                  )
                  .join(' · ')}
              </dd>
            </div>
          </dl>
        </details>
      )}
    </section>
  )
}

function RoleLane({
  mission,
  plan,
}: {
  mission: MissionView
  plan: PlanSummaryStep[]
}) {
  return (
    <section className="side-panel" aria-labelledby="roles-title">
      <div className="side-head">
        <h2 id="roles-title">Roles</h2>
        <span className="side-meta mono">
          {mission.activeRole
            ? `${mission.activeRole} working`
            : mission.runId
              ? 'run closed'
              : 'idle'}
        </span>
      </div>

      <ol className="role-lane">
        {mission.roles.map((role) => {
          const state =
            role.status === 'active'
              ? 'working'
              : role.status === 'done'
                ? role.handoff
                  ? 'handed off'
                  : 'closed'
                : 'queued'

          return (
            <li key={role.name} data-status={role.status}>
              <span className="role-pip" aria-hidden="true" />
              <div className="role-body">
                <div className="role-line">
                  <span className="role-name">{role.label}</span>
                  <span className="role-state mono">{state}</span>
                </div>
                <p className="role-mission">{role.mission}</p>
                {(role.turns > 0 || role.turnCap > 0) && (
                  <p className="role-turns mono">
                    {role.turns}/{role.turnCap || '?'} turns
                    {role.capReached ? ' · cap reached' : ''}
                  </p>
                )}
                {role.handoff?.summary && (
                  <p className="role-handoff">{role.handoff.summary}</p>
                )}
              </div>
            </li>
          )
        })}
      </ol>

      {plan.length > 0 && (
        <details className="side-details">
          <summary>Approved plan · {plan.length} steps</summary>
          <ol className="plan-list">
            {plan.map((step, index) => (
              <li key={`${step.action}-${index}`}>
                <span className="plan-action mono">
                  {step.role ? `${step.role} / ` : ''}
                  {step.action}
                </span>
                <span className="plan-target mono">{step.target}</span>
                {step.rationale && <p className="plan-rationale">{step.rationale}</p>}
              </li>
            ))}
          </ol>
        </details>
      )}
    </section>
  )
}

function ReportSide({ detail }: { detail: AssessmentDetail }) {
  return (
    <section className="side-panel" aria-labelledby="report-title">
      <div className="side-head">
        <h2 id="report-title">Report</h2>
        <span className="side-meta mono">
          {detail.report_path ? (
            <StatusMark status="completed" />
          ) : (
            'not generated'
          )}
        </span>
      </div>

      {detail.report_path ? (
        <>
          <dl className="scope-facts">
            <div>
              <dt>file</dt>
              <dd className="mono" title={detail.report_path}>
                {detail.report_path.split('/').pop()}
              </dd>
            </div>
            <div>
              <dt>sha256</dt>
              <dd className="mono" title={detail.report_sha256 ?? undefined}>
                {shortHash(detail.report_sha256, 16)}
              </dd>
            </div>
          </dl>
          <a
            className="report-link"
            href={`/api/assessments/${detail.id}/report`}
            download
          >
            Download report
          </a>
        </>
      ) : (
        <p className="side-empty">
          The report is written after final review. Its path and hash will
          replace this note.
        </p>
      )}
    </section>
  )
}

export function MissionSide({
  detail,
  mission,
}: {
  detail: AssessmentDetail
  mission: MissionView
}) {
  return (
    <aside className="mission-side" aria-label="Mission record">
      <ScopeSide detail={detail} />
      <RoleLane mission={mission} plan={approvedPlanSteps(detail)} />
      <ReportSide detail={detail} />
    </aside>
  )
}
