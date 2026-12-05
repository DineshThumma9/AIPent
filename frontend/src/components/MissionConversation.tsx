import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from 'react'
import { ArrowDown, ArrowUp, Check, Copy } from 'lucide-react'
import { formatClock, formatDate, pad, shortHash } from '../lib/format'
import type {
  Approval,
  AssessmentDetail,
  Evidence,
  Finding,
  PlanStep,
} from '../lib/schemas'
import type { LocalMessage } from '../lib/chatStorage'
import { curlBatchProbes } from '../lib/command'
import { FindingLedger } from './FindingLedger'
import {
  ROLE_INFO,
  actionLabel,
  approvalRationale,
  approvalRole,
  approvalTarget,
  approvalPlan,
  buildThread,
  roleLabel,
  type HandoffView,
  type MissionView,
  type RoleName,
  type ThreadEntry,
} from '../lib/mission'
import { SeverityMark, StatusMark } from './StatusMark'
import { MarkdownText } from './MarkdownText'

function RoleTag({ role }: { role: RoleName }) {
  return (
    <span className="role-tag">
      <span className="role-square" aria-hidden="true" />
      {ROLE_INFO[role].label}
    </span>
  )
}

function OperatorTurn({
  entry,
}: {
  entry: Extract<ThreadEntry, { kind: 'operator' }>
}) {
  return (
    <article className="turn turn-operator">
      <header className="turn-head">
        <span className="turn-square turn-square-oxide" aria-hidden="true" />
        <span className="turn-who">Operator</span>
        <time className="turn-time mono" dateTime={entry.at}>
          {formatClock(entry.at)}
        </time>
      </header>
      <div className="turn-text">
        <MarkdownText text={entry.text} />
      </div>
    </article>
  )
}

function AssistantTurn({
  entry,
}: {
  entry: Extract<ThreadEntry, { kind: 'assistant' }>
}) {
  return (
    <article className="turn turn-assistant">
      <header className="turn-head">
        <span className="turn-square" aria-hidden="true" />
        <span className="turn-who">AIPENT</span>
        <time className="turn-time mono" dateTime={entry.at}>
          {formatClock(entry.at)}
        </time>
      </header>
      <div className="turn-text">
        <MarkdownText text={entry.text} />
      </div>
    </article>
  )
}

function RoleTurn({
  entry,
}: {
  entry: Extract<ThreadEntry, { kind: 'role' }>
}) {
  return (
    <div className="role-divider">
      <span className="role-divider-square" aria-hidden="true" />
      <span className="role-divider-name">{ROLE_INFO[entry.role].label}</span>
      <span className="role-divider-note">{entry.note}</span>
      <time className="turn-time mono" dateTime={entry.at}>
        {formatClock(entry.at)}
      </time>
    </div>
  )
}

function decisionLine(decision: Record<string, unknown>): string {
  const what =
    typeof decision.what === 'string'
      ? decision.what
      : typeof decision.decision === 'string'
        ? decision.decision
        : null
  const why =
    typeof decision.why === 'string'
      ? decision.why
      : typeof decision.reason === 'string'
        ? decision.reason
        : null

  if (what && why) return `${what} — ${why}`
  if (what) return what
  if (why) return why

  const pairs = Object.entries(decision).map(([key, value]) => {
    const text = Array.isArray(value)
      ? value.map(String).join(', ')
      : String(value)
    return `${key.replaceAll('_', ' ')}: ${text}`
  })
  return pairs.join(' · ')
}

function HandoffTurn({ handoff }: { handoff: HandoffView }) {
  return (
    <article className="turn turn-assistant turn-handoff">
      <header className="turn-head">
        <span className="turn-square" aria-hidden="true" />
        <RoleTag role={handoff.role} />
        <span className="turn-kicker">handoff</span>
        <time className="turn-time mono" dateTime={handoff.at}>
          {formatClock(handoff.at)}
        </time>
      </header>

      <div className="turn-text">
        <MarkdownText text={handoff.summary} />
      </div>

      {handoff.decisions.length > 0 && (
        <details className="turn-details">
          <summary>
            {handoff.decisions.length} decision
            {handoff.decisions.length === 1 ? '' : 's'}
          </summary>
          <ul className="decision-list">
            {handoff.decisions.map((decision, index) => (
              <li key={index}>{decisionLine(decision)}</li>
            ))}
          </ul>
        </details>
      )}

      {handoff.openQuestions.length > 0 && (
        <details className="turn-details">
          <summary>Open questions</summary>
          <ul className="decision-list">
            {handoff.openQuestions.map((question) => (
              <li key={question}>{question}</li>
            ))}
          </ul>
        </details>
      )}

      <p className="handoff-next">
        <span className="mono">next</span>{' '}
        {handoff.next === 'review'
          ? 'final review'
          : roleLabel(handoff.next)}
      </p>

      {handoff.needsInput && handoff.question && (
        <div className="handoff-question">
          <MarkdownText text={handoff.question} />
        </div>
      )}
    </article>
  )
}

function finalReviewFacts(approval: Approval): string[] {
  const facts: string[] = []
  const risk = approval.detail.risk_score
  if (typeof risk === 'number') facts.push(`risk ${risk.toFixed(1)} / 10`)

  const counts = approval.detail.counts
  if (typeof counts === 'object' && counts !== null) {
    for (const [key, value] of Object.entries(counts)) {
      if (typeof value === 'number' && value > 0) {
        facts.push(`${key.replaceAll('_', ' ')} ${value}`)
      }
    }
  }

  const findings = approval.detail.findings
  if (typeof findings === 'number') {
    facts.push(`${findings} finding${findings === 1 ? '' : 's'}`)
  }

  return facts
}

type DecisionHandler = (
  decision: 'approved' | 'rejected',
  reason?: string,
  plan?: PlanStep[],
  feedback?: string,
) => void

const blankStep = (target: string = ''): PlanStep => ({
  id: crypto.randomUUID(),
  role: 'discovery',
  action: '',
  target: target,
  rationale: '',
  enabled: true,
  valid_action: null,
})

function PlanCard({
  approval,
  busy,
  gateOpen,
  settled,
  onDecision,
}: {
  approval: Approval
  busy: boolean
  gateOpen: boolean
  settled: boolean
  onDecision: DecisionHandler
}) {
  const detail = approval.detail as Record<string, unknown>
  const proposed = approvalPlan(approval)
  const defaultTarget =
    typeof detail.target === 'string' && detail.target
      ? detail.target
      : Array.isArray(detail.targets) && detail.targets[0]
        ? String(detail.targets[0])
        : approvalTarget(approval) || ''
  const [steps, setSteps] = useState<PlanStep[]>(() =>
    (proposed.length ? proposed : [blankStep(defaultTarget)]).map((step) => ({
      ...step,
      target: step.target || defaultTarget,
      id: step.id || crypto.randomUUID(),
    })),
  )
  const [feedback, setFeedback] = useState('')
  const objective = typeof detail.objective === 'string' ? detail.objective : ''
  const pending = approval.decision === 'pending'
  const canDecide = pending && gateOpen && !settled && !busy

  const update = (index: number, patch: Partial<PlanStep>) =>
    setSteps((current) =>
      current.map((step, i) => (i === index ? { ...step, ...patch } : step)),
    )

  const sizeStep = (element: HTMLTextAreaElement | null) => {
    if (!element) return
    element.style.height = 'auto'
    element.style.height = `${element.scrollHeight}px`
  }

  const reason = feedback.trim() || 'Approved from the mission desk'

  return (
    <article className="gate-card plan-card" aria-label="Review proposed assessment plan">
      <header className="plan-head">
        <span className="plan-head-mark" aria-hidden="true">✓</span>
        <div className="plan-head-text">
          <p className="gate-kind">Agent planning</p>
          <h3>Review plan</h3>
        </div>
        <span className="plan-count mono">{steps.length} steps</span>
      </header>

      {objective && <p className="plan-objective">{objective}</p>}

      <ol className="plan-checklist">
        {steps.map((step, index) => (
          <li className="plan-step" key={step.id}>
            <span className="plan-step-num mono">{String(index + 1).padStart(2, '0')}</span>

            <div className="plan-step-main">
              <textarea
                className="plan-step-text"
                aria-label={`Step ${index + 1}`}
                rows={1}
                ref={sizeStep}
                value={step.rationale}
                placeholder="What this step should accomplish"
                onChange={(event) => {
                  sizeStep(event.currentTarget)
                  update(index, { rationale: event.target.value })
                }}
                disabled={!canDecide}
              />
            </div>

            <input
              className="plan-step-agent mono"
              aria-label={`Agent for step ${index + 1}`}
              value={step.role}
              placeholder="agent"
              onChange={(event) => update(index, { role: event.target.value })}
              disabled={!canDecide}
            />

            {canDecide ? (
              <button
                type="button"
                className="plan-x"
                aria-label={`Remove step ${index + 1}`}
                onClick={() => setSteps((current) => current.filter((_, i) => i !== index))}
              >
                ×
              </button>
            ) : (
              <span aria-hidden="true" />
            )}
          </li>
        ))}
      </ol>

      {canDecide && (
        <button
          type="button"
          className="plan-add"
          onClick={() => setSteps((current) => [...current, blankStep(defaultTarget)])}
        >
          + Add step
        </button>
      )}

      <div className="plan-feedback">
        <label className="plan-feedback-label" htmlFor="plan-feedback">
          Feedback for the team <span className="mono">optional</span>
        </label>
        <textarea
          id="plan-feedback"
          value={feedback}
          onChange={(event) => setFeedback(event.target.value)}
          placeholder="Focus, skip, or de-prioritise an area…"
          maxLength={2000}
          disabled={!canDecide}
          rows={2}
        />
      </div>

      {pending && !gateOpen && (
        <p className="gate-hint">The plan is not open yet; wait for the run to reach the gate.</p>
      )}

      <div className="plan-actions">
        {canDecide && (
          <>
            <button
              type="button"
              className="btn btn-primary btn-small"
              onClick={() =>
                onDecision(
                  'approved',
                  reason,
                  steps
                    .filter((step) => step.rationale.trim())
                    .map((step) => {
                      const role = step.role?.trim().toLowerCase()
                      const target = step.target?.trim() || defaultTarget || 'in-scope target'
                      const isWebTarget =
                        target.startsWith('http://') ||
                        target.startsWith('https://') ||
                        defaultTarget.startsWith('http://') ||
                        defaultTarget.startsWith('https://')
                      return {
                        ...step,
                        target,
                        action:
                          step.action?.trim() ||
                          (role === 'discovery' || role === 'validation' || isWebTarget
                            ? 'curl_request'
                            : 'nmap_scan'),
                      }
                    }),
                  feedback,
                )
              }
            >
              {busy ? 'Submitting…' : 'Approve plan'}
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-small"
              onClick={() => onDecision('rejected', feedback.trim() || 'Rejected from the mission desk')}
            >
              Reject
            </button>
          </>
        )}
      </div>
    </article>
  )
}

function ApprovalCard({
  approval,
  busy,
  gateOpen,
  settled,
  onDecision,
  onOpenEvidence,
}: {
  approval: Approval
  busy: boolean
  gateOpen: boolean
  settled: boolean
  onDecision: DecisionHandler
  onOpenEvidence: (evidenceId: number) => void
}) {
  const [reason, setReason] = useState('')
  const [copied, setCopied] = useState(false)
  const pending = approval.decision === 'pending'
  const role = approvalRole(approval)
  const plan = approvalPlan(approval)
  const target = approvalTarget(approval)
  const rationale = approvalRationale(approval)
  const review = approval.action === 'final_review'
  const facts = review ? finalReviewFacts(approval) : []
  const detail = approval.detail as Record<string, unknown>
  const hypothesisId: string | undefined =
    typeof detail.hypothesis_id === 'string' ? detail.hypothesis_id : undefined
  const expectedObservation: string | undefined =
    typeof detail.expected_observation === 'string'
      ? detail.expected_observation
      : undefined
  const wouldFalsify: string | undefined =
    typeof detail.would_falsify === 'string' ? detail.would_falsify : undefined
  const evidenceIds: number[] = Array.isArray(detail.evidence_ids)
    ? detail.evidence_ids.filter((id): id is number => typeof id === 'number')
    : []
  const batch = curlBatchProbes(approval.argv)
  const canDecide = pending && gateOpen && !settled && !busy

  const copyArgv = () => {
    navigator.clipboard.writeText(approval.argv.join(' '))
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1500)
  }

  const argvBlock = (
    <>
      <pre className="gate-argv" aria-label="Exact command">
        <span className="gate-prompt">$</span>{' '}
        <span className="gate-verb">{approval.argv[0]}</span>{' '}
        {approval.argv.slice(1).join(' ')}
      </pre>
      <button
        type="button"
        className="copy-argv"
        onClick={copyArgv}
        aria-label={copied ? 'Copied command' : 'Copy command'}
        title={copied ? 'Copied' : 'Copy command'}
        disabled={busy}
      >
        {copied ? (
          <Check size={18} strokeWidth={1.5} aria-hidden="true" />
        ) : (
          <Copy size={18} strokeWidth={1.5} aria-hidden="true" />
        )}
      </button>
    </>
  )

  return (
    <article
      className="gate-card"
      data-decision={approval.decision}
      aria-label={`${actionLabel(approval.action)} approval`}
    >
      <header className="gate-head">
        <div className="gate-heading">
          <span className="gate-stamp" aria-hidden="true" />
          <div>
            <p className="gate-kind">
              {pending ? 'Action approval' : 'Approval record'}
            </p>
            <h3>{actionLabel(approval.action)}</h3>
          </div>
        </div>
        <span className="gate-decision mono">{approval.decision}</span>
      </header>

      <div className="gate-meta">
        {role && <RoleTag role={role} />}
        {target && <span className="mono">{target}</span>}
        <time className="mono" dateTime={approval.requested_at}>
          {formatClock(approval.requested_at)}
        </time>
      </div>

      {review ? (
        <p className="gate-why">
          {facts.length
            ? facts.join(' · ')
            : 'The final digest is recorded on the approval.'}
        </p>
      ) : (
        rationale && (
          <div className="gate-why">
            <MarkdownText text={rationale} />
          </div>
        )
      )}

      {hypothesisId && (
        <p className="gate-meta-line">
          <span className="mono gate-meta-label">Hypothesis</span>{' '}
          <span className="mono">{String(hypothesisId)}</span>
        </p>
      )}

      {expectedObservation && (
        <p className="gate-meta-line">
          <span className="mono gate-meta-label">Expected observation</span>{' '}
          <span>{String(expectedObservation)}</span>
        </p>
      )}

      {wouldFalsify && (
        <p className="gate-meta-line">
          <span className="mono gate-meta-label">Would falsify</span>{' '}
          <span>{String(wouldFalsify)}</span>
        </p>
      )}

      {evidenceIds.length > 0 && (
        <div className="gate-meta-line">
          <span className="mono gate-meta-label">Evidence</span>
          {evidenceIds.map((id) => (
            <button
              key={id}
              type="button"
              className="evidence-chip"
              onClick={() => onOpenEvidence(id)}
              title={`Inspect evidence #${id}`}
            >
              #{id}
            </button>
          ))}
        </div>
      )}

      {batch && (
        <div className="gate-batch">
          <p className="gate-batch-note">
            <span className="mono">{batch.length}</span> independent read-only
            request{batch.length === 1 ? '' : 's'} · one approval
          </p>
          <ol className="gate-plan gate-batch-list">
            {batch.map((probe, index) => (
              <li key={`${probe.method}-${probe.url}-${index}`}>
                <span className="mono gate-batch-method">{probe.method}</span>
                <span className="mono" title={probe.url}>
                  {probe.path}
                </span>
              </li>
            ))}
          </ol>
        </div>
      )}

      {plan.length > 1 && (
        <ol className="gate-plan">
          {plan.map((step) => (
            <li key={`${step.action}-${step.target}`}>
              <span className="mono">{actionLabel(step.action)}</span>
              <span className="mono">{step.target}</span>
              {step.rationale && <p>{step.rationale}</p>}
            </li>
          ))}
        </ol>
      )}

      {approval.argv.length > 0 &&
        (batch ? (
          <details className="gate-argv-wrap">
            <summary className="gate-argv-summary">Exact MCP argv</summary>
            {argvBlock}
          </details>
        ) : (
          <div className="gate-argv-wrap">{argvBlock}</div>
        ))}

      {!pending && (
        <p className="gate-outcome">
          {approval.decision === 'approved' ? 'Approved' : 'Rejected'}
          {approval.actor ? ` by ${approval.actor}` : ''}
          {approval.reason ? ` — ${approval.reason}` : ''}
        </p>
      )}

      {pending && !gateOpen && (
        <p className="gate-hint">
          The role is still working; the approval card opens when it reaches the action.
        </p>
      )}

      {pending && gateOpen && !settled && !busy && (
        <div className="gate-reason">
          <label className="sr-only" htmlFor={`approval-reason-${approval.id}`}>
            Reason for decision
          </label>
          <textarea
            id={`approval-reason-${approval.id}`}
            className="gate-reason-input"
            rows={2}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Reason for your decision (e.g. why rejected or guidance)…"
            maxLength={500}
          />
        </div>
      )}

      {pending && gateOpen && (
        <div className="gate-actions">
          <button
            type="button"
            className="btn btn-primary btn-small"
            onClick={() => onDecision('approved', reason)}
            disabled={!canDecide}
          >
            {busy ? 'Submitting…' : 'Approve'}
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-small"
            onClick={() => onDecision('rejected', reason)}
            disabled={!canDecide}
          >
            Reject
          </button>
          <span className="gate-hint">
            Approving runs this exact command once.
          </span>
        </div>
      )}
    </article>
  )
}

function FindingCard({
  finding,
  evidence,
}: {
  finding: Finding
  evidence: Evidence[]
}) {
  const first = evidence[0]

  return (
    <article className="finding-card">
      <header className="finding-card-head">
        <SeverityMark severity={finding.severity} />
        <span className="finding-card-status mono">{finding.status}</span>
      </header>

      <h3>{finding.title}</h3>
      <p className="finding-card-where mono">
        {finding.asset}
        {finding.endpoint ?? ''} · {finding.confidence.toFixed(2)} confidence
      </p>

      {first?.excerpt ? (
        <blockquote className="finding-card-excerpt">
          {first.excerpt.length > 280
            ? `${first.excerpt.slice(0, 280)}…`
            : first.excerpt}
        </blockquote>
      ) : (
        <p className="finding-card-empty">
          No evidence excerpt is attached to this finding.
        </p>
      )}

      {evidence.length > 1 && (
        <details className="turn-details">
          <summary>
            {evidence.length} evidence row{evidence.length === 1 ? '' : 's'}
          </summary>
          <ul className="evidence-locators">
            {evidence.map((row) => (
              <li key={row.id}>
                <span className="mono">
                  {String(row.locator.tool ?? 'evidence')} · #{row.id}
                </span>
                <pre>{JSON.stringify(row.locator, null, 2)}</pre>
              </li>
            ))}
          </ul>
        </details>
      )}
    </article>
  )
}

function ReportTurn({ detail }: { detail: AssessmentDetail }) {
  return (
    <article className="report-card">
      <header>
        <span className="turn-square" aria-hidden="true" />
        <h3>Report written</h3>
        <StatusMark status={detail.status} />
      </header>
      <p className="report-card-path mono">{detail.report_path}</p>
      <p className="report-card-hash mono">
        sha256 {shortHash(detail.report_sha256, 20)}
      </p>
      <a
        className="report-link"
        href={`/api/assessments/${detail.id}/report`}
        download
      >
        Download report
      </a>
    </article>
  )
}

function NoteTurn({
  entry,
}: {
  entry: Extract<ThreadEntry, { kind: 'note' }>
}) {
  return (
    <p className="turn-note" data-error={entry.error}>
      <time className="mono" dateTime={entry.at}>
        {formatClock(entry.at)}
      </time>
      <span>{entry.text}</span>
    </p>
  )
}

function StepTurn({
  entry,
}: {
  entry: Extract<ThreadEntry, { kind: 'step' }>
}) {
  const step = entry.step
  const failed =
    step.status === 'failed' ||
    step.status === 'timeout' ||
    step.status === 'blocked'
  const status = step.status === 'running' ? 'running' : step.status
  const exit = step.exit_code !== null ? ` · exit ${step.exit_code}` : ''
  const batch = curlBatchProbes(step.argv)

  return (
    <p className="turn-note turn-step" data-error={failed}>
      <time className="mono" dateTime={entry.at}>
        {formatClock(entry.at)}
      </time>
      <span>
        <span className="mono">{actionLabel(step.action)}</span>
        {batch ? ` · ${batch.length} requests` : ''}
        {step.target ? ` on ${step.target}` : ''} · {status}
        {exit}
        {step.error ? ` — ${step.error}` : ''}
      </span>
    </p>
  )
}

function suggestionsFor(mission: MissionView): string[] {
  if (mission.pendingApproval) {
    return ['Explain this action', 'What is left?', 'What happens if I reject?']
  }
  if (mission.running) {
    return ['What is the status?', 'Why this step?', 'Stop after this step']
  }
  if (mission.counts.total > 0) {
    return [
      'Summarize the findings',
      'What should I fix first?',
      'What is still unverified?',
    ]
  }
  return [
    'Map the attack surface and exposed endpoints',
    'Enumerate services and check authentication',
    'What will you do first?',
  ]
}

type DeskTab = 'now' | 'dashboard'

function ArtifactsView({
  detail,
  highlightedEvidenceId,
}: {
  detail: AssessmentDetail
  highlightedEvidenceId: number | null
}) {
  const [filter, setFilter] = useState('')
  const q = filter.trim().toLowerCase()

  const steps = detail.steps.filter((step) => {
    if (!q) return true
    return (
      step.action.toLowerCase().includes(q) ||
      step.argv.join(' ').toLowerCase().includes(q) ||
      step.status.toLowerCase().includes(q) ||
      (step.error ?? '').toLowerCase().includes(q)
    )
  })

  const evidence = detail.evidence.filter((row) => {
    if (!q) return true
    return (
      `#${row.id}`.includes(q) ||
      row.excerpt.toLowerCase().includes(q) ||
      JSON.stringify(row.locator).toLowerCase().includes(q)
    )
  })

  return (
    <div className="artifact-section">
      <div className="artifact-toolbar">
        <input
          type="search"
          className="rail-search"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter steps, commands, or evidence…"
          aria-label="Filter artifacts and steps"
        />
      </div>

      <section className="artifact-section" aria-label="Evidence artifacts">
        <h3 className="artifact-heading">
          Evidence <span className="mono">{evidence.length}</span>
        </h3>
        {evidence.length === 0 ? (
          <p className="empty">No evidence recorded yet.</p>
        ) : (
          <div className="artifact-list">
            {evidence.map((row) => (
              <article
                key={row.id}
                id={`artifact-evidence-${row.id}`}
                className={
                  highlightedEvidenceId === row.id
                    ? 'artifact-card artifact-highlight'
                    : 'artifact-card'
                }
              >
                <header className="artifact-head">
                  <span className="mono">evidence #{pad(row.id)}</span>
                  {row.step_id !== null && (
                    <span className="mono">step #{pad(row.step_id)}</span>
                  )}
                  <time className="mono" dateTime={row.created_at}>
                    {formatClock(row.created_at)}
                  </time>
                </header>
                {row.excerpt && (
                  <pre className="artifact-pre">{row.excerpt}</pre>
                )}
                <details className="artifact-locator">
                  <summary className="mono">Locator metadata</summary>
                  <pre className="artifact-pre">
                    {JSON.stringify(row.locator, null, 2)}
                  </pre>
                </details>
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="artifact-section" aria-label="Executed steps">
        <h3 className="artifact-heading">
          Executed steps <span className="mono">{steps.length}</span>
        </h3>
        {steps.length === 0 ? (
          <p className="empty">No tool steps executed yet.</p>
        ) : (
          <div className="artifact-list">
            {steps.map((step) => (
              <article key={step.id} className="artifact-card">
                <header className="artifact-head">
                  <span className="mono">step #{pad(step.id)}</span>
                  <span>{actionLabel(step.action)}</span>
                  <span className="mono">{step.status}</span>
                  {step.exit_code !== null && (
                    <span className="mono">exit {step.exit_code}</span>
                  )}
                </header>
                {step.argv.length > 0 && (
                  <pre className="artifact-pre">$ {step.argv.join(' ')}</pre>
                )}
                {step.output_path && (
                  <p className="artifact-meta mono">
                    artifact: {step.output_path}
                    {step.output_sha256
                      ? ` · sha256 ${shortHash(step.output_sha256, 16)}`
                      : ''}
                  </p>
                )}
                {step.error && (
                  <p className="artifact-error mono">{step.error}</p>
                )}
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}

function DashboardView({
  detail,
  mission,
  highlightedEvidenceId,
}: {
  detail: AssessmentDetail
  mission: MissionView
  highlightedEvidenceId: number | null
}) {
  return (
    <div className="desk-tab-panel">
      <div className="dash-stats" aria-label="Mission summary">
        <div className="dash-stat">
          <span className="dash-stat-label">Confirmed</span>
          <span className="dash-stat-value mono">{mission.counts.confirmed}</span>
        </div>
        <div className="dash-stat">
          <span className="dash-stat-label">Suspected</span>
          <span className="dash-stat-value mono">{mission.counts.suspected}</span>
        </div>
        <div className="dash-stat">
          <span className="dash-stat-label">Steps</span>
          <span className="dash-stat-value mono">{detail.steps.length}</span>
        </div>
        <div className="dash-stat">
          <span className="dash-stat-label">Evidence</span>
          <span className="dash-stat-value mono">{detail.evidence.length}</span>
        </div>
        <div className="dash-stat">
          <span className="dash-stat-label">Risk</span>
          <span className="dash-stat-value mono">
            {detail.risk_score === null
              ? '—'
              : `${detail.risk_score.toFixed(1)}/10`}
          </span>
        </div>
        {detail.report_path && (
          <a
            className="btn btn-primary btn-small dash-report-btn"
            href={`/api/assessments/${detail.id}/report`}
            download
          >
            Download PDF
          </a>
        )}
      </div>

      <section className="artifact-section" aria-label="Findings">
        <h3 className="artifact-heading">
          Findings <span className="mono">{detail.findings.length}</span>
        </h3>
        <FindingLedger
          findings={detail.findings}
          evidence={detail.evidence}
        />
      </section>

      <ArtifactsView
        detail={detail}
        highlightedEvidenceId={highlightedEvidenceId}
      />
    </div>
  )
}

export function MissionConversation({
  detail,
  mission,
  messages,
  busy,
  gateOpen,
  settledApprovalId,
  scanning,
  onSend,
  onDecision,
  onRun,
  onStop,
  onScan,
}: {
  detail: AssessmentDetail
  mission: MissionView
  messages: LocalMessage[]
  busy: boolean
  gateOpen: boolean
  settledApprovalId: number | null
  scanning: boolean
  onSend: (text: string) => Promise<boolean> | boolean | void
  onDecision: DecisionHandler
  onRun: () => void
  onStop?: () => void
  onScan: () => void
}) {
  const [draft, setDraft] = useState('')
  const [tab, setTab] = useState<DeskTab>('now')
  const [highlightedEvidenceId, setHighlightedEvidenceId] = useState<
    number | null
  >(null)
  const [stickToBottom, setStickToBottom] = useState(true)
  const threadRef = useRef<HTMLDivElement>(null)

  const entries = useMemo(() => {
    const localOperator = new Set(
      messages
        .filter((message) => message.role === 'operator')
        .map((message) => message.text.trim()),
    )
    const localEntries: ThreadEntry[] = messages.map((message) =>
      message.role === 'operator'
        ? {
            kind: 'operator',
            id: message.id,
            at: message.at,
            text: message.text,
          }
        : {
            kind: 'assistant',
            id: message.id,
            at: message.at,
            text: message.text,
          },
    )
    const server = buildThread(detail, mission).filter(
      (entry) =>
        entry.kind !== 'operator' || !localOperator.has(entry.text.trim()),
    )
    const combined = [...server, ...localEntries].sort((a, b) => {
      const left = Date.parse(a.at)
      const right = Date.parse(b.at)
      return (
        (Number.isFinite(left) ? left : 0) -
        (Number.isFinite(right) ? right : 0)
      )
    })
    const seen = new Set<string>()
    return combined.filter((entry) => {
      if (seen.has(entry.id)) return false
      seen.add(entry.id)
      return true
    })
  }, [detail, mission, messages])

  const scrollToBottom = (force = false) => {
    const node = threadRef.current
    if (!node) return
    if (force || stickToBottom) {
      node.scrollTop = node.scrollHeight
    }
  }

  const handleThreadScroll = () => {
    const node = threadRef.current
    if (!node) return
    const distanceFromBottom =
      node.scrollHeight - node.scrollTop - node.clientHeight
    setStickToBottom(distanceFromBottom < 64)
  }

  // New message arrived (optimistic or via SSE): follow only if near bottom.
  useEffect(() => {
    scrollToBottom()
  }, [entries.length, messages.length, detail.status, mission.pendingApproval?.id])

  // Keep the thread scrolled while the run is actively submitting.
  useEffect(() => {
    if (busy) scrollToBottom()
  }, [busy])

  async function submit(event?: FormEvent) {
    event?.preventDefault()
    const text = draft.trim()
    if (!text || busy) return
    const ok = await onSend(text)
    if (ok !== false) {
      setDraft('')
    }
  }

  function openEvidence(evidenceId: number) {
    setHighlightedEvidenceId(evidenceId)
    setTab('dashboard')
    window.setTimeout(() => {
      document
        .getElementById(`artifact-evidence-${evidenceId}`)
        ?.scrollIntoView({ behavior: 'smooth', block: 'center' })
    }, 50)
  }

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (
      event.key === 'Enter' &&
      !event.shiftKey &&
      !event.nativeEvent.isComposing
    ) {
      event.preventDefault()
      submit()
    }
  }

  const suggestions = suggestionsFor(mission)
  const placeholder = mission.pendingApproval
    ? 'Ask about the open approval'
    : mission.running
      ? 'Ask for status or explain a step'
      : mission.runId
        ? 'Ask for a summary or start again'
        : 'Set the goal for this run'

  // One state line replaces the old hint paragraph + progress block. Every
  // "what is happening now" signal is owned by this line.
  const activeRole = mission.activeRole
  const activeView = activeRole
    ? mission.roles.find((role) => role.name === activeRole)
    : undefined
  const working = mission.running && !mission.gateOpen
  let stateLabel: string
  let stateDetail: string
  if (mission.pendingApproval) {
    stateLabel = `Waiting for your decision · ${actionLabel(mission.pendingApproval.action)}`
    stateDetail = 'approval gate'
  } else if (detail.status === 'awaiting_plan') {
    stateLabel = 'Plan ready for review'
    stateDetail = 'plan gate'
  } else if (detail.status === 'reporting') {
    stateLabel = 'Writing the report'
    stateDetail = 'reporting'
  } else if (!mission.running) {
    stateLabel = `Run closed · ${detail.status.replaceAll('_', ' ')}`
    stateDetail = ''
  } else if (activeRole && activeView) {
    stateLabel = `${ROLE_INFO[activeRole].label} working`
    stateDetail = activeView.turnCap
      ? `turn ${activeView.turns}/${activeView.turnCap}${activeView.capReached ? ' · cap reached' : ''}`
      : `turn ${activeView.turns}`
  } else {
    stateLabel = 'Supervisor choosing next role'
    stateDetail = 'routing'
  }
  const showProgress = working && Boolean(activeRole)

  return (
    <section className="conversation" aria-label="Mission conversation">
      <header className="conversation-head">
        <div className="conversation-title-row">
          <h1>{detail.title}</h1>
          <StatusMark status={detail.status} />
        </div>

        <p className="conversation-objective">
          {detail.request || 'No objective recorded for this mission.'}
        </p>

        <dl className="conversation-meta">
          <div>
            <dt>Mission</dt>
            <dd className="mono">#{pad(detail.id)}</dd>
          </div>
          <div>
            <dt>Target</dt>
            <dd className="mono">{detail.targets.join(' · ') || 'none'}</dd>
          </div>
          <div>
            <dt>Ports</dt>
            <dd className="mono">
              {detail.ports.length ? detail.ports.join(', ') : 'default'}
            </dd>
          </div>
          <div>
            <dt>Risk</dt>
            <dd className="mono">
              {detail.risk_score === null
                ? 'not scored'
                : `${detail.risk_score.toFixed(1)} / 10`}
            </dd>
          </div>
          <div>
            <dt>Opened</dt>
            <dd className="mono">{formatDate(detail.created_at)}</dd>
          </div>
        </dl>

        <div className="conversation-actions">
          <div className="conversation-buttons">
            <button
              type="button"
              className="btn btn-primary btn-small"
              onClick={onRun}
              disabled={mission.running || busy}
            >
              {mission.running
                ? 'Run in progress'
                : mission.runId
                  ? 'Run again'
                  : 'Begin recon'}
            </button>
            {mission.running && (
              <button
                type="button"
                className="btn btn-oxide btn-small"
                onClick={onStop}
                disabled={busy}
              >
                Stop run
              </button>
            )}
            <button
              type="button"
              className="btn btn-ghost btn-small"
              onClick={onScan}
              disabled={busy || mission.running}
            >
              {scanning ? 'nmap running…' : 'Manual nmap'}
            </button>
          </div>
        </div>

        <div className="mission-progress" role="status" aria-live="polite">
          <div className="mission-progress-head">
            <span className="mission-progress-label">
              {showProgress && (
                <span className="mission-progress-dot" aria-hidden="true" />
              )}
              {stateLabel}
            </span>
            {stateDetail && (
              <span className="mission-progress-phase mono">{stateDetail}</span>
            )}
          </div>
          {showProgress && (
            <div className="mission-progress-track" aria-hidden="true">
              <span className="mission-progress-fill" />
            </div>
          )}
        </div>

        <nav className="desk-tabs" aria-label="Mission views" role="tablist">
          <button
            type="button"
            role="tab"
            className="desk-tab"
            aria-selected={tab === 'now'}
            onClick={() => setTab('now')}
          >
            Now
          </button>
          <button
            type="button"
            role="tab"
            className="desk-tab"
            aria-selected={tab === 'dashboard'}
            onClick={() => setTab('dashboard')}
          >
            Dashboard
            <span className="desk-tab-count mono">
              {detail.findings.length} · {detail.steps.length}
            </span>
          </button>
        </nav>
      </header>

      {tab === 'dashboard' ? (
        <DashboardView
          detail={detail}
          mission={mission}
          highlightedEvidenceId={highlightedEvidenceId}
        />
      ) : (
        <>
          <div
            className="thread-scroll"
            ref={threadRef}
            onScroll={handleThreadScroll}
            role="log"
            aria-label="Mission messages and evidence"
          >
        {entries.map((entry) => {
          switch (entry.kind) {
            case 'operator':
              return <OperatorTurn key={entry.id} entry={entry} />
            case 'assistant':
              return <AssistantTurn key={entry.id} entry={entry} />
            case 'role':
              return <RoleTurn key={entry.id} entry={entry} />
            case 'handoff':
              return <HandoffTurn key={entry.id} handoff={entry.handoff} />
            case 'approval':
              if (entry.approval.action === 'initial_plan') {
                return (
                  <div className="gate-wrap" key={entry.id}>
                    <PlanCard
                      approval={entry.approval}
                      busy={busy}
                      gateOpen={
                        gateOpen && mission.pendingApproval?.id === entry.approval.id
                      }
                      settled={
                        settledApprovalId !== null &&
                        settledApprovalId === entry.approval.id
                      }
                      onDecision={onDecision}
                    />
                  </div>
                )
              }
              return (
                <div className="gate-wrap" key={entry.id}>
                  <ApprovalCard
                    approval={entry.approval}
                    busy={busy}
                    gateOpen={
                      gateOpen && mission.pendingApproval?.id === entry.approval.id
                    }
                    settled={
                      settledApprovalId !== null &&
                      settledApprovalId === entry.approval.id
                    }
                    onDecision={onDecision}
                    onOpenEvidence={openEvidence}
                  />
                </div>
              )
            case 'finding':
              return (
                <div className="finding-wrap" key={entry.id}>
                  <FindingCard
                    finding={entry.finding}
                    evidence={entry.evidence}
                  />
                </div>
              )
            case 'step':
              return <StepTurn key={entry.id} entry={entry} />
            case 'report':
              return <ReportTurn key={entry.id} detail={entry.detail} />
            case 'note':
              return <NoteTurn key={entry.id} entry={entry} />
          }
        })}

        {busy && (
          <p className="desk-working" role="status">
            <span className="desk-working-mark" aria-hidden="true" />
            Submitting to the desk…
          </p>
        )}

        {!busy && mission.running && !mission.gateOpen && (
          <p className="desk-working desk-working-live" role="status">
            <span className="desk-working-mark" aria-hidden="true" />
            {mission.activeRole
              ? `${ROLE_INFO[mission.activeRole].label} is working…`
              : 'Agent is working…'}
            <span className="desk-working-meta mono">
              {detail.steps.length} action{detail.steps.length === 1 ? '' : 's'} ·{' '}
              {detail.findings.length} finding
              {detail.findings.length === 1 ? '' : 's'}
            </span>
          </p>
        )}

        {!stickToBottom && (
          <button
            type="button"
            className="jump-latest"
            onClick={() => {
              setStickToBottom(true)
              scrollToBottom(true)
            }}
          >
            <ArrowDown size={13} strokeWidth={1.75} aria-hidden="true" />
            Jump to latest
          </button>
        )}
      </div>

      <div className="composer">
        <div className="suggestions" aria-label="Suggested prompts">
          {suggestions.map((suggestion) => (
            <button
              key={suggestion}
              type="button"
              className="suggestion"
              onClick={() => onSend(suggestion)}
              disabled={busy}
            >
              {suggestion}
            </button>
          ))}
        </div>

        <form className="composer-form" onSubmit={submit}>
          <label className="sr-only" htmlFor="composer-input">
            Message the desk
          </label>
          <textarea
            id="composer-input"
            rows={1}
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={placeholder}
            spellCheck={false}
          />
          <button
            type="submit"
            className="composer-send"
            disabled={busy || !draft.trim()}
            aria-label="Send message"
            title="Send message"
          >
            <ArrowUp size={18} strokeWidth={1.5} aria-hidden="true" />
          </button>
        </form>

        <div className="composer-foot">
          <span>Enter to send · Shift+Enter for a new line</span>
          <span>
            {mission.pendingApproval
              ? 'Decision required'
              : mission.running
                ? 'Run active'
                : 'Desk ready'}
          </span>
        </div>
      </div>
        </>
      )}
    </section>
  )
}
