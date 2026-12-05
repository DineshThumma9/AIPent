import { useMemo, useState } from 'react'
import { Download, LayoutGrid, List, Plus } from 'lucide-react'
import { formatDate, pad } from '../lib/format'
import type { Assessment } from '../lib/schemas'
import { StatusMark } from './StatusMark'

const ACTIVE_STATUSES = new Set([
  'running',
  'awaiting_approval',
  'awaiting_plan',
  'reporting',
  'queued',
])

type StatusFilter = 'all' | 'active' | 'completed' | 'pdf'
type LayoutMode = 'rows' | 'boxes'

export function CasesDashboard({
  items,
  selectedId,
  onOpenCase,
  onNewCase,
}: {
  items: Assessment[]
  selectedId: number | null
  onOpenCase: (id: number) => void
  onNewCase: () => void
}) {
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [layout, setLayout] = useState<LayoutMode>('rows')

  const counts = useMemo(() => {
    let active = 0
    let completed = 0
    let withPdf = 0
    for (const item of items) {
      if (ACTIVE_STATUSES.has(item.status)) active += 1
      if (item.status === 'completed') completed += 1
      if (item.report_path) withPdf += 1
    }
    return { total: items.length, active, completed, withPdf }
  }, [items])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return items.filter((item) => {
      if (statusFilter === 'active' && !ACTIVE_STATUSES.has(item.status)) {
        return false
      }
      if (statusFilter === 'completed' && item.status !== 'completed') {
        return false
      }
      if (statusFilter === 'pdf' && !item.report_path) {
        return false
      }
      if (!q) return true
      return (
        item.title.toLowerCase().includes(q) ||
        item.status.toLowerCase().includes(q) ||
        item.targets.some((t) => t.toLowerCase().includes(q)) ||
        `#${pad(item.id)}`.includes(q)
      )
    })
  }, [items, query, statusFilter])

  return (
    <section className="cases-dash" aria-label="Cases dashboard">
      <header className="cases-head">
        <div>
          <h1>Cases</h1>
          <p className="cases-sub">
            All assessment sessions, targets, and generated PDF reports.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary btn-small"
          onClick={onNewCase}
        >
          <Plus size={14} strokeWidth={1.75} aria-hidden="true" />
          New case
        </button>
      </header>

      <div className="cases-toolbar">
        <div className="cases-filters" role="group" aria-label="Filter by status">
          <button
            type="button"
            className="cases-chip"
            aria-pressed={statusFilter === 'all'}
            onClick={() => setStatusFilter('all')}
          >
            All <span className="mono">{counts.total}</span>
          </button>
          <button
            type="button"
            className="cases-chip"
            aria-pressed={statusFilter === 'active'}
            onClick={() => setStatusFilter('active')}
          >
            Active <span className="mono">{counts.active}</span>
          </button>
          <button
            type="button"
            className="cases-chip"
            aria-pressed={statusFilter === 'completed'}
            onClick={() => setStatusFilter('completed')}
          >
            Completed <span className="mono">{counts.completed}</span>
          </button>
          <button
            type="button"
            className="cases-chip"
            aria-pressed={statusFilter === 'pdf'}
            onClick={() => setStatusFilter('pdf')}
          >
            PDF ready <span className="mono">{counts.withPdf}</span>
          </button>
        </div>

        <div className="cases-controls">
          <input
            type="search"
            className="rail-search cases-search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by title, target, #id, status…"
            aria-label="Filter cases"
          />

          <div className="cases-layout-toggle" role="group" aria-label="View mode">
            <button
              type="button"
              className="cases-layout-btn"
              aria-pressed={layout === 'rows'}
              onClick={() => setLayout('rows')}
              title="Rows view"
            >
              <List size={14} strokeWidth={1.75} aria-hidden="true" />
              Rows
            </button>
            <button
              type="button"
              className="cases-layout-btn"
              aria-pressed={layout === 'boxes'}
              onClick={() => setLayout('boxes')}
              title="Boxes view"
            >
              <LayoutGrid size={14} strokeWidth={1.75} aria-hidden="true" />
              Boxes
            </button>
          </div>
        </div>
      </div>

      {filtered.length === 0 ? (
        <p className="empty">
          {items.length === 0
            ? 'No cases yet. Open a new case to begin.'
            : 'No cases match that filter.'}
        </p>
      ) : layout === 'rows' ? (
        <div className="cases-table-wrap">
          <table className="cases-table">
            <thead>
              <tr>
                <th>Case</th>
                <th>Status</th>
                <th>Target</th>
                <th>Ports</th>
                <th>Risk</th>
                <th>Opened</th>
                <th className="cases-col-actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((item) => {
                const isCurrent = item.id === selectedId
                return (
                  <tr key={item.id} data-current={isCurrent}>
                    <td>
                      <div className="case-row-title">
                        <span className="case-id mono">#{pad(item.id)}</span>
                        <span>{item.title}</span>
                      </div>
                    </td>
                    <td>
                      <StatusMark status={item.status} />
                    </td>
                    <td className="mono">
                      {item.targets.length ? item.targets.join(', ') : 'none'}
                    </td>
                    <td className="mono">
                      {item.ports.length ? item.ports.join(', ') : 'default'}
                    </td>
                    <td className="mono">
                      {item.risk_score === null
                        ? '—'
                        : `${item.risk_score.toFixed(1)}/10`}
                    </td>
                    <td className="mono">{formatDate(item.created_at)}</td>
                    <td className="cases-col-actions">
                      <div className="case-row-actions">
                        <button
                          type="button"
                          className={
                            isCurrent
                              ? 'btn btn-primary btn-small'
                              : 'btn btn-ghost btn-small'
                          }
                          onClick={() => onOpenCase(item.id)}
                        >
                          {isCurrent ? 'Current' : 'Open'}
                        </button>
                        {item.report_path ? (
                          <a
                            className="btn btn-ghost btn-small case-pdf-btn"
                            href={`/api/assessments/${item.id}/report`}
                            download
                            title="Download PDF report"
                          >
                            <Download size={13} strokeWidth={1.75} aria-hidden="true" />
                            PDF
                          </a>
                        ) : (
                          <span className="case-no-pdf mono">—</span>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="cases-grid">
          {filtered.map((item) => {
            const isCurrent = item.id === selectedId
            const isActive = ACTIVE_STATUSES.has(item.status)
            return (
              <article
                key={item.id}
                className="case-card"
                data-current={isCurrent}
                data-active={isActive}
              >
                <div className="case-card-top">
                  <span className="case-id mono">#{pad(item.id)}</span>
                  <StatusMark status={item.status} />
                </div>

                <h2 className="case-title">{item.title}</h2>
                {item.request && item.request !== item.title && (
                  <p className="case-request">{item.request}</p>
                )}

                <dl className="case-meta">
                  <div>
                    <dt>Target</dt>
                    <dd className="mono">
                      {item.targets.length ? item.targets.join(', ') : 'none'}
                    </dd>
                  </div>
                  <div>
                    <dt>Ports</dt>
                    <dd className="mono">
                      {item.ports.length ? item.ports.join(', ') : 'default'}
                    </dd>
                  </div>
                  <div>
                    <dt>Risk</dt>
                    <dd className="mono">
                      {item.risk_score === null
                        ? '—'
                        : `${item.risk_score.toFixed(1)}/10`}
                    </dd>
                  </div>
                  <div>
                    <dt>Opened</dt>
                    <dd className="mono">{formatDate(item.created_at)}</dd>
                  </div>
                </dl>

                <div className="case-actions">
                  <button
                    type="button"
                    className={
                      isCurrent
                        ? 'btn btn-primary btn-small'
                        : 'btn btn-ghost btn-small'
                    }
                    onClick={() => onOpenCase(item.id)}
                  >
                    {isCurrent ? 'Current session' : 'Open session'}
                  </button>

                  {item.report_path ? (
                    <a
                      className="btn btn-ghost btn-small case-pdf-btn"
                      href={`/api/assessments/${item.id}/report`}
                      download
                    >
                      <Download size={13} strokeWidth={1.75} aria-hidden="true" />
                      Download PDF
                    </a>
                  ) : (
                    <span className="case-no-pdf mono">No PDF</span>
                  )}
                </div>
              </article>
            )
          })}
        </div>
      )}
    </section>
  )
}
