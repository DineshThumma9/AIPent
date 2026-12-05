import { useEffect, useMemo, useRef, useState } from 'react'
import { PanelLeftClose, PanelLeftOpen, Plus } from 'lucide-react'
import { pad } from '../lib/format'
import type { Assessment, AssessmentInput } from '../lib/schemas'
import { StatusMark } from './StatusMark'

const ACTIVE_STATUSES = new Set([
  'running',
  'awaiting_approval',
  'awaiting_plan',
  'reporting',
  'queued',
])

export function AssessmentRail({
  items,
  selectedId,
  creatingNew = false,
  collapsed = false,
  onToggleCollapse,
  onSelect,
  onNewMission,
}: {
  items: Assessment[]
  selectedId: number | null
  creatingNew?: boolean
  collapsed?: boolean
  onToggleCollapse?: () => void
  onSelect: (id: number) => void
  onNewMission: () => void
  onCreate: (input: AssessmentInput) => Promise<void>
}) {
  const [query, setQuery] = useState('')
  const searchRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        if (collapsed && onToggleCollapse) {
          onToggleCollapse()
        }
        window.setTimeout(() => searchRef.current?.focus(), 0)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [collapsed, onToggleCollapse])
  const currentItems = useMemo(
    () =>
      items.filter(
        (item) => item.id === selectedId || ACTIVE_STATUSES.has(item.status),
      ),
    [items, selectedId],
  )

  const historyItems = useMemo(() => {
    const currentIds = new Set(currentItems.map((item) => item.id))
    const q = query.trim().toLowerCase()
    return items.filter((item) => {
      if (currentIds.has(item.id)) return false
      if (!q) return true
      return (
        item.title.toLowerCase().includes(q) ||
        item.status.toLowerCase().includes(q) ||
        `#${pad(item.id)}`.includes(q)
      )
    })
  }, [items, currentItems, query])
  if (collapsed) {
    return (
      <aside className="rail rail-collapsed" aria-label="Missions">
        <div className="rail-collapsed-content">
          <button
            type="button"
            className="rail-toggle-btn"
            onClick={onToggleCollapse}
            title="Expand mission rail"
            aria-label="Expand mission rail"
          >
            <PanelLeftOpen size={16} strokeWidth={1.5} />
          </button>

          <span
            className="rail-collapsed-count mono"
            title={`${items.length} missions`}
          >
            {pad(items.length)}
          </span>

          <div className="rail-collapsed-list">
            {items.map((item) => (
              <button
                key={item.id}
                type="button"
                className="rail-collapsed-item"
                onClick={() => onSelect(item.id)}
                aria-current={item.id === selectedId ? 'true' : undefined}
                title={`#${pad(item.id)}: ${item.title} (${item.status})`}
              >
                <span className="mono">#{pad(item.id)}</span>
                <span className={`status-dot status-dot-${item.status}`} aria-hidden="true" />
              </button>
            ))}
          </div>

          <button
            type="button"
            className="rail-collapsed-new"
            onClick={onNewMission}
            title="New mission"
            aria-label="New mission"
          >
            <Plus size={14} strokeWidth={1.5} />
          </button>
        </div>
      </aside>
    )
  }

  return (
    <aside className="rail" aria-label="Missions">
      <div className="rail-head">
        <div className="rail-head-left">
          <h2>Missions</h2>
          <span className="rail-count mono">{pad(items.length)}</span>
        </div>
        <div className="rail-head-actions">
          <button
            type="button"
            className="rail-new-btn"
            onClick={onNewMission}
            aria-pressed={creatingNew}
            title="Open new mission brief"
          >
            <Plus size={13} strokeWidth={1.75} aria-hidden="true" />
            New
          </button>
          {onToggleCollapse && (
            <button
              type="button"
              className="rail-toggle-btn"
              onClick={onToggleCollapse}
              title="Collapse mission rail"
              aria-label="Collapse mission rail"
            >
              <PanelLeftClose size={15} strokeWidth={1.5} />
            </button>
          )}
        </div>
      </div>

      {items.length > 0 && (
        <input
          ref={searchRef}
          type="search"
          className="rail-search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter missions (Ctrl/⌘K)…"
          aria-label="Filter missions"
        />
      )}

      {items.length === 0 ? (
        <p className="rail-empty">No missions yet.</p>
      ) : (
        <>
          <section className="rail-section" aria-label="Now">
            <div className="rail-section-head">
              <span>Now</span>
              <span className="mono">{pad(currentItems.length)}</span>
            </div>
            {currentItems.length === 0 ? (
              <p className="rail-empty">No active mission.</p>
            ) : (
              <ol className="rail-list">
                {currentItems.map((item) => (
                  <li key={item.id}>
                    <button
                      type="button"
                      className="rail-item"
                      onClick={() => onSelect(item.id)}
                      aria-current={item.id === selectedId ? 'true' : undefined}
                    >
                      <span className="rail-id">#{pad(item.id)}</span>
                      <span className="rail-title">{item.title}</span>
                      <StatusMark status={item.status} />
                    </button>
                  </li>
                ))}
              </ol>
            )}
          </section>

          <details
            className="rail-history"
            open={query.trim().length > 0}
          >
            <summary className="rail-section-head">
              <span>History</span>
              <span className="mono">{pad(historyItems.length)}</span>
            </summary>
            {historyItems.length === 0 ? (
              <p className="rail-empty">No matching history.</p>
            ) : (
              <ol className="rail-list">
                {historyItems.map((item) => (
                  <li key={item.id}>
                    <button
                      type="button"
                      className="rail-item"
                      onClick={() => onSelect(item.id)}
                      aria-current={item.id === selectedId ? 'true' : undefined}
                    >
                      <span className="rail-id">#{pad(item.id)}</span>
                      <span className="rail-title">{item.title}</span>
                      <StatusMark status={item.status} />
                    </button>
                  </li>
                ))}
              </ol>
            )}
          </details>
        </>
      )}

      <p className="rail-note">
        Only listed targets are contacted. Every action waits for approval
        and is recorded with its command, artifact and SHA-256.
      </p>
    </aside>
  )
}
