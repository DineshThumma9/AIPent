import { useEffect, useMemo, useRef, useState } from 'react'
import { PanelLeftClose, PanelLeftOpen, Plus } from 'lucide-react'
import { pad } from '../lib/format'
import type { Assessment, AssessmentInput } from '../lib/schemas'
import { StatusMark } from './StatusMark'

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
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return items
    return items.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.status.toLowerCase().includes(q) ||
        `#${pad(item.id)}`.includes(q),
    )
  }, [items, query])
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
      ) : filtered.length === 0 ? (
        <p className="rail-empty">No matching missions.</p>
      ) : (
        <ol className="rail-list">
          {filtered.map((item) => (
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

      <p className="rail-note">
        Only listed targets are contacted. Every action waits for approval
        and is recorded with its command, artifact and SHA-256.
      </p>
    </aside>
  )
}
