import { useEffect, useMemo, useRef, useState } from 'react'
import { BriefWorkspace } from './components/BriefWorkspace'
import { CasesDashboard } from './components/CasesDashboard'
import { MissionConversation } from './components/MissionConversation'
import { MissionSide } from './components/MissionSide'
import { TopBar } from './components/TopBar'
import { useAssessmentStream } from './hooks/useAssessmentStream'
import {
  createAssessment,
  createMessage,
  listAssessments,
  listMessages,
  resumeAgent,
  runAgent,
  runScan,
  sendChat,
  stopAgent,
} from './lib/api'
import type { LocalMessage } from './lib/chatStorage'
import type { PlanStep } from './lib/schemas'
import { mergeMessages } from './lib/messages'
import { applyTheme, readTheme } from './lib/theme'
import { actionLabel, deriveMission } from './lib/mission'
import type { Assessment, AssessmentInput, Message } from './lib/schemas'
import { useSelected } from './store'

function LoadingWorkspace() {
  return (
    <div className="loading-workspace" role="status">
      <p className="mono">Opening mission</p>
      <span className="loading-rule" aria-hidden="true" />
    </div>
  )
}

function causeText(cause: unknown): string {
  if (cause instanceof Error) {
    try {
      const parsed = JSON.parse(cause.message)
      if (
        parsed &&
        typeof parsed.detail === 'object' &&
        parsed.detail?.message
      ) {
        return String(parsed.detail.message)
      }
      if (parsed && typeof parsed.detail === 'string') {
        return parsed.detail
      }
      if (parsed && typeof parsed.message === 'string') {
        return parsed.message
      }
    } catch {
      // Not JSON, fall through to raw message
    }
    return cause.message
  }
  return String(cause)
}

export default function App() {
  const selectedId = useSelected((state) => state.selectedId)
  const select = useSelected((state) => state.select)

  const [items, setItems] = useState<Assessment[]>([])
  const [listError, setListError] = useState<string | null>(null)
  const [scanning, setScanning] = useState(false)
  const [agentBusy, setAgentBusy] = useState(false)
  const [chatBusy, setChatBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [settledApprovalId, setSettledApprovalId] = useState<number | null>(null)
  const [creatingNew, setCreatingNew] = useState(false)
  const [view, setView] = useState<'session' | 'dashboard'>('session')
  const [chats, setChats] = useState<Record<number, LocalMessage[]>>(() =>
    selectedId !== null ? { [selectedId]: [] } : {},
  )

  const [theme, setTheme] = useState<'light' | 'dark' | 'system'>(() =>
    readTheme(),
  )

  useEffect(() => {
    applyTheme(theme)
  }, [theme])

  const stream = useAssessmentStream(selectedId)
  const detail = stream.detail
  const mission = useMemo(
    () => (detail ? deriveMission(detail) : null),
    [detail],
  )

  async function loadChatMessages(assessmentId: number): Promise<Message[]> {
    try {
      return await listMessages(assessmentId)
    } catch {
      return []
    }
  }

  async function pushMessage(
    assessmentId: number,
    role: LocalMessage['role'],
    text: string,
  ) {
    try {
      const created = await createMessage(assessmentId, { role, text })
      setChats((prev) => ({
        ...prev,
        [assessmentId]: mergeMessages(prev[assessmentId] ?? [], [created]),
      }))
    } catch (cause) {
      const message = causeText(cause)
      setActionError(message)
    }
  }

  useEffect(() => {
    listAssessments()
      .then(setItems)
      .catch((cause: unknown) => setListError(causeText(cause)))
  }, [])

  useEffect(() => {
    if (items.length === 0 || creatingNew) return
    if (selectedId === null || !items.some((item) => item.id === selectedId)) {
      select(items[0].id)
    }
  }, [items, selectedId, select, creatingNew])

  // Approval ids are global rows, so a settled id from the previous
  // assessment must not lock a coincidentally matching gate card here.
  useEffect(() => {
    setSettledApprovalId(null)
    setActionError(null)
  }, [selectedId])

  useEffect(() => {
    if (selectedId === null) return
    let cancelled = false
    loadChatMessages(selectedId).then((messages) => {
      if (cancelled) return
      // The SSE stream may already have delivered rows while this request was
      // in flight. Merge instead of replacing so those turns are not lost.
      setChats((prev) => ({
        ...prev,
        [selectedId]: mergeMessages(prev[selectedId] ?? [], messages),
      }))
    })
    return () => {
      cancelled = true
    }
  }, [selectedId])

  useEffect(() => {
    if (!detail) return
    setItems((current) =>
      current.map((item) =>
        item.id === detail.id
          ? { ...item, status: detail.status, finished_at: detail.finished_at }
          : item,
      ),
    )
  }, [detail?.id, detail?.status, detail?.finished_at])

  // The stream carries messages from every client. Reconcile optimistic turns
  // and add anything this tab has not seen yet, without waiting for the REST
  // fallback, so a message never appears twice with different ids.
  useEffect(() => {
    if (!detail) return
    setChats((prev) => ({
      ...prev,
      [detail.id]: mergeMessages(prev[detail.id] ?? [], detail.messages),
    }))
  }, [detail?.id, detail?.messages])

  async function handleCreate(input: AssessmentInput) {
    setActionError(null)
    const created = await createAssessment(input)
    setItems(await listAssessments())
    select(created.id)
  }

  async function handleScan() {
    if (!detail) return
    setActionError(null)
    setScanning(true)
    try {
      const updated = await runScan(detail.id)
      stream.replace(updated)
    } catch (cause) {
      setActionError(causeText(cause))
    } finally {
      setScanning(false)
    }
  }

  async function handleRunAgent() {
    if (!detail) return
    setActionError(null)
    setAgentBusy(true)
    try {
      await runAgent(detail.id)
      // Do not fetch the assessment here. The graph starts in a background
      // task and the first gate may not be reached yet. Let the SSE stream
      // push the updated state as it happens.
      await pushMessage(
        detail.id,
        'assistant',
        `Recon is opening the service surface on ${
          detail.targets.join(', ') || 'the scoped target'
        }. The first action will appear here for approval.`,
      )
    } catch (cause) {
      const message = causeText(cause)
      setActionError(message)
      await pushMessage(
        detail.id,
        'assistant',
        `I could not start the run: ${message}. Check that the backend is running, then try again.`,
      )
    } finally {
      setAgentBusy(false)
    }
  }

  async function handleStopAgent() {
    if (!detail) return
    setActionError(null)
    setAgentBusy(true)
    try {
      await stopAgent(detail.id)
      // Do not fetch the assessment here. Let the SSE stream push the
      // updated state as the stop is processed.
      await pushMessage(
        detail.id,
        'assistant',
        'The run was stopped by the operator. No further actions will execute.',
      )
    } catch (cause) {
      const message = causeText(cause)
      setActionError(message)
      await pushMessage(
        detail.id,
        'assistant',
        `I could not stop the run: ${message}.`,
      )
    } finally {
      setAgentBusy(false)
    }
  }

  const resumeRef = useRef(false)

  async function handleDecision(
    decision: 'approved' | 'rejected',
    customReason?: string,
    plan?: PlanStep[],
    feedback?: string,
  ) {
    if (!detail || resumeRef.current) return
    const pending = mission?.pendingApproval ?? null
    const finalReason =
      customReason?.trim() ||
      (decision === 'approved'
        ? 'Approved from the mission desk'
        : 'Rejected from the mission desk')
    setActionError(null)
    setAgentBusy(true)
    resumeRef.current = true
    try {
      await resumeAgent(detail.id, {
        decision,
        actor: 'analyst',
        reason: finalReason,
        // The backend enforces approval.argv == step.argv integrity when the
        // gate executes, so the human approves exactly what runs. The IDs are
        // echoed for audit traceability; the gate resolves the pending step
        // itself (oldest planned step wins).
        // A synthesized review card has no database row (id 0); the backend
        // resolves the review interrupt without an approval id.
        approval_id: pending && pending.id > 0 ? pending.id : undefined,
        step_id: pending?.step_id ?? undefined,
        plan,
        feedback,
      })
      if (pending) {
        // The card is settled even if the poll-driven status has not caught up
        // yet. Prevent a second click from racing the resumed graph.
        setSettledApprovalId(pending.id)
      }
      // Do not fetch the assessment here. The graph resumes in a background
      // task and the DB may not reflect the new state yet. Let the SSE
      // stream push the updated state (gate, step, report, status) as it
      // happens. Fetching immediately returns stale data and can cause
      // double-submit errors if the user clicks again.
      await pushMessage(
        detail.id,
        'assistant',
        pending
          ? decision === 'approved'
            ? `Approved ${actionLabel(pending.action)}.${customReason?.trim() ? ` Note: ${customReason.trim()}` : ''} The role will read the observation and continue.`
            : `Rejected ${actionLabel(pending.action)}${customReason?.trim() ? ` (${customReason.trim()})` : ''}. The command will not run; the role will adapt from the refusal.`
          : decision === 'approved'
            ? 'Decision approved. The run will continue.'
            : `Decision rejected${customReason?.trim() ? ` (${customReason.trim()})` : ''}. The run will stop at this gate.`,
      )
    } catch (cause) {
      const message = causeText(cause)
      setActionError(message)
      await pushMessage(
        detail.id,
        'assistant',
        `I could not submit that decision: ${message}. Check the stream, then try again.`,
      )
    } finally {
      resumeRef.current = false
      setAgentBusy(false)
    }
  }

  async function handleChat(text: string): Promise<boolean> {
    if (!detail) return false
    const clientId = crypto.randomUUID()
    setChatBusy(true)
    setActionError(null)

    // Optimistic operator turn. The server row replaces it by client_message_id.
    const optimistic: LocalMessage = {
      id: `local-${clientId}`,
      role: 'operator',
      text,
      at: new Date().toISOString(),
    }
    setChats((prev) => ({
      ...prev,
      [detail.id]: [...(prev[detail.id] ?? []), optimistic],
    }))

    try {
      await sendChat(detail.id, { text, client_message_id: clientId })
      // The assistant reply arrives through SSE. Fallback: one fetch after a
      // short delay in case the stream is reconnecting.
      setTimeout(() => {
        listMessages(detail.id)
          .then((messages) => {
            setChats((prev) => ({
              ...prev,
              [detail.id]: mergeMessages(prev[detail.id] ?? [], messages),
            }))
          })
          .catch(() => {})
      }, 1500)
      return true
    } catch (cause) {
      setActionError(causeText(cause))
      setChats((prev) => ({
        ...prev,
        [detail.id]: (prev[detail.id] ?? []).filter(
          (m) => m.id !== optimistic.id,
        ),
      }))
      return false
    } finally {
      setChatBusy(false)
    }
  }

  const error = actionError ?? stream.error ?? listError

  return (
    <div className="app">
      <TopBar
        connection={stream.connection}
        lastEventAt={stream.lastEventAt}
        rejected={stream.rejected}
        theme={theme}
        setTheme={setTheme}
      />

      <div className="subnav">
        <nav className="topbar-nav" aria-label="Primary views" role="tablist">
          <button
            type="button"
            role="tab"
            className="topbar-tab"
            aria-selected={view === 'session'}
            onClick={() => setView('session')}
          >
            Session
          </button>
          <button
            type="button"
            role="tab"
            className="topbar-tab"
            aria-selected={view === 'dashboard'}
            onClick={() => setView('dashboard')}
          >
            Dashboard
            <span className="topbar-tab-count mono">{items.length}</span>
          </button>
        </nav>
      </div>

      <div className="frame frame-single">
        <main className="desk">
          {error && (
            <p className="banner" role="alert">
              {error}
            </p>
          )}

          {view === 'dashboard' ? (
            <CasesDashboard
              items={items}
              selectedId={selectedId}
              onOpenCase={(id) => {
                setCreatingNew(false)
                select(id)
                setView('session')
              }}
              onNewCase={() => {
                setCreatingNew(true)
                select(null)
                setView('session')
              }}
            />
          ) : selectedId === null ? (
            <BriefWorkspace
              onCreate={async (input) => {
                setCreatingNew(false)
                await handleCreate(input)
              }}
            />
          ) : !detail || !mission ? (
            <LoadingWorkspace />
          ) : (
            <div className="desk-grid">
              <MissionConversation
                key={detail.id}
                detail={detail}
                mission={mission}
                messages={chats[detail.id] ?? []}
                busy={agentBusy || chatBusy}
                gateOpen={
                  mission.gateOpen &&
                  mission.pendingApproval?.id !== settledApprovalId
                }
                settledApprovalId={settledApprovalId}
                scanning={scanning}
                onSend={handleChat}
                onDecision={handleDecision}
                onRun={handleRunAgent}
                onStop={handleStopAgent}
                onScan={handleScan}
              />
              <MissionSide detail={detail} mission={mission} />
            </div>
          )}
        </main>
      </div>
    </div>
  )
}
