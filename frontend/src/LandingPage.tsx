import { useEffect, useRef, useState } from 'react'
import {
  ArrowUpRight,
  Check,
  Moon,
  RotateCcw,
  Sun,
  X,
} from 'lucide-react'
import { applyTheme, readTheme, resolvedTheme } from './lib/theme'
import './landing.css'

type Decision = 'pending' | 'approved' | 'rejected'

const DECISION_COPY: Record<Decision, string> = {
  pending: 'Awaiting approval',
  approved: 'Approved · queued',
  rejected: 'Refused · no run',
}

function CaseFile() {
  const [decision, setDecision] = useState<Decision>('pending')
  const resultRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (decision !== 'pending') resultRef.current?.focus()
  }, [decision])

  const settled = decision !== 'pending'

  return (
    <figure className="lp-case" aria-labelledby="lp-case-title">
      <figcaption className="lp-case-tab mono">Case file · 042</figcaption>

      <header className="lp-case-head">
        <div>
          <p className="lp-case-scope mono">Authorized lab · scoped</p>
          <h2 id="lp-case-title">Shopfront API</h2>
          <p className="lp-case-target mono">https://shop.lab.internal</p>
        </div>
        <span className="lp-status" data-decision={decision}>
          <span className="lp-status-dot" aria-hidden="true" />
          {DECISION_COPY[decision]}
        </span>
      </header>

      <ol className="lp-plan" aria-label="Proposed assessment plan">
        <li>
          <span className="lp-plan-no mono">01</span>
          <div>
            <h3>Recon</h3>
            <p>Map the service surface.</p>
          </div>
          <span className="lp-plan-cmd mono">nmap -sV</span>
        </li>
        <li>
          <span className="lp-plan-no mono">02</span>
          <div>
            <h3>Discovery</h3>
            <p>Enumerate hidden routes.</p>
          </div>
          <span className="lp-plan-cmd mono">ffuf -ac</span>
        </li>
        <li>
          <span className="lp-plan-no mono">03</span>
          <div>
            <h3>Validation</h3>
            <p>Test the login hypothesis.</p>
          </div>
          <span className="lp-plan-cmd mono">nuclei</span>
        </li>
      </ol>

      <div className="lp-approval" data-decision={decision}>
        <div className="lp-approval-head">
          <span className="lp-approval-kind mono">Active probe · gate 02</span>
          <span className="lp-approval-req mono">
            {settled ? 'decision recorded' : 'operator approval required'}
          </span>
        </div>
        <p className="lp-approval-action">
          Validate SQL injection on the login route
        </p>
        <code className="lp-argv">
          nuclei -u https://shop.lab.internal -t sqli-auth-bypass
        </code>
        <p className="lp-approval-note">
          Nothing executes until a human approves this exact argv.
        </p>

        {!settled ? (
          <div className="lp-approval-actions">
            <button
              type="button"
              className="lp-btn lp-btn-oxide"
              onClick={() => setDecision('approved')}
            >
              <Check size={16} strokeWidth={2} aria-hidden="true" />
              Approve probe
            </button>
            <button
              type="button"
              className="lp-btn lp-btn-ghost"
              onClick={() => setDecision('rejected')}
            >
              <X size={16} strokeWidth={2} aria-hidden="true" />
              Reject
            </button>
          </div>
        ) : (
          <div
            className="lp-approval-result"
            data-decision={decision}
            ref={resultRef}
            tabIndex={-1}
            role="status"
          >
            <span className="lp-stamp">
              {decision === 'approved' ? 'Operator approved' : 'Refused'}
            </span>
            <p>
              {decision === 'approved'
                ? 'The command is released with its argv, actor, reason, and timestamp on the record.'
                : 'The probe never ran. The role adapts from the refusal and proposes the next move.'}
            </p>
            <button
              type="button"
              className="lp-reset"
              onClick={() => setDecision('pending')}
            >
              <RotateCcw size={13} strokeWidth={1.8} aria-hidden="true" />
              Reset trace
            </button>
          </div>
        )}
      </div>

      <p className="lp-case-foot mono">
        Illustrative trace · synthetic lab data · artifact SHA-256 retained
      </p>
    </figure>
  )
}

const LOOP = [
  {
    no: '01',
    role: 'Supervisor',
    body: 'Reads the objective, proposes an editable plan, and routes the next move from live evidence.',
    tags: 'plan · route · adapt',
  },
  {
    no: '02',
    role: 'Recon',
    body: 'Maps hosts, ports, services, and the reachable surface before anything is probed.',
    tags: 'nmap · nikto · whatweb · sslscan',
  },
  {
    no: '03',
    role: 'Discovery',
    body: 'Turns the surface into ranked, falsifiable candidates instead of a raw scanner dump.',
    tags: 'ffuf · katana · nuclei · ZAP',
  },
  {
    no: '04',
    role: 'Validation',
    body: 'Tests each hypothesis with approved, bounded probes, then records the verdict and the artifact.',
    tags: 'curl · nuclei · sqlmap (gated)',
  },
]

const TOOLS = [
  {
    state: 'live',
    label: 'Live',
    blurb: 'Runs in the current build.',
    items: [
      ['Nmap', 'Host and service discovery'],
      ['Nikto', 'Web server checks'],
      ['OWASP ZAP', 'Application scanning'],
      ['ffuf', 'Fast content discovery'],
      ['katana', 'JavaScript-aware crawling'],
      ['nuclei', 'Template validation'],
      ['whatweb', 'Stack fingerprinting'],
      ['sslscan', 'TLS auditing'],
      ['curl', 'HTTP evidence capture'],
    ],
  },
  {
    state: 'gated',
    label: 'Human-gated',
    blurb: 'Runs only on an approved argv.',
    items: [
      ['sqlmap', 'SQL injection confirmation'],
      ['hashcat', 'Credential strength checks'],
    ],
  },
  {
    state: 'planned',
    label: 'Planned',
    blurb: 'On the roadmap, never autonomous.',
    items: [
      ['Burp Suite', 'Analyst-assisted validation'],
      ['Nessus', 'Infrastructure assessment'],
      ['OpenVAS', 'Vulnerability correlation'],
      ['Metasploit', 'Human-gated PoC only'],
    ],
  },
]

function Brand() {
  return (
    <a className="lp-brand" href="/landing" aria-label="AIPENT landing page">
      <span className="lp-brand-mark" aria-hidden="true" />
      <span className="lp-brand-name mono">AIPENT</span>
      <span className="lp-brand-note">Evidence-first VAPT</span>
    </a>
  )
}

export default function LandingPage() {
  const [theme, setTheme] = useState(() => readTheme())
  const resolved = resolvedTheme(theme)

  useEffect(() => {
    applyTheme(theme)
  }, [theme])

  useEffect(() => {
    const previous = document.title
    document.title = 'AIPENT · Every finding has a receipt'
    const meta = document.querySelector('meta[name="description"]')
    const previousDescription = meta?.getAttribute('content') ?? null
    meta?.setAttribute(
      'content',
      'AIPENT is an AI-powered VAPT copilot that plans in the open, gates every active probe behind a human decision, and keeps SHA-256 evidence for every finding.',
    )
    return () => {
      document.title = previous
      if (meta && previousDescription !== null) {
        meta.setAttribute('content', previousDescription)
      }
    }
  }, [])

  return (
    <div className="lp">
      <a className="lp-skip" href="#main">
        Skip to content
      </a>

      <header className="lp-header">
        <Brand />

        <nav className="lp-nav" aria-label="Landing sections">
          <a href="#mechanism">Mechanism</a>
          <a href="#gates">Human gates</a>
          <a href="#evidence">Evidence</a>
          <a href="#coverage">Coverage</a>
          <a href="#report">Report</a>
        </nav>

        <div className="lp-head-actions">
          <button
            type="button"
            className="lp-theme"
            onClick={() => {
              const next = resolved === 'dark' ? 'light' : 'dark'
              setTheme(next)
              applyTheme(next)
            }}
            aria-label={
              resolved === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'
            }
            aria-pressed={resolved === 'dark'}
          >
            {resolved === 'dark' ? (
              <Sun size={17} strokeWidth={1.6} aria-hidden="true" />
            ) : (
              <Moon size={17} strokeWidth={1.6} aria-hidden="true" />
            )}
          </button>
          <a className="lp-btn lp-btn-primary lp-btn-small" href="/">
            Open the desk
            <ArrowUpRight size={15} strokeWidth={2} aria-hidden="true" />
          </a>
        </div>
      </header>

      <main id="main">
        <section className="lp-hero" aria-labelledby="hero-title">
          <div className="lp-hero-grid">
            <div className="lp-hero-copy">
              <h1 id="hero-title" className="lp-title">
                Every finding
                <br />
                has a <span className="lp-title-mark">receipt.</span>
              </h1>
              <p className="lp-hero-lead">
                AIPENT is a conversational VAPT copilot that plans in the open,
                stops for a human before it touches the target, and keeps a
                cryptographic record of every probe. Recon, discovery,
                validation — evidence all the way down.
              </p>
              <div className="lp-hero-actions">
                <a className="lp-btn lp-btn-primary" href="/">
                  Open the mission desk
                  <ArrowUpRight size={16} strokeWidth={2} aria-hidden="true" />
                </a>
                <a className="lp-btn lp-btn-ghost" href="#mechanism">
                  See the mechanism
                </a>
              </div>
              <p className="lp-hero-note">
                Authorized targets only. Scope is enforced before every command.
              </p>
            </div>

            <div className="lp-hero-art">
              <CaseFile />
            </div>
          </div>

          <p className="lp-ticker mono">
            <span>Recon → Discovery → Validation</span>
            <span aria-hidden="true">/</span>
            <span>Two human gates</span>
            <span aria-hidden="true">/</span>
            <span>Eleven tools wired</span>
            <span aria-hidden="true">/</span>
            <span>Zero invented CVEs</span>
          </p>
        </section>

        <section
          id="mechanism"
          className="lp-section"
          aria-labelledby="mechanism-title"
        >
          <div className="lp-section-head">
            <h2 id="mechanism-title">
              Plan in the open.
              <br />
              Probe with permission.
            </h2>
            <p className="lp-lead">
              A supervisor drafts the assessment, three specialists execute it,
              and every observation returns to the same turn. The database is
              the record; the graph is only control flow.
            </p>
          </div>

          <ol className="lp-loop">
            {LOOP.map((step) => (
              <li key={step.no}>
                <span className="lp-loop-no mono">{step.no}</span>
                <h3>{step.role}</h3>
                <p>{step.body}</p>
                <p className="lp-tags mono">{step.tags}</p>
              </li>
            ))}
          </ol>

          <div className="lp-loop-foot">
            <RotateCcw size={18} strokeWidth={1.6} aria-hidden="true" />
            <p>
              <strong>Observation returns to the supervisor.</strong> No fixed
              script, no blind sequence, no step that cannot explain itself.
            </p>
          </div>
        </section>

        <section
          id="gates"
          className="lp-gates"
          aria-labelledby="gates-title"
        >
          <div className="lp-gates-inner">
            <div className="lp-section-head">
              <h2 id="gates-title">
                The trigger belongs
                <br />
                to a human.
              </h2>
              <p className="lp-lead">
                Two approval moments sit inside the loop, not outside it. The
                agent can propose; it cannot proceed on its own.
              </p>
            </div>

            <div className="lp-gate-grid">
              <article className="lp-gate">
                <h3>
                  <span className="lp-gate-no mono">01</span>
                  Plan review
                </h3>
                <p className="lp-gate-thesis">
                  Edit before anything runs.
                </p>
                <p>
                  Add, remove, or re-target steps before a single probe leaves
                  the desk. The operator owns the sequence, in both the web desk
                  and the terminal.
                </p>
                <p className="lp-tags mono">
                  editable plan · web + CLI · approve or refuse
                </p>
              </article>

              <article className="lp-gate">
                <h3>
                  <span className="lp-gate-no mono">02</span>
                  Action approval
                </h3>
                <p className="lp-gate-thesis">
                  Approve exactly what runs.
                </p>
                <p>
                  The verbatim argv appears before every active probe. Approve
                  it, or refuse — and the agent adapts from the refusal instead
                  of retrying blind.
                </p>
                <p className="lp-tags mono">
                  verbatim argv · actor + reason · timestamped
                </p>
              </article>
            </div>

            <div className="lp-gates-bottom">
              <blockquote>
                <span>“The gate is not outside the loop.</span>
                <span>It is the loop.”</span>
              </blockquote>

              <ul className="lp-ledger">
                <li>Scope enforced before every command</li>
                <li>Turn, probe, and recursion budgets</li>
                <li>Irreversible actions denied by default</li>
                <li>A decision trail on every gate</li>
              </ul>
            </div>
          </div>
        </section>

        <section
          id="evidence"
          className="lp-section"
          aria-labelledby="evidence-title"
        >
          <div className="lp-section-head">
            <h2 id="evidence-title">
              Claims are cheap.
              <br />
              Evidence is hashed.
            </h2>
            <p className="lp-lead">
              Each candidate carries a hypothesis, a falsifier, and an immutable
              artifact. Confirmed means corroborated. Everything else stays
              suspected.
            </p>
          </div>

          <div className="lp-evidence-grid">
            <div className="lp-evidence-copy">
              <p>
                AIPENT does not ask you to trust a confidence score. It shows
                the raw response, the request that produced it, the artifact
                digest, and the reasoning that promoted a candidate — or the
                falsifier that killed it.
              </p>
              <ul className="lp-facts">
                <li>Hypothesis and falsifier on every candidate</li>
                <li>Raw output stored under a SHA-256 digest</li>
                <li>Offline CVE grounding — fabricated IDs rejected</li>
                <li>Risk prioritization from evidence, not vibes</li>
              </ul>
            </div>

            <article className="lp-finding" aria-labelledby="finding-title">
              <header className="lp-finding-head">
                <div>
                  <p className="lp-finding-id mono">
                    Finding / candidate 07
                  </p>
                  <h3 id="finding-title">
                    Authentication bypass via SQL injection
                  </h3>
                </div>
                <span className="lp-verdict">
                  <span aria-hidden="true" />
                  Confirmed
                </span>
              </header>

              <dl className="lp-finding-rows">
                <div>
                  <dt className="mono">Hypothesis</dt>
                  <dd>
                    Tautology payloads in the email field defeat the credential
                    check.
                  </dd>
                </div>
                <div>
                  <dt className="mono">Falsifier</dt>
                  <dd>
                    A 401 response to <code>' OR 1=1--</code> would invalidate
                    the candidate.
                  </dd>
                </div>
                <div>
                  <dt className="mono">Observation</dt>
                  <dd>
                    <code>HTTP 200 · JWT issued · 1.8s</code>
                    <pre aria-label="Synthetic response excerpt">
{`POST /rest/user/login
HTTP/1.1 200 OK
{"authentication":{"token":"eyJ…"}}`}
                    </pre>
                  </dd>
                </div>
                <div>
                  <dt className="mono">Artifact</dt>
                  <dd className="lp-mono-value mono">
                    sha256 3b8e…9ad1 · raw response · 412 bytes
                  </dd>
                </div>
                <div>
                  <dt className="mono">Verdict</dt>
                  <dd>
                    Confirmed after two corroborating probes. No CVE asserted —
                    behavioral proof only.
                  </dd>
                </div>
              </dl>

              <footer className="lp-finding-foot mono">
                suspected
                <span className="lp-scale" aria-hidden="true">
                  <i />
                  <i />
                  <i />
                  <i />
                </span>
                confirmed
              </footer>
            </article>
          </div>
        </section>

        <section
          id="coverage"
          className="lp-section lp-coverage"
          aria-labelledby="coverage-title"
        >
          <div className="lp-section-head">
            <h2 id="coverage-title">
              Live where it counts.
              <br />
              Honest where it doesn’t.
            </h2>
            <p className="lp-lead">
              No padding the matrix. Every integration is labeled with what
              actually runs today, what waits behind a gate, and what is still
              on the roadmap.
            </p>
          </div>

          <div className="lp-tool-grid">
            {TOOLS.map((group) => (
              <section key={group.state} aria-labelledby={`tools-${group.state}`}>
                <header className="lp-tool-head">
                  <h3 id={`tools-${group.state}`}>
                    <span className="lp-tool-dot" data-state={group.state} aria-hidden="true" />
                    {group.label}
                    <span className="lp-tool-count mono">
                      {group.items.length}
                    </span>
                  </h3>
                  <p>{group.blurb}</p>
                </header>
                <ul className="lp-tool-list">
                  {group.items.map(([name, role]) => (
                    <li key={name}>
                      <span className="lp-tool-name">{name}</span>
                      <span className="lp-tool-role">{role}</span>
                    </li>
                  ))}
                </ul>
              </section>
            ))}
          </div>

          <p className="lp-coverage-note">
            Gated tools still require an operator-approved argv. Planned tools
            never execute in the current build. Execution is sandboxed behind a
            single Docker MCP gateway.
          </p>
        </section>

        <section
          id="report"
          className="lp-section lp-report-section"
          aria-labelledby="report-title"
        >
          <div className="lp-report-copy">
            <h2 id="report-title">
              It ends with a document,
              <br />
              not a dump.
            </h2>
            <p className="lp-lead">
              Typst compiles the record into a client-ready PDF: executive
              summary, scope and methodology, findings with evidence, risk
              prioritization, remediation, and an artifact index with hashes.
            </p>
            <ul className="lp-facts">
              <li>Every finding cites the artifact that proves it</li>
              <li>Hashes travel with the report, not beside it</li>
              <li>Six required sections, assembled from the record</li>
            </ul>
            <a className="lp-text-link" href="/">
              Open the mission desk
              <ArrowUpRight size={15} strokeWidth={2} aria-hidden="true" />
            </a>
          </div>

          <div className="lp-report-art" aria-hidden="true">
            <div className="lp-sheet">
              <div className="lp-sheet-top mono">
                <span>VAPT assessment</span>
                <span>Case 042</span>
              </div>
              <p className="lp-sheet-title">Shopfront API</p>
              <p className="lp-sheet-meta mono">
                authorized lab · 6 findings · 18 artifacts
              </p>
              <ol className="lp-sheet-sections">
                <li>
                  <span className="mono">01</span> Executive summary
                </li>
                <li>
                  <span className="mono">02</span> Scope &amp; methodology
                </li>
                <li>
                  <span className="mono">03</span> Findings &amp; evidence
                </li>
                <li>
                  <span className="mono">04</span> Risk prioritization
                </li>
                <li>
                  <span className="mono">05</span> Remediation
                </li>
                <li>
                  <span className="mono">06</span> Artifact index
                </li>
              </ol>
              <div className="lp-sheet-foot">
                <span className="lp-sheet-stamp">Verified</span>
                <span className="mono">sha256 · 9f2c…c41e</span>
              </div>
            </div>
          </div>
        </section>

        <section className="lp-close" aria-labelledby="close-title">
          <h2 id="close-title">
            Put your next assessment
            <br />
            on the record.
          </h2>
          <p>
            Open the mission desk, brief a scoped target, and review the plan
            before a single probe runs.
          </p>
          <div className="lp-close-actions">
            <a className="lp-btn lp-btn-oxide" href="/">
              Open the mission desk
              <ArrowUpRight size={16} strokeWidth={2} aria-hidden="true" />
            </a>
            <a
              className="lp-btn lp-btn-ghost"
              href="https://github.com/DineshThumma9/fictional-fishstick#readme"
              target="_blank"
              rel="noreferrer"
            >
              Read the source
              <ArrowUpRight size={15} strokeWidth={2} aria-hidden="true" />
            </a>
          </div>
          <p className="lp-close-note mono">
            Authorized lab use only · AIPENT enforces scope before every command
          </p>
        </section>
      </main>

      <footer className="lp-footer">
        <div className="lp-footer-brand">
          <Brand />
          <p>
            Evidence-first vulnerability assessment, with a human on every
            trigger.
          </p>
          <p className="mono lp-footer-badges">
            <span>NIST SP 800-115</span>
            <span>OWASP Top 10</span>
            <span>SHA-256 evidence</span>
          </p>
        </div>

        <nav className="lp-footer-col" aria-label="Product sections">
          <p className="lp-footer-label mono">Product</p>
          <a href="#mechanism">Mechanism</a>
          <a href="#gates">Human gates</a>
          <a href="#evidence">Evidence</a>
          <a href="#coverage">Coverage</a>
          <a href="#report">Report</a>
        </nav>

        <nav className="lp-footer-col" aria-label="Project links">
          <p className="lp-footer-label mono">Project</p>
          <a href="/">Mission desk</a>
          <a
            href="https://github.com/DineshThumma9/fictional-fishstick#readme"
            target="_blank"
            rel="noreferrer"
          >
            README
          </a>
          <a
            href="https://github.com/DineshThumma9/fictional-fishstick"
            target="_blank"
            rel="noreferrer"
          >
            Source
          </a>
        </nav>

        <p className="lp-footer-legal">
          AIPENT runs only against targets you are authorized to test. Every
          command is scoped, gated, and recorded.
        </p>
      </footer>
    </div>
  )
}
