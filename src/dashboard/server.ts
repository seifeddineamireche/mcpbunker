import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { AuditEvent, BunkerRuntimeStats } from '../types.js';
import { VERSION } from '../version.js';

const LOOPBACK_BIND_RE = /^(?:127\.0\.0\.1|localhost|::1)$/;
const ALLOWED_HOST_HEADER_RE = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i;

const SECURITY_HEADERS: Record<string, string> = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'",
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
};

function isLoopbackOrigin(origin: string): boolean {
  const trimmed = origin.trim();
  if (trimmed.length === 0 || trimmed.toLowerCase() === 'null') {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    const host = parsed.hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  } catch {
    return false;
  }
}

export interface DashboardServerOptions {
  host?: string;
  port?: number;
  getStats: () => BunkerRuntimeStats;
  getEvents: (limit?: number) => AuditEvent[];
}

export interface DashboardStartResult {
  url: string;
  port: number;
  host: string;
}

const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MCPBunker — Live Local Trace Dashboard</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0e14;
      --panel: #131823;
      --panel-alt: #181f2e;
      --border: #252f44;
      --text: #e6edf7;
      --muted: #8b9bb4;
      --accent: #38bdf8;
      --green: #34d399;
      --amber: #fbbf24;
      --red: #f87171;
      --purple: #c084fc;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 20px 24px 40px;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.45;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 20px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .shield {
      width: 32px;
      height: 32px;
      border-radius: 8px;
      background: linear-gradient(135deg, #0ea5e9, #10b981);
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 800;
      color: #061018;
      font-family: var(--mono);
      font-size: 14px;
    }
    h1 {
      margin: 0;
      font-size: 18px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    .subtitle {
      font-size: 12px;
      color: var(--muted);
    }
    .controls {
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 12px;
      color: var(--muted);
    }
    .dot {
      display: inline-block;
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--green);
      margin-right: 5px;
    }
    .dot.offline { background: var(--red); }
    button {
      background: var(--panel-alt);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 11px;
      font-size: 12px;
      cursor: pointer;
    }
    button:hover { border-color: var(--accent); }
    button.active {
      border-color: var(--accent);
      background: #17283f;
      color: var(--accent);
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }
    .kpi-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 6px;
    }
    .kpi-value {
      font-size: 26px;
      font-weight: 700;
      font-family: var(--mono);
      margin-bottom: 4px;
    }
    .kpi-sub {
      font-size: 12px;
      color: var(--muted);
      font-family: var(--mono);
    }
    .val-green { color: var(--green); }
    .val-accent { color: var(--accent); }
    .val-red { color: var(--red); }
    .val-amber { color: var(--amber); }
    .val-purple { color: var(--purple); }
    .servers-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      margin-bottom: 18px;
    }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 4px 11px;
      font-size: 12px;
      font-family: var(--mono);
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 10px;
    }
    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }
    .table-wrap {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow-x: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
    }
    th {
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      color: var(--muted);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      background: var(--panel-alt);
      white-space: nowrap;
    }
    td {
      padding: 9px 12px;
      border-bottom: 1px solid #1c2435;
      vertical-align: top;
      font-family: var(--mono);
      font-size: 12px;
    }
    tr:last-child td { border-bottom: none; }
    .badge {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 5px;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      white-space: nowrap;
    }
    .badge-allow { background: rgba(52, 211, 153, 0.14); color: var(--green); }
    .badge-deny { background: rgba(248, 113, 113, 0.16); color: var(--red); }
    .badge-redact { background: rgba(251, 191, 36, 0.16); color: var(--amber); }
    .reason-cell {
      font-family: var(--sans);
      color: var(--text);
      max-width: 440px;
      word-break: break-word;
    }
    .empty {
      padding: 28px;
      text-align: center;
      color: var(--muted);
      font-size: 13px;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="shield">MB</div>
      <div>
        <h1>MCPBunker Live Trace</h1>
        <div class="subtitle" id="meta-line">Loopback-only local MCP firewall &amp; lazy-schema proxy</div>
      </div>
    </div>
    <div class="controls">
      <span id="status-indicator"><span class="dot" id="status-dot"></span><span id="status-text">Live (2s poll)</span></span>
      <button type="button" id="toggle-poll">Pause</button>
      <button type="button" id="refresh-now">Refresh</button>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="card">
      <div class="kpi-label">Schema Tokens Saved</div>
      <div class="kpi-value val-green" id="kpi-saved-pct">0%</div>
      <div class="kpi-sub" id="kpi-saved-sub">0 -> 0 est. tokens</div>
    </div>
    <div class="card">
      <div class="kpi-label">Total Calls</div>
      <div class="kpi-value val-accent" id="kpi-total-calls">0</div>
      <div class="kpi-sub" id="kpi-allowed-sub">0 allowed</div>
    </div>
    <div class="card">
      <div class="kpi-label">Blocked Attacks</div>
      <div class="kpi-value val-red" id="kpi-blocked-calls">0</div>
      <div class="kpi-sub" id="kpi-rugpull-sub">0 rug-pull alerts</div>
    </div>
    <div class="card">
      <div class="kpi-label">Canary Trips</div>
      <div class="kpi-value val-purple" id="kpi-canary-trips">0</div>
      <div class="kpi-sub">Exfiltration attempts caught</div>
    </div>
    <div class="card">
      <div class="kpi-label">Redacted Responses</div>
      <div class="kpi-value val-amber" id="kpi-redacted">0</div>
      <div class="kpi-sub">Secrets scrubbed from outputs</div>
    </div>
  </section>

  <section class="servers-bar" id="servers-bar"></section>

  <section class="toolbar">
    <div class="filters" id="filter-bar">
      <button type="button" data-filter="all" class="active">All Events</button>
      <button type="button" data-filter="deny">Blocked</button>
      <button type="button" data-filter="canary_trip">Canary Trips</button>
      <button type="button" data-filter="redact">Redacted</button>
      <button type="button" data-filter="allow">Allowed</button>
    </div>
    <div class="subtitle" id="event-count">0 events</div>
  </section>

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Time</th>
          <th>Action</th>
          <th>Type</th>
          <th>Server</th>
          <th>Tool</th>
          <th>Rule</th>
          <th>Reason / Details</th>
          <th>Latency</th>
        </tr>
      </thead>
      <tbody id="events-tbody">
        <tr><td colspan="8" class="empty">Waiting for MCP traffic...</td></tr>
      </tbody>
    </table>
  </div>

  <script>
    (function () {
      let paused = false;
      let activeFilter = 'all';
      let latestEvents = [];

      const elSavedPct = document.getElementById('kpi-saved-pct');
      const elSavedSub = document.getElementById('kpi-saved-sub');
      const elTotalCalls = document.getElementById('kpi-total-calls');
      const elAllowedSub = document.getElementById('kpi-allowed-sub');
      const elBlockedCalls = document.getElementById('kpi-blocked-calls');
      const elRugPullSub = document.getElementById('kpi-rugpull-sub');
      const elCanaryTrips = document.getElementById('kpi-canary-trips');
      const elRedacted = document.getElementById('kpi-redacted');
      const elMetaLine = document.getElementById('meta-line');
      const elServersBar = document.getElementById('servers-bar');
      const elTbody = document.getElementById('events-tbody');
      const elEventCount = document.getElementById('event-count');
      const elStatusDot = document.getElementById('status-dot');
      const elStatusText = document.getElementById('status-text');
      const btnToggle = document.getElementById('toggle-poll');
      const btnRefresh = document.getElementById('refresh-now');
      const filterBar = document.getElementById('filter-bar');

      function clearChildren(node) {
        while (node.firstChild) {
          node.removeChild(node.firstChild);
        }
      }

      function formatTime(iso) {
        if (!iso) return '-';
        try {
          const d = new Date(iso);
          return d.toLocaleTimeString([], { hour12: false });
        } catch {
          return String(iso);
        }
      }

      function renderStats(stats) {
        const ts = stats.tokenSavings || {};
        const pct = typeof ts.savedPercent === 'number' ? ts.savedPercent : 0;
        const rawTok = typeof ts.rawSchemaTokens === 'number' ? ts.rawSchemaTokens : 0;
        const expTok = typeof ts.exposedSchemaTokens === 'number' ? ts.exposedSchemaTokens : 0;
        const upCount = typeof ts.upstreamToolCount === 'number' ? ts.upstreamToolCount : 0;
        const expCount = typeof ts.exposedToolCount === 'number' ? ts.exposedToolCount : 0;

        elSavedPct.textContent = pct.toFixed(1) + '%';
        elSavedSub.textContent =
          rawTok + ' -> ' + expTok + ' tok (' + upCount + ' -> ' + expCount + ' tools)';

        elTotalCalls.textContent = String(stats.totalCalls || 0);
        elAllowedSub.textContent = String(stats.allowedCalls || 0) + ' allowed';
        elBlockedCalls.textContent = String(stats.blockedCalls || 0);
        elRugPullSub.textContent = String(stats.rugPullAlerts || 0) + ' rug-pull alerts';
        elCanaryTrips.textContent = String(stats.canaryTrips || 0);
        elRedacted.textContent = String(stats.redactedResponses || 0);

        elMetaLine.textContent =
          'v' + (stats.version || ${JSON.stringify(VERSION)}) +
          ' | Started ' + formatTime(stats.startedAt) +
          ' | Lazy Router: ' + (ts.lazyActive ? 'ACTIVE' : 'passthrough');

        clearChildren(elServersBar);
        const servers = Array.isArray(stats.servers) ? stats.servers : [];
        if (servers.length === 0) {
          const emptyPill = document.createElement('span');
          emptyPill.className = 'pill';
          emptyPill.textContent = 'No upstream servers connected';
          elServersBar.appendChild(emptyPill);
        } else {
          for (const srv of servers) {
            const pill = document.createElement('span');
            pill.className = 'pill';
            const dot = document.createElement('span');
            dot.className = srv.connected ? 'dot' : 'dot offline';
            const label = document.createElement('span');
            label.textContent =
              String(srv.name || 'unknown') + ' (' + String(srv.toolCount || 0) + ' tools)';
            pill.appendChild(dot);
            pill.appendChild(label);
            elServersBar.appendChild(pill);
          }
        }
      }

      function matchesFilter(ev) {
        if (activeFilter === 'all') return true;
        if (activeFilter === 'canary_trip') return ev.type === 'canary_trip';
        return ev.action === activeFilter;
      }

      function renderEvents() {
        const filtered = latestEvents.filter(matchesFilter);
        elEventCount.textContent =
          filtered.length + ' shown (' + latestEvents.length + ' total)';

        clearChildren(elTbody);
        if (filtered.length === 0) {
          const tr = document.createElement('tr');
          const td = document.createElement('td');
          td.colSpan = 8;
          td.className = 'empty';
          td.textContent = 'No matching audit events yet.';
          tr.appendChild(td);
          elTbody.appendChild(tr);
          return;
        }

        for (const ev of filtered) {
          const tr = document.createElement('tr');

          const tdTime = document.createElement('td');
          tdTime.textContent = formatTime(ev.timestamp);
          tr.appendChild(tdTime);

          const tdAction = document.createElement('td');
          const badge = document.createElement('span');
          const action = String(ev.action || 'allow');
          badge.className =
            'badge ' +
            (action === 'deny'
              ? 'badge-deny'
              : action === 'redact'
                ? 'badge-redact'
                : 'badge-allow');
          badge.textContent = action;
          tdAction.appendChild(badge);
          tr.appendChild(tdAction);

          const tdType = document.createElement('td');
          tdType.textContent = String(ev.type || '');
          tr.appendChild(tdType);

          const tdServer = document.createElement('td');
          tdServer.textContent = ev.server ? String(ev.server) : '-';
          tr.appendChild(tdServer);

          const tdTool = document.createElement('td');
          tdTool.textContent = ev.tool ? String(ev.tool) : '-';
          tr.appendChild(tdTool);

          const tdRule = document.createElement('td');
          tdRule.textContent = ev.ruleId ? String(ev.ruleId) : '-';
          tr.appendChild(tdRule);

          const tdReason = document.createElement('td');
          tdReason.className = 'reason-cell';
          tdReason.textContent = ev.reason ? String(ev.reason) : '-';
          tr.appendChild(tdReason);

          const tdLatency = document.createElement('td');
          tdLatency.textContent =
            typeof ev.durationMs === 'number' ? ev.durationMs + 'ms' : '-';
          tr.appendChild(tdLatency);

          elTbody.appendChild(tr);
        }
      }

      async function poll() {
        try {
          const [statsRes, eventsRes] = await Promise.all([
            fetch('/api/stats', { cache: 'no-store' }),
            fetch('/api/events?limit=200', { cache: 'no-store' }),
          ]);
          if (!statsRes.ok || !eventsRes.ok) {
            throw new Error('Dashboard API returned non-200 status');
          }
          const stats = await statsRes.json();
          const eventsPayload = await eventsRes.json();
          latestEvents = Array.isArray(eventsPayload.events) ? eventsPayload.events : [];
          renderStats(stats);
          renderEvents();
          elStatusDot.className = 'dot';
          elStatusText.textContent = paused ? 'Paused' : 'Live (2s poll)';
        } catch {
          elStatusDot.className = 'dot offline';
          elStatusText.textContent = 'Disconnected';
        }
      }

      btnToggle.addEventListener('click', function () {
        paused = !paused;
        btnToggle.textContent = paused ? 'Resume' : 'Pause';
        elStatusText.textContent = paused ? 'Paused' : 'Live (2s poll)';
      });

      btnRefresh.addEventListener('click', function () {
        void poll();
      });

      filterBar.addEventListener('click', function (e) {
        const target = e.target;
        if (!target || target.tagName !== 'BUTTON') return;
        const filter = target.getAttribute('data-filter');
        if (!filter) return;
        activeFilter = filter;
        const buttons = filterBar.querySelectorAll('button');
        for (const btn of buttons) {
          btn.className = btn === target ? 'active' : '';
        }
        renderEvents();
      });

      void poll();
      setInterval(function () {
        if (!paused) {
          void poll();
        }
      }, 2000);
    })();
  </script>
</body>
</html>
`;

export class DashboardServer {
  private readonly host: string;
  private readonly requestedPort: number;
  private readonly getStats: () => BunkerRuntimeStats;
  private readonly getEvents: (limit?: number) => AuditEvent[];
  private server: Server | undefined;
  private boundPort = 0;

  constructor(options: DashboardServerOptions) {
    const host = options.host ?? '127.0.0.1';
    if (!LOOPBACK_BIND_RE.test(host)) {
      throw new Error(
        `Dashboard host must be a loopback address (127.0.0.1, localhost, or ::1); got "${host}"`,
      );
    }
    this.host = host;
    this.requestedPort = options.port ?? 4318;
    this.getStats = options.getStats;
    this.getEvents = options.getEvents;
  }

  public async start(): Promise<DashboardStartResult> {
    if (this.server) {
      return {
        url: this.formatUrl(this.boundPort),
        port: this.boundPort,
        host: this.host,
      };
    }

    const server = createServer((req, res) => {
      this.handleRequest(req, res);
    });

    await new Promise<void>((resolveStart, rejectStart) => {
      const onError = (err: Error): void => {
        server.removeListener('listening', onListening);
        rejectStart(err);
      };
      const onListening = (): void => {
        server.removeListener('error', onError);
        resolveStart();
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(this.requestedPort, this.host);
    });

    const address = server.address() as AddressInfo | null;
    this.boundPort = address ? address.port : this.requestedPort;
    this.server = server;

    return {
      url: this.formatUrl(this.boundPort),
      port: this.boundPort,
      host: this.host,
    };
  }

  public async stop(): Promise<void> {
    const server = this.server;
    if (!server) return;
    this.server = undefined;

    await new Promise<void>((resolveStop) => {
      server.close(() => resolveStop());
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
    });
  }

  private formatUrl(port: number): string {
    const hostPart = this.host === '::1' ? '[::1]' : this.host;
    return `http://${hostPart}:${port}`;
  }

  private writeJson(
    res: ServerResponse,
    method: string,
    statusCode: number,
    payload: unknown,
  ): void {
    const body = JSON.stringify(payload);
    res.writeHead(statusCode, {
      ...SECURITY_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(body, 'utf8'),
    });
    res.end(method === 'HEAD' ? undefined : body);
  }

  private handleRequest(req: IncomingMessage, res: ServerResponse): void {
    const method = (req.method ?? 'GET').toUpperCase();
    try {
      const hostHeader = req.headers.host;
      if (!hostHeader || !ALLOWED_HOST_HEADER_RE.test(hostHeader)) {
        this.writeJson(res, method, 403, {
          error: 'Forbidden: invalid Host header (DNS rebinding protection)',
        });
        return;
      }

      if (method !== 'GET' && method !== 'HEAD') {
        this.writeJson(res, method, 405, { error: 'Method not allowed' });
        return;
      }

      let url: URL;
      try {
        url = new URL(req.url ?? '/', `http://${hostHeader}`);
      } catch {
        this.writeJson(res, method, 400, { error: 'Bad request URL' });
        return;
      }

      if (url.pathname.startsWith('/api/')) {
        const rawSecFetchSite = req.headers['sec-fetch-site'];
        const secFetchSite = Array.isArray(rawSecFetchSite)
          ? rawSecFetchSite[0]
          : rawSecFetchSite;
        if (
          typeof secFetchSite === 'string' &&
          secFetchSite.trim().toLowerCase() === 'cross-site'
        ) {
          this.writeJson(res, method, 403, {
            error: 'Forbidden: cross-site requests to dashboard API are not allowed',
          });
          return;
        }

        const originHeader = req.headers.origin;
        if (originHeader !== undefined && !isLoopbackOrigin(originHeader)) {
          this.writeJson(res, method, 403, {
            error: 'Forbidden: non-loopback Origin header on dashboard API',
          });
          return;
        }
      }

      if (url.pathname === '/' || url.pathname === '/index.html') {
        const body = DASHBOARD_HTML;
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': Buffer.byteLength(body, 'utf8'),
        });
        res.end(method === 'HEAD' ? undefined : body);
        return;
      }

      if (url.pathname === '/health') {
        this.writeJson(res, method, 200, { ok: true });
        return;
      }

      if (url.pathname === '/api/stats') {
        this.writeJson(res, method, 200, this.getStats());
        return;
      }

      if (url.pathname === '/api/events') {
        const rawLimit = url.searchParams.get('limit');
        let limit = 100;
        if (rawLimit !== null) {
          const parsed = Number.parseInt(rawLimit, 10);
          if (Number.isFinite(parsed) && parsed > 0) {
            limit = Math.min(parsed, 500);
          }
        }
        this.writeJson(res, method, 200, { events: this.getEvents(limit) });
        return;
      }

      this.writeJson(res, method, 404, { error: 'Not found' });
    } catch {
      if (!res.headersSent) {
        this.writeJson(res, method, 500, { error: 'Internal server error' });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  }
}
