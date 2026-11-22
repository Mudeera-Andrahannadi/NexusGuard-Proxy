package com.demo.netguard.monitor;

import com.demo.netguard.security.ClientGuard;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.StringJoiner;
import java.util.concurrent.Executors;

/** Read-only dashboard, localhost unless told otherwise; not an authenticated network admin console. */
public final class DashboardServer implements AutoCloseable {
    private static final String OCTET = "(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)";

    private final HttpServer server;
    private final EventLog log;
    private final ClientGuard guard; // null when rate limiting is off

    /** Creates a dashboard on loopback with event history and no rate-limit status source.
     * @param port local HTTP listener port
     * @param log retained proxy connection events exposed through the read-only API
     */
    public DashboardServer(int port, EventLog log) throws IOException {
        this(port, log, null);
    }

    /** Creates a loopback dashboard that can also report active client rate-limit blocks.
     * @param port local HTTP listener port
     * @param log connection metadata source for dashboard history and summaries
     * @param guard rate-limit state source, or null when disabled
     */
    public DashboardServer(int port, EventLog log, ClientGuard guard) throws IOException {
        this("127.0.0.1", port, log, guard);
    }

    /** Opens the read-only HTTP dashboard and its JSON endpoints.
     * The dashboard has no login, so bindIp must be a loopback or private IPv4 literal.
     * Docker needs this: its own loopback is unreachable from the host.
     * @param bindIp IPv4 address for the dashboard listener
     * @param port HTTP listener port; zero lets the operating system select one
     * @param log retained proxy connection metadata for event, summary, and status endpoints
     * @param guard rate-limit state used by the blocked-client endpoint, or null
     */
    public DashboardServer(String bindIp, int port, EventLog log, ClientGuard guard) throws IOException {
        if (!bindIp.matches("(?:" + OCTET + "\\.){3}" + OCTET)) {
            throw new IllegalArgumentException("Dashboard bind must be an IPv4 literal");
        }
        InetAddress bind = InetAddress.getByName(bindIp);
        if (!(bind.isLoopbackAddress() || bind.isSiteLocalAddress())) {
            throw new IllegalArgumentException("Dashboard bind must be loopback or private");
        }
        this.log = log;
        this.guard = guard;
        server = HttpServer.create(new InetSocketAddress(bind, port), 0);
        server.setExecutor(Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "dashboard");
            t.setDaemon(true);
            return t;
        }));
        // Parses event query filters and serializes matching connection metadata as JSON.
        server.createContext("/api/events", e -> {
            Map<String, String> q = query(e.getRequestURI().getRawQuery());
            int limit = 100;
            try {
                limit = Integer.parseInt(q.getOrDefault("limit", "100"));
            } catch (NumberFormatException ignored) {
            }
            reply(e, 200, "application/json",
                log.recentJson(limit, q.getOrDefault("client", ""), q.getOrDefault("domain", "")));
        });
        // Returns outcome counts over the retained proxy event history.
        server.createContext("/api/summary", e -> reply(e, 200, "application/json", log.summaryJson()));
        // Reports whether the configured connection log can currently be written.
        server.createContext("/api/status", e -> reply(e, 200, "application/json", storageStatus()));
        // Returns client IPs and remaining block durations from the optional rate limiter.
        server.createContext("/api/blocked", e -> reply(e, 200, "application/json", blockedJson()));
        // Serves the latest persisted hotspot JSON snapshot containing devices and traffic totals.
        server.createContext("/api/hotspot", e -> {
            Path snapshot = Path.of("data", "hotspot.json");
            reply(e, 200, "application/json", Files.exists(snapshot) ? Files.readString(snapshot) : "{}");
        });
        // Health endpoint returns a fixed response without reading request content.
        server.createContext("/health", e -> reply(e, 200, "text/plain", "ok"));
        // Serves the embedded dashboard HTML and its client-side rendering functions.
        server.createContext("/", e -> reply(e, 200, "text/html", PAGE));
    }

    /** Can the event log still be written? Checked on request, so EventLog stays untouched. */
    private String storageStatus() {
        Path file = log.file();
        boolean writable = !Files.isDirectory(file)
            && (Files.exists(file) ? Files.isWritable(file) : Files.isWritable(file.getParent()));
        return writable ? "{\"storage\":\"ok\"}" : "{\"storage\":\"error\"}";
    }

    /** Clients the rate limiter is blocking right now, with whole seconds left (rounded up). */
    /** Serializes currently blocked client IPs and remaining milliseconds as whole seconds.
     * @return JSON array of block records, or an empty array when rate limiting is disabled
     */
    private String blockedJson() {
        if (guard == null) {
            return "[]";
        }
        StringJoiner json = new StringJoiner(",", "[", "]");
        guard.blocked().forEach((ip, millis) ->
            json.add("{\"ip\":\"" + ip + "\",\"remainingSeconds\":" + (millis + 999) / 1000 + "}"));
        return json.toString();
    }

    /** Parses and URL-decodes bounded query parameters from a dashboard API request.
     * @param raw raw query string from the HTTP request URI, or null
     * @return parameter names mapped to decoded string values
     */
    private static Map<String, String> query(String raw) {
        Map<String, String> m = new HashMap<>();
        if (raw == null || raw.length() > 1024) {
            return m;
        }
        for (String part : raw.split("&", 6)) {
            String[] kv = part.split("=", 2);
            if (kv.length != 2) {
                continue;
            }
            try {
                m.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
            } catch (IllegalArgumentException ignored) {
            }
        }
        return m;
    }

    /** Writes a no-cache HTTP response with content type, security headers, and UTF-8 body.
     * @param e incoming dashboard HTTP request and outgoing response channel
     * @param status HTTP status code to send
     * @param type MIME type for the response body
     * @param response JSON, HTML, or plain-text response content
     */
    private static void reply(HttpExchange e, int status, String type, String response) throws IOException {
        e.getResponseHeaders().set("Content-Type", type + "; charset=utf-8");
        e.getResponseHeaders().set("Cache-Control", "no-store");
        e.getResponseHeaders().set("Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'");
        byte[] data = response.getBytes(StandardCharsets.UTF_8);
        e.sendResponseHeaders(status, data.length);
        try (var out = e.getResponseBody()) {
            out.write(data);
        }
    }

    /** Starts accepting local or private-network dashboard HTTP requests. */
    public void start() {
        server.start();
    }

    /** Returns the dashboard HTTP listener's actual TCP port. */
    public int port() {
        return server.getAddress().getPort();
    }

    /** Stops the dashboard HTTP server and releases its listener. */
    @Override
    public void close() {
        server.stop(0);
    }

    private static final String PAGE = """
        <!doctype html>
        <html lang="en">
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width">
        <title>NexusGuard Proxy</title>
        <style>
          body { font: 15px system-ui; background: #0f172a; color: #f8fafc; max-width: 1050px; margin: 30px auto; padding: 0 16px }
          h1 { font-size: 25px }
          h2 { font-size: 17px; margin: 0 0 10px }
          section { background: #1e293b; padding: 17px; border-radius: 10px; margin: 16px 0 }
          label { display: inline-block; margin: 0 12px 8px 0 }
          input, select { background: #0f172a; color: #fff; border: 1px solid #64748b; border-radius: 5px; padding: 7px; font: inherit }
          select { color-scheme: dark }
          input:focus-visible, select:focus-visible { outline: 2px solid #38bdf8; outline-offset: 2px }
          table { border-collapse: collapse; width: 100%; font-size: 13px }
          td, th { text-align: left; border-bottom: 1px solid #475569; padding: 8px }
          .scroll { overflow-x: auto }
          .small { color: #cbd5e1; font-size: 13px }
          td.empty { color: #cbd5e1; padding: 24px 8px }
          .notice { background: #3b1111; color: #fecaca; border: 1px solid #b91c1c; border-radius: 8px; padding: 10px 14px; margin: 16px 0 }
          .tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 8px 0 16px }
          .tile { background: #1e293b; border-radius: 10px; padding: 12px 14px }
          .tile span { display: block }
          .tile b { display: block; font-size: 24px; font-weight: 500; font-variant-numeric: tabular-nums }
          .tile b.hot { color: #fecaca }
          .two { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px }
          .two section { margin: 0 }
          .badge { display: inline-block; padding: 1px 8px; border-radius: 6px; font-size: 12px; border: 1px solid #475569; white-space: nowrap }
          .badge.threat { background: #3b1111; color: #fecaca; border-color: #b91c1c }
          .badge.policy, .badge.failed { background: #33270a; color: #fde68a; border-color: #a16207 }
          tr.threat td { background: #2a1620 }
        </style>

        <h1>NexusGuard Proxy</h1>
        <p>Only connection metadata is recorded. Clients that send too many requests, and requests that match known attack patterns, are blocked.</p>
        <div id="alert" class="notice" role="status" hidden></div>
        <div id="notice" class="notice" role="status" hidden></div>
        <label>Time range
          <select id="range">
            <option value="0">All retained</option>
            <option value="5">Last 5 minutes</option>
            <option value="60">Last hour</option>
            <option value="1440">Last 24 hours</option>
          </select>
        </label>

        <div class="tiles">
          <div class="tile"><span class="small">Threats blocked</span><b id="tThreats">0</b><span class="small">in this time range</span></div>
          <div class="tile"><span class="small">Clients blocked now</span><b id="tBlocked">0</b><span class="small">temporary blocks</span></div>
          <div class="tile"><span class="small">Most common threat</span><b id="tTop">None</b><span class="small" id="tTopSub"></span></div>
          <div class="tile"><span class="small">Connections</span><b id="tConn">0</b><span class="small" id="tConnSub"></span></div>
        </div>

        <section>
          <h2>Hotspot traffic</h2>
          <p class="small" id="captureStatus">Checking capture status...</p>
          <h3>Connected hotspot devices</h3>
          <div class="scroll"><table><thead><tr><th>Device name</th><th>Wi-Fi MAC</th><th>Current IP</th><th>Sent</th><th>Received</th></tr></thead>
            <tbody id="hotspotDevices"></tbody></table></div>
          <h3>Domain history</h3>
          <label>Device IP <input id="historyIp" placeholder="All devices"></label>
          <p class="small">Latest 500 visible domain observations. Click a domain to open its home page. HTTPS page paths, searches, and video details remain encrypted.</p>
          <p class="small">HTTP and TLS may expose hostnames. DNS queries can also come from background apps.</p>
          <div class="scroll"><table>
            <thead><tr><th>Device IP</th><th>Website / domain</th><th>Observed via</th><th>Destination IP</th><th>Observed at</th></tr></thead>
            <tbody id="hotspotSites"></tbody>
          </table></div>
          <h3>Connections</h3>
          <p id="hotspotAlerts" class="notice" hidden></p>
          <p class="small">Traffic totals are IPv4 packet bytes observed on this hotspot, grouped by device and destination. Up to 1,000 destination records are retained across restarts.</p>
          <div class="scroll"><table>
            <thead><tr><th>Device IP</th><th>Destination IP</th><th>Visible domain</th><th>Port</th><th>Protocol</th><th>Sent</th><th>Received</th><th>First observed</th><th>Last observed</th></tr></thead>
            <tbody id="hotspotRows"></tbody>
          </table></div>
        </section>

        <div class="two">
          <section>
            <h2>Clients</h2>
            <div class="scroll"><table>
              <thead><tr><th>Client</th><th>Requests</th><th>Threats</th><th>Status</th></tr></thead>
              <tbody id="clients"></tbody>
            </table></div>
          </section>
          <section>
            <h2>Recent alerts</h2>
            <div class="scroll"><table>
              <thead><tr><th>Time</th><th>Threat</th><th>Client</th></tr></thead>
              <tbody id="alerts"></tbody>
            </table></div>
          </section>
        </div>

        <section>
          <h2>Recent proxied connections</h2>
          <label>Client IP <input id="client" placeholder="192.168.1.10"></label>
          <label>Domain <input id="domain" placeholder="example.com"></label>
          <label>Show
            <select id="show">
              <option value="all">All results</option>
              <option value="threat">Threats only</option>
              <option value="policy">Policy denials only</option>
            </select>
          </label>
          <p class="small">HTTPS CONNECT destination only; no URL paths, credentials or encrypted content.</p>
          <p class="small" id="shown"></p>
          <div class="scroll"><table>
            <thead><tr><th>Time</th><th>Client</th><th>Protocol</th><th>Destination</th><th>Result</th></tr></thead>
            <tbody id="entries"></tbody>
          </table></div>
        </section>

        <script>
        // Looks up a dashboard element by its HTML id.
        const $ = id => document.getElementById(id);

        // shortcut: the time range, tiles, clients and alerts are all worked out in the browser from the 500 retained events; add a since= param to /api/events if retention grows
        // Fetches one dashboard API URL and converts its JSON response to browser data.
        const get = url => fetch(url).then(r => {
          // Reject failed HTTP responses before converting the JSON API body.
          if (!r.ok) throw new Error(r.status);
          return r.json();
        });

        // Adds a text-only table cell for one event or summary value.
        function td(row, value) {
          const cell = document.createElement('td');
          cell.textContent = String(value);
          row.appendChild(cell);
        }

        // Shows a status message and hides its element when the text is empty.
        function show(id, text) {
          const n = $(id);
          n.hidden = !text;
          n.textContent = text || '';
        }

        // Adds a safe text-only empty-state row to a table body.
        function emptyRow(body, text, span) {
          const tr = document.createElement('tr'), cell = document.createElement('td');
          cell.colSpan = span || 5;
          cell.className = 'empty';
          cell.textContent = text;
          tr.appendChild(cell);
          body.appendChild(tr);
        }

        // Creates a styled text badge for a result category or current block.
        function badge(text, kind) {
          const s = document.createElement('span');
          s.className = 'badge ' + kind;
          s.textContent = text;
          return s;
        }

        const THREATS = {
          RATE_LIMIT_EXCEEDED: 'Rate limit',
          DIRECTORY_TRAVERSAL: 'Directory traversal',
          SQL_INJECTION: 'SQL injection',
          XSS: 'Cross-site scripting',
          SCANNER_USER_AGENT: 'Scanner agent'
        };
        const POLICY = {
          DESTINATION_POLICY: 'Destination not allowed',
          REQUEST_BODY_UNSUPPORTED: 'Request body not supported'
        };

        // Classifies one retained proxy event using its outcome and reason metadata.
        const isThreat = e => e.outcome === 'DENIED'
          && (e.reason === 'RATE_LIMIT_EXCEEDED' || e.reason.startsWith('MALICIOUS_PATTERN_DETECTED:'));
        // Maps one event reason code to its dashboard label.
        const threatName = e => THREATS[e.reason.split(':').pop()] || e.reason;

        // Converts an event's outcome and reason into display text and a style category.
        function result(e) {
          if (isThreat(e)) return {kind: 'threat', text: 'Blocked · ' + threatName(e)};
          if (e.outcome === 'DENIED') return {kind: 'policy', text: 'Denied · ' + (POLICY[e.reason] || e.reason)};
          if (e.outcome === 'FAILED') return {kind: 'failed', text: 'Failed'};
          return {kind: '', text: 'Connected'};
        }

        // Formats a block expiration timestamp as a countdown from the current browser time.
        const left = until => {
          const s = Math.max(0, Math.ceil((until - Date.now()) / 1000));
          return 'Blocked ' + Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
        };

        // Renders one connection event's time, client, protocol, destination, and result.
        function row(e) {
          const r = result(e), tr = document.createElement('tr');
          if (r.kind === 'threat') tr.className = 'threat';
          td(tr, new Date(e.at).toLocaleString());
          td(tr, e.sourceIp);
          td(tr, e.protocol);
          td(tr, e.destination === '-' ? '-' : e.destination + ':' + e.port);
          const cell = document.createElement('td');
          if (r.kind) cell.appendChild(badge(r.text, r.kind));
          else cell.textContent = r.text;
          tr.appendChild(cell);
          return tr;
        }

        // Aggregates retained events into threat, denial, failure, and blocked-client totals.
        function renderTiles(list, blocked) {
          const threats = list.filter(isThreat), names = new Map();
          for (const e of threats) names.set(threatName(e), (names.get(threatName(e)) || 0) + 1);
          const ranked = [...names].sort((a, b) => b[1] - a[1]), top = ranked[0];
          const tied = ranked.length > 1 && ranked[1][1] === top[1];
          const policy = list.filter(e => e.outcome === 'DENIED' && !isThreat(e)).length;
          const failed = list.filter(e => e.outcome === 'FAILED').length;
          $('tThreats').textContent = threats.length;
          $('tThreats').className = threats.length ? 'hot' : '';
          $('tBlocked').textContent = blocked.length;
          $('tTop').textContent = !top ? 'None' : tied ? 'Mixed' : top[0];
          $('tTopSub').textContent = !top ? '' : tied ? names.size + ' kinds, tied' : top[1] + ' of ' + threats.length;
          $('tConn').textContent = list.length;
          $('tConnSub').textContent = policy + ' denied by policy, ' + failed + ' failed';
        }

        // Groups event counts by client IP and combines them with active block records.
        function renderClients(list, blocked) {
          const byIp = new Map();
          const until = new Map(blocked.map(b => [b.ip, Date.now() + b.remainingSeconds * 1000]));
          for (const e of list) {
            const c = byIp.get(e.sourceIp) || {ip: e.sourceIp, requests: 0, threats: 0};
            c.requests++;
            if (isThreat(e)) c.threats++;
            byIp.set(e.sourceIp, c);
          }
          for (const ip of until.keys()) if (!byIp.has(ip)) byIp.set(ip, {ip: ip, requests: 0, threats: 0});
          const body = $('clients');
          body.replaceChildren();
          const rows = [...byIp.values()].sort((a, b) =>
            until.has(b.ip) - until.has(a.ip) || b.threats - a.threats || b.requests - a.requests);
          for (const c of rows) {
            const tr = document.createElement('tr'), cell = document.createElement('td');
            td(tr, c.ip);
            td(tr, c.requests);
            td(tr, c.threats);
            if (until.has(c.ip)) {
              const b = badge(left(until.get(c.ip)), 'threat');
              b.dataset.until = until.get(c.ip);
              cell.appendChild(b);
            } else {
              cell.textContent = 'Normal';
            }
            tr.appendChild(cell);
            body.appendChild(tr);
          }
          if (!rows.length) emptyRow(body, 'No clients yet.', 4);
        }

        // Displays the eight newest threat events using their time, reason, and client IP.
        function renderAlerts(list) {
          const body = $('alerts'), hits = list.filter(isThreat).slice(-8).reverse();
          body.replaceChildren();
          for (const e of hits) {
            const tr = document.createElement('tr'), cell = document.createElement('td');
            td(tr, new Date(e.at).toLocaleTimeString());
            cell.appendChild(badge(threatName(e), 'threat'));
            tr.appendChild(cell);
            td(tr, e.sourceIp);
            body.appendChild(tr);
          }
          if (!hits.length) emptyRow(body, 'No threats in this time range.', 3);
        }

        let latest = 0;

        // Fetches filtered proxy events and status APIs, then updates the main dashboard tables.
        async function refresh() {
          const id = ++latest;
          try {
            const params = new URLSearchParams({client: $('client').value.trim(), domain: $('domain').value.trim(), limit: '500'});
            const filtered = params.get('client') || params.get('domain');
            const [events, status, blocked, everyone] = await Promise.all([
              get('/api/events?' + params),
              get('/api/status'),
              get('/api/blocked'),
              filtered ? get('/api/events?limit=500') : null
            ]);
            if (id !== latest) return;
            show('notice', status.storage === 'ok' ? ''
              : "Can't write to the event log, so new connections may not be recorded. Check disk space and permissions on the data folder.");

            const all = everyone || events, minutes = Number($('range').value);
            // Selects event records whose timestamps fall inside the chosen time range.
            const within = list => minutes ? list.filter(e => Date.parse(e.at) >= Date.now() - minutes * 60000) : list;
            const recent = all.filter(e => isThreat(e) && Date.parse(e.at) >= Date.now() - 60000).length;
            show('alert', [
              recent ? recent + (recent === 1 ? ' request' : ' requests') + ' blocked in the last minute.' : '',
              blocked.length ? blocked.length + (blocked.length === 1 ? ' client is' : ' clients are') + ' blocked right now.' : ''
            ].filter(Boolean).join(' '));
            document.title = recent ? '(' + recent + ') NexusGuard Proxy' : 'NexusGuard Proxy';

            const overview = within(all);
            renderTiles(overview, blocked);
            renderClients(overview, blocked);
            renderAlerts(overview);

            const view = $('show').value, inRange = within(events);
            // Applies the selected view to event outcomes and threat reasons.
            const rows = inRange.filter({all: () => true, threat: isThreat, policy: e => e.outcome === 'DENIED' && !isThreat(e)}[view]);
            $('shown').textContent = `Showing ${rows.length} of ${events.length} matching events`;
            const body = $('entries');
            body.replaceChildren();
            for (const e of rows.slice().reverse()) body.appendChild(row(e));
            if (!rows.length) emptyRow(body,
              !events.length ? (filtered ? 'Nothing matches these filters.' : 'Waiting for the first connection. Send a request through the proxy and it will show up here.')
              : !inRange.length ? 'No events in this time range. Try a wider range.'
              : view === 'threat' ? 'No blocked threats in this view.'
              : 'No policy denials in this view.');
          } catch (e) {
            if (id === latest) show('notice', "Can't reach the dashboard server. Retrying...");
          }
        }

        // Refreshes history when a client, domain, time range, or outcome filter changes.
        for (const id of ['client', 'domain', 'range', 'show']) $(id).addEventListener('input', refresh);
        // Recomputes visible block countdown labels from their expiration timestamps.
        setInterval(() => {
          for (const el of document.querySelectorAll('[data-until]')) el.textContent = left(Number(el.dataset.until));
        }, 1000);
        refresh();
        // Fetches hotspot metadata and renders connected devices, domains, and byte totals.
        async function refreshHotspot() {
          try {
            const snapshot = await get('/api/hotspot');
            const live = Date.now() - Date.parse(snapshot.updated) < 10000;
            $('captureStatus').textContent = live ? 'Listening for IPv4 TCP and UDP traffic in both directions'
              : snapshot.updated ? 'Capture stopped. Showing last observations.' : 'Hotspot capture is off';
            const alert = $('hotspotAlerts');
            const clients = snapshot.alerts || [];
            alert.hidden = !live || clients.length === 0;
            alert.textContent = 'Unusual TCP activity (20 destination ports on one host in 10 seconds): ' + clients.join(', ');
            const devices = $('hotspotDevices');
            devices.replaceChildren();
            const flows = snapshot.flows || [];
            const usage = new Map();
            for (const flow of flows) {
              const totals = usage.get(flow.client) || {sent: 0, received: 0};
              totals.sent += flow.outboundBytes || 0;
              totals.received += flow.inboundBytes || 0;
              usage.set(flow.client, totals);
            }
            // Formats an IPv4 packet-byte total for the device and destination tables.
            const formatBytes = value => {
              if (value < 1000) return value + ' B';
              const units = ['kB', 'MB', 'GB', 'TB'];
              let size = value / 1000, unit = 0;
              while (size >= 1000 && unit < units.length - 1) { size /= 1000; unit++; }
              return size.toFixed(1) + ' ' + units[unit];
            };
            for (const device of live && snapshot.devices || []) {
              const row = devices.insertRow();
              row.insertCell().textContent = device.name || 'Unavailable';
              row.insertCell().textContent = device.mac;
              const cell = row.insertCell();
              if (device.ip) {
                const button = document.createElement('button');
                button.textContent = device.ip;
                // Selects this device so its traffic and domain observations are easier to inspect.
                button.onclick = () => { $('historyIp').value = device.ip; refreshHotspot(); };
                cell.append(button);
                const totals = usage.get(device.ip) || {sent: 0, received: 0};
                row.insertCell().textContent = formatBytes(totals.sent);
                row.insertCell().textContent = formatBytes(totals.received);
              } else {
                cell.textContent = 'Unknown';
                row.insertCell().textContent = 'Unknown';
                row.insertCell().textContent = 'Unknown';
              }
            }
            if (!devices.rows.length) {
              const cell = devices.insertRow().insertCell();
              cell.colSpan = 5;
              cell.textContent = live && Array.isArray(snapshot.devices)
                ? 'No devices currently connected.' : 'Live device list unavailable.';
            }
            const selected = $('historyIp').value.trim();
            const sites = $('hotspotSites');
            sites.replaceChildren();
            const siteHistory = snapshot.sites || [];
            for (const [client, domain, source, destination, seen] of siteHistory) {
              if (selected && client !== selected) continue;
              const row = sites.insertRow();
              const clientCell = row.insertCell();
              const selectClient = document.createElement('button');
              selectClient.textContent = client;
              // Filters both history tables to the client IP on this domain observation.
              selectClient.onclick = () => { $('historyIp').value = client; refreshHotspot(); };
              clientCell.append(selectClient);
              const domainCell = row.insertCell();
              const link = document.createElement('a');
              link.href = 'https://' + domain + '/';
              link.target = '_blank';
              link.rel = 'noopener noreferrer';
              link.textContent = domain;
              domainCell.append(link);
              for (const value of [source, destination, new Date(seen).toLocaleString()]) {
                row.insertCell().textContent = value;
              }
            }
            if (!sites.rows.length) {
              const cell = sites.insertRow().insertCell();
              cell.colSpan = 5;
              cell.textContent = 'No matching domain observations.';
            }
            const body = $('hotspotRows');
            body.replaceChildren();
            // Sorts destination records by the timestamp of their latest observed packet.
            for (const flow of flows.slice().sort((a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen))) {
              if (selected && flow.client !== selected) continue;
              const row = body.insertRow();
              const clientCell = row.insertCell();
              const selectClient = document.createElement('button');
              selectClient.textContent = flow.client;
              // Filters hotspot history to the client IP on this destination record.
              selectClient.onclick = () => { $('historyIp').value = flow.client; refreshHotspot(); };
              clientCell.append(selectClient);
              row.insertCell().textContent = flow.destination;
              // Associates a previously observed domain with the same client and destination IP.
              const visibleSite = siteHistory.find(site => site[0] === flow.client && site[3] === flow.destination);
              const domainCell = row.insertCell();
              if (visibleSite) {
                const link = document.createElement('a');
                link.href = 'https://' + visibleSite[1] + '/';
                link.target = '_blank';
                link.rel = 'noopener noreferrer';
                link.textContent = visibleSite[1];
                domainCell.append(link);
              } else domainCell.textContent = 'Unavailable';
              for (const value of [flow.port, flow.protocol,
                formatBytes(flow.outboundBytes || 0), formatBytes(flow.inboundBytes || 0),
                new Date(flow.firstSeen).toLocaleString(), new Date(flow.lastSeen).toLocaleString()]) {
                row.insertCell().textContent = value;
              }
            }
            if (!body.rows.length) {
              const cell = body.insertRow().insertCell();
              cell.colSpan = 9;
              cell.textContent = 'No matching hotspot traffic yet.';
            }
          } catch {
            $('hotspotAlerts').hidden = true;
            $('captureStatus').textContent = 'Hotspot capture status unavailable';
          }
        }
        refreshHotspot();
        $('historyIp').addEventListener('input', refreshHotspot);
        setInterval(refreshHotspot, 2500);
        setInterval(refresh, 2500);
        </script>
        </html>
        """;
}
