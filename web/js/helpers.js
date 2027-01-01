// --- HELPER FUNCTIONS ---
function escapeHtml(text) {
    if (text == null) return '';
    return String(text)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// Human-readable message from anything that can be thrown/rejected.
function errMsg(e) {
    return (e && e.message) ? e.message : String(e);
}

// --- API LAYER ---
// fetch() only rejects on network failure; a 4xx/5xx resolves normally, so
// callers that skip the resp.ok check treat a server error as success (or
// crash later in .json()). apiFetch() turns any non-2xx into a thrown Error
// whose message carries the server's `{error: "..."}` JSON field or plain
// body text, so one try/catch at the call site covers both failure modes.
async function apiFetch(url, opts) {
    const resp = await fetch(url, opts);
    if (!resp.ok) {
        let detail = '';
        try {
            const text = (await resp.text()).trim();
            try {
                const j = JSON.parse(text);
                detail = (j && j.error) ? String(j.error) : text;
            } catch (_) {
                detail = text;
            }
        } catch (_) { /* unreadable body — status alone is enough */ }
        throw new Error(`HTTP ${resp.status}${detail ? ': ' + detail.slice(0, 200) : ''}`);
    }
    return resp;
}

async function apiJSON(url, opts) {
    return (await apiFetch(url, opts)).json();
}

// --- PLUGIN TIME LIMIT ---
// A plugin run the engine abandons at its time limit loses everything it
// would have found. Without saying so, such a scan just looks empty.
// What a scan did not check, one entry per plugin run:
//   {plugin, target, limit}                stopped at its time limit
//   {plugin, target, sent, lost}           half or more of its requests got no answer
//   {plugin, target, crashed}              ended in an error of its own
//   {plugin, target, held, reason, where}  requests left out: reason "writes"
//                                          (the user did not allow them) or
//                                          "risky" (they delete, pay, log out)
// One quiet line above the findings; a click opens the list.
function buildTimeoutNoticeHTML(all, open = false) {
    const runs = all || [];
    const held = why => runs.filter(t => t.held && t.reason === why);
    const crashed = runs.filter(t => t.crashed);
    const unanswered = runs.filter(t => t.lost);
    const stopped = runs.filter(t => !t.lost && !t.crashed && !t.held);
    const writes = held('writes'), risky = held('risky');
    const plugins = list => new Set(list.map(t => t.plugin)).size;
    const count = (n, what) => `${n} ${what}${n > 1 ? 's' : ''}`;
    const parts = [];
    const add = (list, text) => { if (list.length) parts.push(`${parts.length ? list.length : count(list.length, 'plugin run')} ${text}`); };
    add(crashed, 'crashed');
    add(stopped, 'ran out of time');
    add(unanswered, 'got no answers');
    if (writes.length) parts.push(`${count(plugins(writes), 'check')} left out requests that write`);
    if (risky.length) parts.push('dangerous buttons and links left alone');
    if (!parts.length) return '';
    const where = t => (t.where || []).join(', ') + (t.held > (t.where || []).length && (t.where || []).length >= 8 ? ', ...' : '');
    return `<details class="run-notice"${open ? ' open' : ''}>
        <summary><i class="fas fa-hourglass-end"></i> ${parts.join(' · ')}</summary>
        <div class="run-notice-body">
            ${runListHTML(crashed, 'Ended in an error inside DORM', t => t.target,
        'Not checked, so not proven safe. The details are in the DORM window.')}
            ${runListHTML(stopped, `Stopped at ${timeoutLimitText(stopped)}, findings lost`, t => t.target,
        'Usually the WAF Bypass delay, or a slow target. Shorten the delay, or raise the time limit on the Settings page.')}
            ${runListHTML(unanswered, 'Half or more of the requests got no answer', t => `${t.target} (${t.lost} of ${t.sent})`,
        'Not checked, so not proven safe. The target may be overloaded, down, or blocking the scan.')}
            ${runListHTML(writes, 'Left out, because they may store or change something', where,
        'To test these too, turn on "Allow checks that write to the target" on the New Scan page.')}
            ${runListHTML(risky, 'Found but not carried out, because they may delete, pay or log out', where,
        'The addresses are on the Site Map page. Test them by hand.')}
        </div>
    </details>`;
}

function runListHTML(runs, title, label, hint) {
    if (!runs.length) return '';
    const byPlugin = new Map();
    for (const r of runs) {
        if (!byPlugin.has(r.plugin)) byPlugin.set(r.plugin, new Set());
        String(label(r)).split(', ').filter(Boolean).forEach(x => byPlugin.get(r.plugin).add(x));
    }
    const rows = [...byPlugin].map(([name, targets]) =>
        `<li>${escapeHtml(name)} <span class="timeout-notice-dim">${escapeHtml([...targets].join(', '))}</span></li>`).join('');
    return `<div class="run-notice-title">${escapeHtml(title)}</div><ul>${rows}</ul><div class="timeout-notice-hint">${escapeHtml(hint)}</div>`;
}

// Why a scan checked nothing, or not every target. It stays on the page: a
// toast is gone before someone who waits for a scan looks again.
function buildScanProblemHTML(title, hint) {
    return `<div class="timeout-notice" role="alert">
        <div class="timeout-notice-head"><i class="fas fa-triangle-exclamation"></i> ${escapeHtml(title)}</div>
        <div class="timeout-notice-hint">${escapeHtml(hint)}</div>
    </div>`;
}

// --- TOASTS ---
// Non-blocking replacement for alert(): self-contained (no CSS dependency in
// dashboard.html), uses textContent so message text is never parsed as HTML.
function showToast(message, type = 'info', durationMs = 4500) {
    const colors = { error: '#EF4444', success: '#10B981', warn: '#F59E0B', info: '#3B82F6' };
    const color = colors[type] || colors.info;

    let host = document.getElementById('dorm-toast-host');
    if (!host) {
        host = document.createElement('div');
        host.id = 'dorm-toast-host';
        host.style.cssText = 'position:fixed; top:16px; right:16px; z-index:100000; display:flex; flex-direction:column; gap:8px; max-width:380px; pointer-events:none;';
        document.body.appendChild(host);
    }

    const toast = document.createElement('div');
    toast.setAttribute('role', type === 'error' ? 'alert' : 'status');
    toast.style.cssText = `pointer-events:auto; cursor:pointer; background:#161B22; color:#E6EDF3; border:1px solid rgba(255,255,255,0.1); border-left:3px solid ${color}; border-radius:6px; padding:10px 14px; font-size:13px; line-height:1.5; box-shadow:0 6px 20px rgba(0,0,0,0.45); white-space:pre-wrap; word-break:break-word;`;
    toast.textContent = message;
    toast.onclick = () => toast.remove();
    host.appendChild(toast);
    setTimeout(() => toast.remove(), durationMs);
}

// --- BATCHED REDRAWS ---
// Chart.update() / tab-bar rebuilds are expensive; a live scan can emit
// dozens of findings per second. Coalesce them to at most one per ~60ms.
// Deliberately setTimeout, not requestAnimationFrame: rAF is suspended while
// the tab is hidden, so a scan that finished in a background tab would leave
// the chart and target tabs stale until the user switched back.
const _queuedRedraws = new Set();
function queueRedraw(key, fn) {
    if (_queuedRedraws.has(key)) return;
    _queuedRedraws.add(key);
    setTimeout(() => {
        _queuedRedraws.delete(key);
        fn();
    }, 60);
}

// --- VULNERABILITY ROW RENDERING (shared by live scan + archived scan view) ---
const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

// The /scan SSE stream interleaves findings with control/keep-alive frames
// ({"Status":"CRAWLING_DOM"} every 3s during the DOM pre-scan, plus any
// status type added later). A real finding always carries Name and/or
// Severity (the plugin contract); control frames carry neither. Don't key off
// `Status` — models.Vulnerability has that field too (always empty today, but
// not a safe discriminator). Anything that is not a finding must be skipped,
// never rendered as an "Unnamed finding" row.
function isFinding(data) {
    return !!data && typeof data === 'object' && !!(data.Name || data.Severity);
}

// Normalizes one finding coming off the wire. Any field a plugin forgot to
// set must degrade to a sane default instead of throwing — one bad finding
// used to abort the whole SSE handler (TypeError on `.toUpperCase()`).
function normalizeFinding(data) {
    const target = data.Target || {};
    const name = String(data.Name || 'Unnamed finding');
    const severity = String(data.Severity || 'INFO').toUpperCase();
    return {
        name,
        severity,
        severityIndex: SEVERITY_ORDER.indexOf(severity),
        cvss: Number.isFinite(Number(data.CVSS)) ? Number(data.CVSS) : 0,
        host: String(target.IP || 'unknown'),
        port: target.Port != null ? target.Port : '',
        description: data.Description,
        solution: data.Solution,
        reference: data.Reference,
        engine: name.includes('Exploit') ? 'EDB' : (name.includes('Spider') ? 'Spider' : 'Plugin')
    };
}

// "host:port", or just the host for a finding on a host with no open port (0).
function targetLabel(host, port) {
    return port === 0 ? String(host) : `${host}:${port}`;
}

// Builds the summary <tr> + hidden detail <tr> pair for one finding.
// `rowId`/`detailId` are the element ids; `onclickAttr` is the full inline
// handler string for the summary row (callers differ in toggleDetail args).
function buildVulnRowHTML(f, rowId, detailId, onclickAttr) {
    const sev = escapeHtml(f.severity);
    const host = escapeHtml(f.host);
    return `
            <tr class="vuln-row" data-severity="${sev}" data-target="${host}" id="${rowId}" onclick="${onclickAttr}">
                <td><span class="badge sev-${sev}">${sev}</span></td>
                <td style="font-weight:bold; color:#fff;">${f.cvss.toFixed(1)}</td>
                <td style="color:#fff;">${escapeHtml(f.name)}</td>
                <td style="color:var(--text-dim); font-size:0.9em;">${f.engine}</td>
                <td>${escapeHtml(targetLabel(f.host, f.port))}</td>
                <td class="arrow"><i class="fas fa-chevron-down"></i></td>
            </tr>
            <tr class="detail-row" data-severity="${sev}" data-target="${host}" id="${detailId}">
                <td colspan="6" style="padding:0; border:none;">
                    <div class="detail-content">
                        <strong style="color:var(--accent)">ANALYSIS:</strong><br>${escapeHtml(f.description).replace(/\n/g, '<br>')}<br><br>
                        <strong style="color:var(--success)">SOLUTION:</strong><br>${escapeHtml(f.solution || "Apply patches.")}<br><br>
                        <em style="font-size:0.8em">Ref: ${escapeHtml(f.reference)}</em>
                    </div>
                </td>
            </tr>`;
}

function toggleAuth() {
    const el = document.getElementById('authContainer');
    const arrow = document.getElementById('authArrow');
    if (el.style.display === 'block') {
        el.style.display = 'none';
        arrow.classList.replace('fa-chevron-down', 'fa-chevron-right');
    } else {
        el.style.display = 'block';
        arrow.classList.replace('fa-chevron-right', 'fa-chevron-down');
    }
}

function toggleDetail(detailId, parentId) {
    // If only one arg passed, it's the old scanner logic where id is a number
    if (parentId === undefined) {
        parentId = 'row-' + detailId;
        detailId = 'detail-' + detailId;
    }
    const row = document.getElementById(detailId);
    const parent = document.getElementById(parentId);
    if (!row || !parent) return;
    if (row.style.display === 'table-row') {
        row.style.display = 'none';
        parent.classList.remove('open');
    } else {
        row.style.display = 'table-row';
        parent.classList.add('open');
    }
}

// The limit(s) the stopped plugin runs hit; records from before the limit was a
// setting carry none and hit 150 seconds.
function timeoutLimitText(timeouts) {
    const limits = [...new Set(timeouts.map(t => t.limit || 150))].sort((a, b) => a - b);
    return limits.length === 1 ? `the ${limits[0]}-second limit` : `their time limits (${limits.join(', ')} s)`;
}
