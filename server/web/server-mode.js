// --- SERVER MODE ("dorm serve") ---
// Loaded after the dashboard's own scripts, by server mode only. It adds the
// scan queue panel and changes two things about the dashboard:
//   - STOP stops the scan this page started, not whichever scan is running;
//   - a running scan can be watched from any page, at any time.
(function () {
    const JOBS = '/api/server/jobs';

    // --- Job IDs of this page's streams ---
    // /scan's first frame names the job. The Scanner and Scan Templates pages
    // create their EventSource themselves, so it is noted on the source, and
    // for this tab, which comes back to its own scan after a refresh.
    const NativeEventSource = window.EventSource;
    window.EventSource = class extends NativeEventSource {
        constructor(url, opts) {
            super(url, opts);
            const isStart = String(url).startsWith('/scan?');
            if (!isStart && !String(url).startsWith(JOBS + '/')) return;
            this.addEventListener('message', (e) => {
                let data;
                try { data = JSON.parse(e.data); } catch (_) { return; }
                if (data.Status === 'QUEUED') {
                    this.jobID = data.JobID;
                    rememberScan({ job: data.JobID });
                    if (isStart && data.Position > 0) showToast('Scan added to the server queue. It goes on if you close this page.', 'info');
                }
                if (data.Status) refresh();
            });
        }
    };

    const asLive = (job, template) => ({
        url: `${JOBS}/${encodeURIComponent(job.id)}/stream`, running: true, template,
        targets: job.targets.split(', '), scanID: job.scanId,
        elapsed: job.startedAt ? Math.max(0, Math.round((serverNow() - new Date(job.startedAt)) / 1000)) : 0,
    });

    // Only this tab's own scan: the server may be running someone else's.
    window.findLiveScan = async function () {
        const { job, kind } = recallScan();
        if (!job) return null;
        await load();
        const live = [state.running, ...state.queued].find(j => j && j.id === job);
        return live ? asLive(live, kind === 'template') : null;
    };
    window.joinRunningScan = async () => false; // a new scan waits its turn in the queue

    // --- STOP ---
    let stopping = null;
    const plainFetch = apiFetch;
    window.apiFetch = function (url, opts) {
        if (url !== '/stop') return plainFetch(url, opts);
        if (!stopping) return Promise.reject(new Error('the server has not queued this scan yet'));
        return plainFetch(`${JOBS}/${encodeURIComponent(stopping)}/cancel`, { method: 'POST' });
    };
    for (const [name, source] of [['stopScan', () => scanEventSource], ['stopTemplateScan', () => tplScanEventSource]]) {
        const original = window[name];
        window[name] = function () {
            // While the page reconnects there is no source.
            stopping = (source() || {}).jobID || recallScan().job || null;
            const result = original.apply(this, arguments);
            setTimeout(refresh, 500);
            return result;
        };
    }

    // --- WATCH ---
    function watch(job) {
        if (scanEventSource) {
            showToast('This page is already showing a scan.', 'warn');
            return;
        }
        sessionStorage.setItem('dorm_scan', JSON.stringify({ kind: 'scan', job: job.id }));
        clearDOMFeed();
        resumeScan(asLive(job, false));
        switchView('scanner');
    }

    // --- PANEL ---
    let state = null;
    let clockSkew = 0; // the server's clock minus this one, ms
    const serverNow = () => Date.now() + clockSkew;

    const style = document.createElement('style');
    style.textContent = `
        #srvPanel { position:fixed; right:18px; bottom:18px; z-index:900; width:320px; max-width:calc(100vw - 36px);
            background:var(--panel-bg); border:1px solid var(--border-default); border-radius:10px;
            font-size:12px; color:var(--text-main); box-shadow:0 8px 24px rgba(0,0,0,.45); }
        #srvPanel button { font:inherit; color:inherit; background:none; border:0; cursor:pointer; }
        #srvPanel button:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
        #srvHead { display:flex; align-items:center; gap:8px; width:100%; padding:10px 12px; text-align:left; }
        #srvDot { width:8px; height:8px; border-radius:50%; background:var(--text-tertiary); flex:none; }
        #srvDot.on { background:var(--success); }
        #srvDot.busy { background:var(--warning); }
        #srvDot.off { background:var(--danger); }
        #srvSummary { flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
        #srvBody { border-top:1px solid var(--panel-border); max-height:45vh; overflow:auto; padding:4px 12px 10px; }
        #srvBody h5 { margin:10px 0 4px; font-size:11px; font-weight:600; color:var(--text-dim); }
        .srv-row { display:flex; align-items:center; gap:8px; padding:4px 0; }
        .srv-row > span:first-child { flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
        .srv-dim { color:var(--text-dim); }
        #srvPanel .srv-btn { border:1px solid var(--border-default); border-radius:6px; padding:2px 8px; }
        #srvPanel .srv-btn:hover { background:var(--surface-2); }
    `;
    document.head.appendChild(style);

    const panel = document.createElement('section');
    panel.id = 'srvPanel';
    panel.setAttribute('aria-label', 'Server queue');
    panel.innerHTML = `
        <button id="srvHead" aria-expanded="false" aria-controls="srvBody">
            <span id="srvDot"></span><span id="srvSummary">Server mode</span><i class="fas fa-chevron-up" aria-hidden="true"></i>
        </button>
        <div id="srvBody" hidden></div>`;
    document.body.appendChild(panel);
    const head = document.getElementById('srvHead');
    const body = document.getElementById('srvBody');

    head.addEventListener('click', () => {
        body.hidden = !body.hidden;
        head.setAttribute('aria-expanded', String(!body.hidden));
        render();
    });
    body.addEventListener('click', async (e) => {
        const btn = e.target.closest('button[data-act]');
        if (!btn || !state) return;
        const job = [state.running, ...state.queued].find(j => j && j.id === btn.dataset.id);
        if (!job) return;
        if (btn.dataset.act === 'watch') return watch(job);
        try {
            await plainFetch(`${JOBS}/${encodeURIComponent(job.id)}/cancel`, { method: 'POST' });
        } catch (err) {
            showToast('Could not cancel the scan: ' + errMsg(err), 'error');
        }
        refresh();
    });

    const when = (t) => t ? new Date(t).toLocaleString() : 'not yet';
    const row = (text, right) => `<div class="srv-row"><span title="${escapeHtml(text)}">${escapeHtml(text)}</span>${right}</div>`;
    const button = (act, id, label) => `<button class="srv-btn" data-act="${act}" data-id="${escapeHtml(id)}">${label}</button>`;

    function render(offline) {
        const dot = document.getElementById('srvDot');
        const summary = document.getElementById('srvSummary');
        if (offline) {
            dot.className = 'off';
            summary.textContent = 'Server not reachable';
            return;
        }
        if (!state) return;
        const { running, queued, finished, updating, updates } = state;
        dot.className = running ? 'on' : updating ? 'busy' : '';
        summary.textContent = (running ? 'Scanning ' + running.targets : updating ? 'Updating: ' + updating : 'Server idle') +
            (queued.length ? ` · ${queued.length} queued` : '');
        if (body.hidden) return;
        let html = '';
        if (running) html += '<h5>Running</h5>' + row(running.targets, button('watch', running.id, 'Watch') + button('cancel', running.id, 'Stop'));
        if (queued.length) html += '<h5>Queue</h5>' + queued.map(j => row(j.targets, button('cancel', j.id, 'Remove'))).join('');
        if (finished.length) html += '<h5>Finished (results are in Scan History)</h5>' + finished.slice(0, 5).map(j =>
            row(j.targets, `<span class="srv-dim" title="${escapeHtml(j.error || when(j.finishedAt))}">${escapeHtml(j.state)}</span>`)).join('');
        html += '<h5>Updates</h5>' + updates.map(u =>
            row(u.name, `<span class="srv-dim" title="${escapeHtml(u.error || '')}">${u.name === updating ? 'running' : u.error ? 'failed, will retry' : escapeHtml(when(u.lastRun))}</span>`)).join('');
        body.innerHTML = html;
    }

    async function load() {
        state = await (await plainFetch(JOBS)).json();
        clockSkew = new Date(state.now) - Date.now();
    }

    async function refresh() {
        try {
            await load();
            render();
        } catch (_) {
            render(true);
        }
    }
    refresh();
    setInterval(() => { if (!document.hidden) refresh(); }, 5000);
})();
