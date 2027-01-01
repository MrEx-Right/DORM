// --- TARGET EDITOR LINE NUMBERS ---
// Keeps the #targetLineNumbers gutter in sync with #targetInput's line count
// and scroll position, so the multi-target textarea reads like a code/terminal
// list rather than a plain prose text box.
function syncTargetLineNumbers() {
    const ta = document.getElementById('targetInput');
    const gutter = document.getElementById('targetLineNumbers');
    if (!ta || !gutter) return;
    const lineCount = ta.value.split('\n').length;
    let numbers = '';
    for (let i = 1; i <= lineCount; i++) numbers += i + '\n';
    gutter.textContent = numbers;
    gutter.scrollTop = ta.scrollTop;
}

function initTargetLineNumbers() {
    const ta = document.getElementById('targetInput');
    if (!ta) return;
    ta.addEventListener('input', syncTargetLineNumbers);
    ta.addEventListener('scroll', syncTargetLineNumbers);
    syncTargetLineNumbers();
}

// --- SCANNER LOGIC ---
function redrawLiveTimeouts() {
    queueRedraw('live-timeouts', () => {
        const box = document.getElementById('liveTimeouts');
        const open = !!box.querySelector('details[open]'); // a list the user is reading stays open
        box.innerHTML = buildTimeoutNoticeHTML(liveTimeouts, open);
    });
}

async function startScan() {
    // 1. Get raw input from textarea
    const rawTargets = document.getElementById('targetInput').value;
    const btn = document.getElementById('scanBtn');

    // STOP LOGIC: If button is red (STOP mode), halt the scan.
    if (btn.classList.contains('btn-danger')) {
        stopScan();
        return;
    }

    const authHeader = document.getElementById('authInput').value;
    const auth2 = (document.getElementById('auth2Input') || {}).value || '';
    const oast = (document.getElementById('oastInput') || {}).value || '';
    const writeTests = (document.getElementById('writeTestsToggle') || {}).checked === true;

    // --- WAF SETTINGS ---
    const wafDelay = document.getElementById('wafDelayInput') ? document.getElementById('wafDelayInput').value : "0";
    const wafJitter = document.getElementById('wafJitterInput') ? document.getElementById('wafJitterInput').value : "0";
    const wafNullByte = document.getElementById('wafNullByteToggle') ? document.getElementById('wafNullByteToggle').checked : false;
    const wafUEP = document.getElementById('wafUEPToggle') ? document.getElementById('wafUEPToggle').checked : false;
    const wafCaseAlt = document.getElementById('wafCaseAltToggle') ? document.getElementById('wafCaseAltToggle').checked : false;
    const wafHPP = document.getElementById('wafHPPToggle') ? document.getElementById('wafHPPToggle').checked : false;

    // 2. Get selected plugins from grid
    const selected = Array.from(document.querySelectorAll('.plugin-check:checked')).map(c => c.value);

    // 3. MULTI-TARGET LOGIC: Split by newline, trim, and remove empty lines
    const targetsArray = rawTargets.split('\n').map(t => t.trim()).filter(t => t !== '');
    if (targetsArray.length === 0) return showToast("Please enter at least one target!", 'warn');
    if (upstreamProxyMissing()) return;

    // Join multiple targets with a comma to send via GET request
    const targetString = targetsArray.join(',');

    btn.disabled = true; // a double click is one start
    const joined = await joinRunningScan();
    btn.disabled = false;
    if (joined) return;

    resetScanView();
    // Reset DOM Crawler feed on new scan
    if (typeof clearDOMFeed === 'function') {
        clearDOMFeed();
    }
    sessionStorage.setItem('dorm_scan', JSON.stringify({ kind: 'scan' }));
    enterScanMode(0);

    const cveRadar = false; // Toggle was removed from UI

    // Assign to global variable (Notice: query param is now "targets")
    followScan(`/scan?targets=${encodeURIComponent(targetString)}&plugins=${encodeURIComponent(selected.join(","))}&auth=${encodeURIComponent(authHeader)}&${morphRouteQuery()}&wafDelay=${wafDelay}&wafJitter=${wafJitter}&wafNullByte=${wafNullByte}&wafUEP=${wafUEP}&wafCaseAlt=${wafCaseAlt}&wafHPP=${wafHPP}${auth2.trim() ? '&auth2=' + encodeURIComponent(auth2.trim()) : ''}${oast.trim() ? '&oast=' + encodeURIComponent(oast.trim()) : ''}${writeTests ? '&writeTests=true' : ''}`);
}

// Empties the results of the last scan.
function resetScanView() {
    document.getElementById('tableBody').innerHTML = '';
    vulnCount = 0; scanResults = [];
    liveTimeouts = [];
    document.getElementById('liveTimeouts').innerHTML = '';
    document.getElementById('scanProblem').innerHTML = '';
    vulnChart.data.datasets[0].data = [0, 0, 0, 0, 0];
    vulnChart.update();
    liveTargetFilter = 'ALL';
    liveTargetCounts = {};
    renderTargetTabs('targetTabs', liveTargetCounts, liveTargetFilter, selectLiveTarget);
}

function showScanTime(seconds) {
    timerSeconds = seconds;
    const m = Math.floor(seconds / 60).toString().padStart(2, '0');
    const s = (seconds % 60).toString().padStart(2, '0');
    document.getElementById('timerDisplay').innerText = `${m}:${s}`;
}

// Turns START into STOP and runs the clock, for a scan that began `elapsed`
// seconds ago.
function enterScanMode(elapsed) {
    const btn = document.getElementById('scanBtn');
    btn.innerHTML = '<i class="fas fa-stop"></i> STOP SCAN';
    btn.classList.remove('btn-success');
    btn.classList.add('btn-danger');
    btn.style.backgroundColor = '#da3633';

    const began = Date.now() - elapsed * 1000;
    showScanTime(elapsed);
    clearInterval(timerInterval);
    timerInterval = setInterval(() => showScanTime(Math.round((Date.now() - began) / 1000)), 1000);
}

// --- COMING BACK TO A SCAN ---
// The scan runs in DORM, not in this page, and DORM keeps all it reported. A
// refreshed page, a new tab or a page that lost its connection reads it again
// from the start and can stop it.

// What this tab was showing: {kind: 'scan' | 'template', scanID, job}.
function recallScan() {
    try { return JSON.parse(sessionStorage.getItem('dorm_scan')) || {}; } catch (_) { return {}; }
}

function rememberScan(more) {
    sessionStorage.setItem('dorm_scan', JSON.stringify({ ...recallScan(), ...more }));
}

// The scan to come back to, or null. Server mode has its own version.
async function findLiveScan() {
    const live = await apiJSON('/api/scan/live');
    return live.targets ? { ...live, url: '/api/scan/live/stream' } : null;
}

// Shows a scan that this page did not start, or that it lost sight of.
function resumeScan(live) {
    if (live.template) return resumeTemplateScan(live);
    resetScanView();
    const input = document.getElementById('targetInput');
    if (!input.value.trim()) {
        input.value = live.targets.join('\n');
        syncTargetLineNumbers();
    }
    if (live.scanID) window.currentSitemapScanID = live.scanID;
    enterScanMode(live.elapsed);
    if (!live.running) clearInterval(timerInterval);
    followScan(live.url, !live.running);
}

// A second START, from a tab that did not know of the first, would end the
// scan that runs. Shows that one instead and returns true.
async function joinRunningScan() {
    try {
        const live = await findLiveScan();
        if (!live || !live.running || live.stopping) return false;
        showToast('A scan is already running. Here it is; stop it first to start another.', 'warn', 8000);
        resumeScan(live);
        switchView(live.template ? 'templates' : 'scanner');
        return true;
    } catch (_) {
        return false; // the start itself will say what is wrong
    }
}

// The page's connection broke; the scan goes on. Looks for it until it is
// back, or until the user gives up with STOP. still() says whether the page
// still waits, over() resets it.
async function reconnectScan(still, over) {
    showToast('Lost the connection to DORM. The scan goes on there; this page reconnects by itself.', 'warn', 8000);
    while (still()) {
        await new Promise(r => setTimeout(r, 2000));
        if (!still()) return;
        let live;
        try { live = await findLiveScan(); } catch (_) { continue; }
        if (!still()) return;
        if (live) return resumeScan(live);
        over();
        showToast('The scan is no longer running. What it found is in Scan History.', 'warn', 10000);
        return;
    }
}

// Shows a finished scan from the history: DORM itself no longer has it.
function showSavedScan(record) {
    resetScanView();
    window.currentSitemapScanID = record.id;
    (record.vulnerabilities || []).forEach(onScanFrame);
    liveTimeouts = record.timeouts || [];
    redrawLiveTimeouts();
    if (record.status === 'Stopped') showScanAborted();
    showScanTime(Math.max(0, Math.round((new Date(record.end_time) - new Date(record.start_time)) / 1000)) || 0);
}

// Called once when the page opens.
async function restoreScan() {
    const mine = recallScan();
    const live = await findLiveScan();
    if (live) return resumeScan(live);
    const record = mine.scanID && (window.allScanRecords || []).find(r => r.id === mine.scanID);
    if (!record) return;
    if (mine.kind === 'template') showSavedTemplateScan(record);
    else showSavedScan(record);
}

// Shows what a scan reports. replay = it has ended, this is a look back.
function followScan(url, replay = false) {
    const source = scanEventSource = new EventSource(url);

    source.onmessage = (e) => {
        let data;
        try {
            data = JSON.parse(e.data);
        } catch (err) {
            console.error("Malformed SSE frame, skipped:", e.data, err);
            return;
        }
        onScanFrame(data, replay);
    };

    source.onerror = (err) => {
        console.error("SSE Connection Error:", err);
        // /scan is a GET that STARTS a scan, so the browser's own reconnect
        // would be a new scan. Close the stream and come back to the running
        // one instead.
        if (scanEventSource !== source) return;
        source.close();
        scanEventSource = null;
        const btn = document.getElementById('scanBtn');
        reconnectScan(() => !scanEventSource && btn.classList.contains('btn-danger'), finishScanUI);
    };
}

function onScanFrame(data, replay) {
    if (data.Status === "STARTED") {
        if (data.ScanID) {
            window.currentSitemapScanID = data.ScanID;
            rememberScan({ scanID: data.ScanID });
        }
        return;
    }

    if (data.Status === "STOPPED") {
        showScanAborted();
        return;
    }

    if (data.Status === "DONE") {
        if (data.ScanID) {
            window.currentSitemapScanID = data.ScanID; // Save latest scan ID
        }
        if (sitemapPollInterval) {
            clearInterval(sitemapPollInterval);
            sitemapPollInterval = null;
            // do one last refresh
            if (typeof refreshSitemapSilently === 'function') refreshSitemapSilently();
        }
        finishScanUI(); // Reset UI
        return;
    }

    if (data.Status === "ERROR") {
        if (!replay) showToast("Scan Error: " + data.Message, 'error', 8000);
        document.getElementById('scanProblem').innerHTML = buildScanProblemHTML('The scan did not run', data.Message);
        finishScanUI(); // Reset UI immediately on error
        if (sitemapPollInterval) {
            clearInterval(sitemapPollInterval);
            sitemapPollInterval = null;
        }
        return;
    }

    // Some of the targets had no open port.
    if (data.Status === "UNREACHED") {
        const more = data.count - data.hosts.length;
        document.getElementById('scanProblem').innerHTML = buildScanProblemHTML(
            `${data.count} target${data.count > 1 ? 's' : ''} had no open port and ${data.count > 1 ? 'were' : 'was'} not checked`,
            data.hosts.join(', ') + (more ? ` and ${more} more` : ''));
        return;
    }

    // A plugin run that was cut short, or that left requests out.
    if (["TIMEOUT", "UNANSWERED", "CRASHED", "HELD"].includes(data.Status)) {
        liveTimeouts.push(data);
        redrawLiveTimeouts();
        return;
    }

    // Keep-alive / control frames (e.g. CRAWLING_DOM) are not findings.
    if (!isFinding(data)) return;

    const f = normalizeFinding(data);
    vulnCount++; scanResults.push(data);

    document.getElementById('tableBody').insertAdjacentHTML('beforeend',
        buildVulnRowHTML(f, `row-${vulnCount}`, `detail-${vulnCount}`, `toggleDetail(${vulnCount})`));

    liveTargetCounts[f.host] = (liveTargetCounts[f.host] || 0) + 1;
    queueRedraw('live-target-tabs', () =>
        renderTargetTabs('targetTabs', liveTargetCounts, liveTargetFilter, selectLiveTarget));
    // Only fold the freshly-inserted row into the current filter — a
    // full applyResultFilters() pass would collapse any detail panel
    // the user already has open while the scan is still streaming.
    const newRow = document.getElementById('row-' + vulnCount);
    if (newRow && !isRowVisible(newRow, vulnChart, liveTargetFilter)) {
        newRow.style.display = 'none';
    }

    if (f.severityIndex !== -1) {
        vulnChart.data.datasets[0].data[f.severityIndex]++;
        queueRedraw('live-chart', () => vulnChart.update());
    }
}

// NEW: STOP SCAN FUNCTION
async function stopScan() {
    const btn = document.getElementById('scanBtn');
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-stop"></i> STOPPING...';
    const source = scanEventSource;
    scanEventSource = null;
    if (source) source.close(); // Cut the connection
    try {
        await apiFetch('/stop'); // Send signal to backend
    } catch (e) {
        // Still tear the UI down below — a dead backend must not leave the
        // button stuck on STOP — but tell the user the stop may not have landed.
        showToast("Could not confirm the scan was stopped: " + errMsg(e), 'warn', 8000);
    }

    finishScanUI(); // Revert button
    showScanAborted();
}

function showScanAborted() {
    document.getElementById('tableBody').insertAdjacentHTML('beforeend',
        '<tr><td colspan="6" style="text-align:center; color:#da3633; font-weight:bold; padding:20px;">⛔ SCAN ABORTED BY USER</td></tr>');
}

// NEW: UI RESET HELPER
function finishScanUI() {
    clearInterval(timerInterval);

    const btn = document.getElementById('scanBtn');

    if (scanEventSource) {
        scanEventSource.close();
        scanEventSource = null;
    }

    // Ensure the DOM crawler spider stops walking
    setDOMCrawling(false);
    setDOMStatus('IDLE', '#94A3B8', 'rgba(148,163,184,0.1)', 'rgba(148,163,184,0.2)');

    // Hide CVE Banner if visible
    const banner = document.getElementById('cveScanningBanner');
    if (banner) banner.style.display = 'none';

    btn.disabled = false;
    btn.innerHTML = '<i class="fas fa-play"></i> START SCAN';
    btn.classList.remove('btn-danger');
    btn.style.backgroundColor = ''; // Revert to CSS color
    loadHistory();
}
