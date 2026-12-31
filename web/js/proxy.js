// --- PROXY PAGE (live requests and answers) ---
// Reads /api/traffic once a second while the page is open. The server does
// the filtering, so the browser never holds more than the rows it shows.
// Everything a target sent is written with textContent, never as HTML.
const PX_PAGE = 200;
const PX_HEX_BYTES = 64 * 1024;

const px = {
    timer: null,
    busy: false,
    again: false,      // a filter changed while a poll was running
    paused: false,
    pointerDown: false, // a redraw between press and release would lose the click
    items: [],
    run: 0,            // only this plugin run (0 = all)
    selected: 0,
    detail: null,
    view: { request: 'raw', response: 'raw', talk: 'raw' },
};

const pxEl = id => document.getElementById(id);

// Where each part of the detail is shown.
const PX_PANE = { request: 'pxReq', response: 'pxResp', talk: 'pxTalk' };

// A raw connection: a conversation instead of a request and its answer.
const pxIsRaw = r => r.method === 'TCP' || r.method === 'TLS';

// --- LIST ---

function pxQuery(extra) {
    const q = new URLSearchParams({ limit: PX_PAGE });
    const set = (k, v) => { if (v) q.set(k, v); };
    set('q', pxEl('pxSearch').value.trim());
    set('plugin', pxEl('pxPlugin').value);
    set('method', pxEl('pxMethod').value);
    set('status', pxEl('pxStatus').value);
    set('run', px.run);
    for (const k in extra) set(k, extra[k]);
    return '/api/traffic?' + q;
}

// The list follows new requests only while its top is in view: further down
// the user is reading.
function pxFollowing() {
    return !px.paused && !px.pointerDown && pxEl('pxList').scrollTop < 8;
}

async function pxPoll(force) {
    if (px.busy) {
        px.again = px.again || !!force;
        return;
    }
    px.busy = true;
    try {
        const page = await apiJSON(pxQuery());
        pxRenderBar(page);
        if (force || pxFollowing()) {
            px.items = page.items;
            pxRenderRows(page);
        }
        const x = px.detail;
        if (x && x.id === px.selected && (x.state === 'waiting' || x.state === 'receiving')) await pxLoadDetail(x.id);
        pxEl('pxOffline').style.display = 'none';
    } catch (e) {
        pxEl('pxOffline').textContent = 'Could not read the traffic record: ' + errMsg(e);
        pxEl('pxOffline').style.display = '';
    } finally {
        px.busy = false;
        if (px.again) {
            px.again = false;
            pxPoll(true);
        }
    }
}

function pxRefilter() {
    pxEl('pxList').scrollTop = 0;
    pxPoll(true);
}

async function pxLoadOlder() {
    const last = px.items[px.items.length - 1];
    if (!last) return;
    try {
        const page = await apiJSON(pxQuery({ before: last.id }));
        px.items = px.items.concat(page.items);
        pxRenderRows(page);
    } catch (e) {
        showToast('Could not load older requests: ' + errMsg(e), 'error');
    }
}

function pxRenderBar(page) {
    pxEl('pxRecord').checked = page.recording;
    pxEl('pxRecordLabel').textContent = page.recording ? 'RECORDING' : 'NOT RECORDING';
    const n = v => v.toLocaleString('en-US');
    let text = page.matched === page.total ? `${n(page.total)} requests` : `${n(page.matched)} of ${n(page.total)} requests`;
    if (page.dropped) text += ` · ${n(page.dropped)} older ones no longer kept`;
    if (!pxFollowing()) text += px.paused ? ' · paused' : ' · scroll to the top to follow';
    pxEl('pxCount').textContent = text;

    // The plugin filter lists whoever has sent something so far.
    const sel = pxEl('pxPlugin');
    if (document.activeElement === sel) return; // it may be open
    const names = Object.keys(page.plugins).sort((a, b) => a.localeCompare(b));
    if (sel.value && !names.includes(sel.value)) names.push(sel.value);
    const value = sel.value;
    sel.replaceChildren(new Option('All plugins', ''), ...names.map(p => new Option(`${p} (${n(page.plugins[p] || 0)})`, p)));
    sel.value = value;
}

function pxSize(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1024 / 1024).toFixed(1) + ' MB';
}

function pxStatusClass(r) {
    if (r.state === 'failed') return 'px-bad';
    if (!r.status) return 'px-dim';
    return ['px-dim', 'px-dim', 'px-good', 'px-info', 'px-warn', 'px-bad'][Math.floor(r.status / 100)] || 'px-dim';
}

function pxRowHTML(r) {
    let status = r.status || '…';
    if (r.state === 'failed') status = 'failed';
    else if (r.method === 'CONNECT') status = 'tunnel';
    else if (pxIsRaw(r) && r.state !== 'waiting') status = r.state === 'done' ? 'ok' : 'open';
    const time = new Date(r.time).toLocaleTimeString('en-GB') + '.' + String(new Date(r.time).getMilliseconds()).padStart(3, '0');
    const answered = r.state !== 'waiting' && !(pxIsRaw(r) && r.state === 'receiving');
    return `<tr data-id="${r.id}"${r.id === px.selected ? ' class="selected"' : ''}>
        <td class="px-dim">${r.id}</td>
        <td class="px-dim">${time}</td>
        <td title="${escapeHtml(r.plugin)}">${escapeHtml(r.plugin)}</td>
        <td><b>${escapeHtml(r.method)}</b></td>
        <td class="px-url" title="${escapeHtml(r.error || r.url)}">${escapeHtml(pxIsRaw(r) ? r.host : r.url)}</td>
        <td class="${pxStatusClass(r)}"><b>${escapeHtml(status)}</b></td>
        <td class="px-dim" title="${escapeHtml(r.type || '')}">${escapeHtml(r.type || '')}</td>
        <td class="px-num">${r.state === 'done' ? pxSize(r.size) : ''}</td>
        <td class="px-num">${answered ? r.ms + ' ms' : ''}</td>
    </tr>`;
}

function pxRenderRows(page) {
    const body = pxEl('pxRows');
    if (!px.items.length) {
        const filtered = page.total > 0;
        body.innerHTML = `<tr class="px-empty"><td colspan="9">${filtered ? 'No request matches the filter.'
            : page.recording ? 'Nothing yet. Start a scan and its requests appear here as they are sent.'
                : 'Recording is off.'}</td></tr>`;
    } else {
        body.innerHTML = px.items.map(pxRowHTML).join('');
    }
    // A full last page means there may be more.
    pxEl('pxOlder').style.display = px.items.length && page.items.length === PX_PAGE ? '' : 'none';
}

// --- DETAIL ---

async function pxSelect(id) {
    px.selected = id;
    pxEl('pxRows').querySelectorAll('tr.selected').forEach(tr => tr.classList.remove('selected'));
    const row = pxEl('pxRows').querySelector(`tr[data-id="${id}"]`);
    if (row) {
        row.classList.add('selected');
        row.scrollIntoView({ block: 'nearest' });
    }
    try {
        await pxLoadDetail(id);
    } catch (e) {
        showToast(errMsg(e), 'warn');
    }
}

async function pxLoadDetail(id) {
    const x = await apiJSON('/api/traffic/get?id=' + id);
    if (id !== px.selected) return; // another row was picked meanwhile
    px.detail = x;
    pxRenderDetail();
}

function pxBytes(msg) {
    if (msg.base64) return Uint8Array.from(atob(msg.base64), c => c.charCodeAt(0));
    return new TextEncoder().encode(msg.text || '');
}

function pxHeader(msg, name) {
    const h = (msg.headers || []).find(([k]) => k.toLowerCase() === name);
    return h ? h[1] : '';
}

// The body as text, or null when it is binary.
function pxText(msg) {
    if (!msg.base64) return msg.text || '';
    const type = pxHeader(msg, 'content-type');
    if (!/text|json|xml|javascript|urlencoded/i.test(type)) return null;
    const charset = (/charset=["']?([\w-]+)/i.exec(type) || [])[1] || 'windows-1252';
    try {
        return new TextDecoder(charset).decode(pxBytes(msg));
    } catch (_) { // a charset the browser does not know
        return new TextDecoder('windows-1252').decode(pxBytes(msg));
    }
}

// Re-indents JSON without parsing the values: JSON.parse would round long
// numbers, and what is shown must be what was sent.
function pxPrettyJSON(text) {
    try { JSON.parse(text); } catch (_) { return null; }
    let out = '', depth = 0;
    const line = () => '\n' + '  '.repeat(depth);
    for (const [t] of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\],:]|[^\s{}[\],:"]+/g)) {
        if (t === '{' || t === '[') {
            depth++;
            out += t + line();
        } else if (t === '}' || t === ']') {
            depth--;
            out = /[{[]\s*$/.test(out.slice(-2 * depth - 4)) ? out.trimEnd() + t : out + line() + t;
        } else if (t === ',') out += t + line();
        else if (t === ':') out += ': ';
        else out += t;
    }
    return out;
}

function pxPretty(msg) {
    const text = pxText(msg);
    if (text === null) return null;
    if (/urlencoded/i.test(pxHeader(msg, 'content-type'))) {
        return text.split('&').map(p => {
            try { return decodeURIComponent(p.replace(/\+/g, ' ')); } catch (_) { return p; }
        }).join('\n');
    }
    return pxPrettyJSON(text) || text;
}

function pxHex(bytes) {
    const lines = [];
    for (let i = 0; i < Math.min(bytes.length, PX_HEX_BYTES); i += 16) {
        const part = [...bytes.subarray(i, i + 16)];
        lines.push(i.toString(16).padStart(8, '0') + '  ' +
            part.map(b => b.toString(16).padStart(2, '0')).join(' ').padEnd(47) + '  ' +
            part.map(b => b > 31 && b < 127 ? String.fromCharCode(b) : '.').join(''));
    }
    if (bytes.length > PX_HEX_BYTES) lines.push(`… the first ${pxSize(PX_HEX_BYTES)} of ${pxSize(bytes.length)}`);
    return lines.join('\n');
}

function pxSpan(cls, text) {
    const s = document.createElement('span');
    s.className = cls;
    s.textContent = text;
    return s;
}

// What the pane says about the message besides its content.
function pxNotes(side, msg) {
    const notes = [];
    const x = px.detail;
    if (side === 'response' && msg) {
        if (msg.remote) notes.push('from ' + msg.remote);
        notes.push(`${x.ms} ms to the headers, ${msg.ms || 0} ms in all`);
    }
    if (msg) {
        notes.push(msg.size ? 'body ' + pxSize(msg.size) : 'no body');
        if (msg.unpacked) notes.push('sent gzipped, shown unpacked');
        if (msg.truncated) notes.push('only the first 1 MB is kept');
        if (msg.unfinished) notes.push(msg.size ? 'the plugin stopped reading here' : 'the plugin did not read the body');
        if (msg.error) notes.push('broke off: ' + msg.error);
    }
    return notes.join(' · ');
}

function pxMissing(side) {
    const x = px.detail;
    if (x.method === 'CONNECT') return 'An HTTPS tunnel of another program through port 8081. Its content is encrypted, so DORM sees only the host.';
    if (x.expired) return 'No longer kept: newer requests needed the space.';
    if (side === 'response') {
        if (x.state === 'failed') return 'No answer: ' + x.error;
        if (x.state === 'waiting') return 'Waiting for the answer…';
        if (x.state === 'receiving') return `HTTP ${x.status}. The body is still being read…`;
    }
    return 'The content of this request was not recorded.';
}

// A raw connection, step by step in the order it happened.
function pxRenderTalk(out, talk) {
    const x = px.detail;
    const note = [];
    if (x.state === 'done') note.push(`${pxSize(x.size)} received in ${x.ms} ms`);
    if (talk && talk.truncated) note.push('only the beginning is kept');
    pxEl('pxTalkNote').textContent = note.join(' · ');
    if (!talk) {
        let why = 'The content of this connection was not recorded.';
        if (x.expired) why = 'No longer kept: newer requests needed the space.';
        else if (x.state === 'failed') why = 'No connection: ' + x.error;
        else if (x.state !== 'done') why = 'The connection is still open. What was said appears when it ends…';
        out.append(pxSpan('px-dim', why));
        return;
    }
    if (!talk.steps.length) {
        out.append(pxSpan('px-dim', 'The connection was opened and closed again without a word: the plugin only checked that the port answers.'));
        return;
    }
    for (const s of talk.steps) {
        const step = document.createElement('span');
        step.className = `px-step px-from-${s.from === 'dorm' ? 'dorm' : 'target'}${s.note ? ' px-event' : ''}`;
        const who = document.createElement('b');
        who.textContent = s.from === 'dorm' ? 'DORM' : 'Target';
        step.append(who, pxSpan('px-dim', `  +${s.ms} ms`));
        if (s.note) {
            step.append(pxSpan('px-dim', '  ' + s.note), '\n');
        } else {
            const text = px.view.talk === 'hex' ? null : pxStepText(s);
            step.append('\n', (text === null ? pxHex(pxBytes(s)) : text).replace(/\r?\n$/, ''), '\n');
        }
        out.append(step);
    }
}

// A step as text, or null when it is a binary protocol. Text that is not
// UTF-8 has no control characters: an older charset.
function pxStepText(s) {
    if (!s.base64) return s.text || '';
    const bytes = pxBytes(s);
    if (bytes.some(b => (b < 32 && b !== 9 && b !== 10 && b !== 13 && b !== 27) || b === 127)) return null;
    return new TextDecoder('windows-1252').decode(bytes);
}

function pxRenderPane(side) {
    const msg = px.detail[side];
    const out = pxEl(PX_PANE[side] + 'Body');
    if (side !== 'talk') pxEl(PX_PANE[side] + 'Note').textContent = pxNotes(side, msg);
    document.querySelectorAll(`#pxDetail [data-side="${side}"][data-view]`).forEach(b =>
        b.classList.toggle('active', b.dataset.view === px.view[side]));
    out.replaceChildren();
    if (side === 'talk') {
        pxRenderTalk(out, msg);
        return;
    }
    if (!msg) {
        out.append(pxSpan('px-dim', pxMissing(side)));
        return;
    }
    if (px.view[side] === 'hex') {
        out.append(pxHex(pxBytes(msg)) || pxSpan('px-dim', 'No body.'));
        return;
    }
    if (px.view[side] === 'pretty') {
        const text = pxPretty(msg);
        out.append(text === null ? pxSpan('px-dim', 'Binary body: see Hex.') : text || pxSpan('px-dim', 'No body.'));
        return;
    }
    out.append(pxSpan('px-line', msg.line), '\n');
    for (const [k, v] of msg.headers || []) out.append(pxSpan('px-hname', k), ': ' + v + '\n');
    const text = pxText(msg);
    out.append('\n', text === null ? pxSpan('px-dim', `(${pxSize(msg.size)} of binary data: see Hex)`) : text);
}

function pxRenderDetail() {
    const x = px.detail;
    pxEl('pxDetail').style.display = '';
    pxEl('pxDetailTitle').textContent = `#${x.id} · ${x.plugin}`;
    pxEl('pxRunBtn').style.display = x.run && x.run !== px.run ? '' : 'none';
    const raw = pxIsRaw(x);
    pxEl('pxTalk').style.display = raw ? '' : 'none';
    pxEl('pxPanes').style.display = raw ? 'none' : '';
    (raw ? ['talk'] : ['request', 'response']).forEach(pxRenderPane);
}

function pxSetView(btn) {
    px.view[btn.dataset.side] = btn.dataset.view;
    if (px.detail) pxRenderPane(btn.dataset.side);
}

function pxCopy(side) {
    navigator.clipboard.writeText(pxEl(PX_PANE[side] + 'Body').textContent).then(
        () => showToast('Copied', 'success', 1500),
        () => showToast('Clipboard not available', 'error')
    );
}

// --- CONTROLS ---

function pxSetRun(run) {
    px.run = run;
    pxEl('pxRunChip').style.display = run ? '' : 'none';
    if (run) pxEl('pxRunName').textContent = 'Only this run of ' + px.detail.plugin;
    if (px.detail) pxRenderDetail();
    pxRefilter();
}

function pxTogglePause() {
    px.paused = !px.paused;
    pxEl('pxPause').innerHTML = px.paused ? '<i class="fas fa-play"></i> RESUME' : '<i class="fas fa-pause"></i> PAUSE';
    if (!px.paused) pxRefilter();
}

async function pxSetRecording(on) {
    try {
        await apiJSON('/api/traffic/recording?on=' + on, { method: 'POST' });
    } catch (e) {
        showToast('Could not switch recording: ' + errMsg(e), 'error');
    }
    pxPoll(true);
}

async function pxClear() {
    try {
        await apiJSON('/api/traffic/clear', { method: 'POST' });
    } catch (e) {
        showToast('Could not clear the record: ' + errMsg(e), 'error');
        return;
    }
    px.selected = 0;
    px.detail = null;
    pxEl('pxDetail').style.display = 'none';
    pxSetRun(0);
}

function initProxyView() {
    stopProxyPolling();
    pxPoll(true);
    px.timer = setInterval(pxPoll, 1000);
}

function stopProxyPolling() {
    clearInterval(px.timer);
    px.timer = null;
}

window.addEventListener('load', () => {
    let typing;
    pxEl('pxSearch').addEventListener('input', () => {
        clearTimeout(typing);
        typing = setTimeout(pxRefilter, 250);
    });
    ['pxPlugin', 'pxMethod', 'pxStatus'].forEach(id => pxEl(id).addEventListener('change', e => {
        e.target.blur(); // its options are refreshed only while it has no focus
        pxRefilter();
    }));

    const list = pxEl('pxList');
    list.addEventListener('pointerdown', () => { px.pointerDown = true; });
    window.addEventListener('pointerup', () => { px.pointerDown = false; });
    window.addEventListener('pointercancel', () => { px.pointerDown = false; });
    list.addEventListener('click', e => {
        const row = e.target.closest('tr[data-id]');
        if (row) pxSelect(Number(row.dataset.id));
    });
    // Up and down walk through the list, as in a mail program.
    list.addEventListener('keydown', e => {
        const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
        if (!step) return;
        e.preventDefault();
        const at = px.items.findIndex(r => r.id === px.selected);
        const next = px.items[at < 0 ? 0 : at + step];
        if (next) pxSelect(next.id);
    });
});
