// --- SETTINGS PAGE ---
// Scan-wide defaults (GET/POST /api/settings): how many requests one plugin
// run may have in flight, and how long a plugin may run on one target.

const SETTINGS_FIELDS = [
    {
        key: 'engineWorkers', input: 'setEngineWorkers',
        label: 'Requests per plugin',
        help: 'How many requests one plugin may have in flight against a target. A scan with a WAF Bypass delay always sends one at a time, and timing-based checks (time-based SQLi and NoSQLi, Blind RCE) always run one at a time: parallel requests would skew the response times they measure.',
    },
    {
        key: 'pluginTimeLimit', input: 'setPluginTimeLimit', unit: 's',
        label: 'Plugin time limit',
        help: 'How long a plugin may run on one target before it is stopped. A stopped plugin reports nothing for that target.',
    },
    {
        key: 'heavyTimeLimit', input: 'setHeavyTimeLimit', unit: 's',
        label: 'Heavy engine time limit',
        help: 'The same limit for the engines that send thousands of requests per target (listed below).',
    },
];

let settingsDefaults = null;

async function initSettingsView() {
    try {
        const [d, groups] = await Promise.all([apiJSON('/api/settings'), apiJSON('/plugins')]);
        settingsDefaults = d.defaults;
        const box = document.getElementById('settingsFields');
        box.innerHTML = SETTINGS_FIELDS.map(f => {
            const r = d.ranges[f.key];
            return `<label class="st-row" for="${f.input}">
                <span class="st-text"><span class="st-label">${escapeHtml(f.label)}</span>
                <span class="st-help">${escapeHtml(f.help)} Default ${d.defaults[f.key]}${f.unit || ''}, from ${r[0]} to ${r[1]}.</span></span>
                <span class="st-input"><input type="number" id="${f.input}" min="${r[0]}" max="${r[1]}" step="1" value="${Number(d.values[f.key])}">${f.unit ? `<span>${f.unit}</span>` : ''}</span>
            </label>`;
        }).join('');
        const heavy = [];
        for (const g of groups) for (const p of g.plugins) if (p.heavy) heavy.push(p.name);
        document.getElementById('settingsHeavy').innerHTML = heavy.map(n => `<span class="st-chip">${escapeHtml(n)}</span>`).join('');
        document.getElementById('settingsStatus').textContent = '';
    } catch (e) {
        showToast('Settings failed to load: ' + errMsg(e), 'error');
    }
}

async function saveSettings() {
    const body = {};
    for (const f of SETTINGS_FIELDS) body[f.key] = Math.round(Number(document.getElementById(f.input).value));
    try {
        await apiJSON('/api/settings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        document.getElementById('settingsStatus').textContent = 'Saved — the next scan uses these values.';
        showToast('Settings saved', 'success');
    } catch (e) {
        showToast('Save failed: ' + errMsg(e), 'error', 7000);
    }
}

function resetSettings() {
    if (!settingsDefaults) return;
    for (const f of SETTINGS_FIELDS) document.getElementById(f.input).value = settingsDefaults[f.key];
    document.getElementById('settingsStatus').textContent = 'Defaults filled in — press SAVE to keep them.';
}
