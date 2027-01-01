// --- INITIALIZATION ---
window.addEventListener('load', async () => {
    try {
        // Load Plugins
        const groupedPlugins = await apiJSON('/plugins');
        const grid = document.getElementById('pluginGrid');

        // Build once and assign once — `innerHTML +=` inside the loop re-parsed
        // and rebuilt the whole grid on every plugin (O(n^2) for ~100 plugins).
        const parts = [];
        // [{category, plugins: [{id, name, ...}]}] from the plugin catalog (catalog.go).
        // The checkbox value is the plugin ID: the scan filter resolves it to Name().
        for (const { category, plugins } of groupedPlugins) {

            // Add Category Header
            const catClass = category.replace(/\W/g, '');
            parts.push(`
                <div style="grid-column: 1 / -1; margin-top: 10px; border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 5px; margin-bottom: 5px; display: flex; justify-content: space-between; align-items: center;">
                    <h4 style="margin:0; color: var(--accent); font-size: 13px; text-transform: uppercase; letter-spacing: 1px;">${escapeHtml(category)}</h4>
                    <label style="font-size: 11px; color: var(--text-dim); cursor: pointer; display: flex; align-items: center; gap: 4px;">
                        <input type="checkbox" checked onchange="toggleCategory(this, '${catClass}')" style="margin:0;"> Select/deselect Group
                    </label>
                </div>
            `);

            plugins.forEach(p => {
                const id = escapeHtml(p.id);
                const escaped = escapeHtml(p.name);
                parts.push(`
                    <label class="plugin-item active-plugin category-${catClass}">
                        <div class="plugin-checkbox-wrapper">
                            <input type="checkbox" class="plugin-check custom-checkbox" onchange="this.closest('.plugin-item').classList.toggle('active-plugin', this.checked)" value="${id}" checked>
                            <span>${escaped}${p.writes ? ' <span class="writes-tag" title="Leaves test entries on the target. Runs only when the switch on the New Scan page is on.">writes to target</span>' : ''}</span>
                        </div>
                    </label>
                `);
            });
        }
        grid.innerHTML = parts.join('');

        restoreForm();
        await loadHistory();
        try {
            await restoreScan();
        } catch (e) {
            console.error('Could not come back to the scan:', e);
        }
        const view = sessionStorage.getItem('dorm_view');
        if (view && view !== 'scanner' && document.querySelector(`.nav-item[onclick="switchView('${CSS.escape(view)}')"]`)) switchView(view);
    } catch (e) {
        console.error("Initialization error:", e);
        showToast("Dashboard failed to initialize: " + errMsg(e), 'error', 10000);
    } finally {
        // Check if loader has already been shown in this session
        const loader = document.getElementById('dorm-loader');
        const hasBeenShown = sessionStorage.getItem('dorm_loader_shown');

        if (!hasBeenShown && loader) {
            // First time: Wait longer to show off the advanced animation (3.5s)
            setTimeout(() => {
                loader.classList.add('loader-hidden');
                setTimeout(() => {
                    loader.style.display = 'none';
                    sessionStorage.setItem('dorm_loader_shown', 'true');
                }, 1000); // Wait for CSS transition
            }, 10000);
        } else if (loader) {
            // F5/Refresh: Loader is already hidden by inline CSS, just clean up DOM state
            loader.style.display = 'none';
        }
    }
});

window.toggleCategory = function (cb, catClass) {
    document.querySelectorAll('.category-' + catClass + ' .plugin-check').forEach(input => {
        input.checked = cb.checked;
        input.closest('.plugin-item').classList.toggle('active-plugin', cb.checked);
    });
};

// --- SETTINGS OVER A REFRESH ---
// What is filled in on the scan pages comes back after a refresh of this tab.
// Logins do not: they are never written to the browser's storage, and neither
// is an address with a user name in it.
const KEPT_FIELDS = ['targetInput', 'tplTargetInput', 'oastInput', 'proxyUrlInput', 'wafDelayInput', 'wafJitterInput'];
const KEPT_TOGGLES = ['writeTestsToggle', 'proxyToggle', 'wafNullByteToggle', 'wafUEPToggle', 'wafCaseAltToggle', 'wafHPPToggle'];
let formReady = false; // the plugin list is there and the old settings are back

function saveForm() {
    if (!formReady) return;
    const value = id => (document.getElementById(id) || {}).value || '';
    const form = { fields: {}, toggles: {}, off: [], templates: [...selectedTemplateIds] };
    KEPT_FIELDS.forEach(id => { if (!value(id).includes('@')) form.fields[id] = value(id); });
    KEPT_TOGGLES.forEach(id => { form.toggles[id] = (document.getElementById(id) || {}).checked === true; });
    document.querySelectorAll('.plugin-check:not(:checked)').forEach(c => form.off.push(c.value));
    form.login = !!(value('authInput').trim() || value('auth2Input').trim());
    sessionStorage.setItem('dorm_form', JSON.stringify(form));
}

function restoreForm() {
    let form = null;
    try { form = JSON.parse(sessionStorage.getItem('dorm_form')); } catch (_) { /* start fresh */ }
    formReady = true;
    if (!form) return;
    for (const [id, v] of Object.entries(form.fields)) {
        const el = document.getElementById(id);
        if (el) el.value = v;
    }
    for (const [id, on] of Object.entries(form.toggles)) {
        const el = document.getElementById(id);
        if (el && el.checked !== on) {
            el.checked = on;
            el.dispatchEvent(new Event('change', { bubbles: true }));
        }
    }
    const off = new Set(form.off);
    document.querySelectorAll('.plugin-check').forEach(c => {
        c.checked = !off.has(c.value);
        c.closest('.plugin-item').classList.toggle('active-plugin', c.checked);
    });
    document.querySelectorAll('input[onchange^="toggleCategory"]').forEach(group => {
        const category = group.getAttribute('onchange').match(/'(\w+)'/)[1];
        group.checked = !!document.querySelector(`.category-${category} .plugin-check:checked`);
    });
    selectedTemplateIds = new Set(form.templates);
    syncTargetLineNumbers();
    if (form.login) showToast('The login under Auth Options is not kept over a refresh. Enter it again before the next scan.', 'warn', 9000);
}

document.addEventListener('change', saveForm);
window.addEventListener('pagehide', saveForm);
