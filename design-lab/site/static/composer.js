/* Command composer: send a command or a BOF file to one or more beacons.
   BOF autocomplete comes from the deployment's own registry (GET /api/bofs),
   i.e. the modules the operator registered for their beacons. Nothing is bundled. */
(() => {
  const LS_HISTORY = 'unkn0wnc2.cmd.history';
  let beacons = [];
  let bofs = null;
  let selected = [];      // [{id, hostname, last_seen, ...}]
  let history = [];
  try { history = JSON.parse(localStorage.getItem(LS_HISTORY) || '[]') || []; } catch (e) { history = []; }

  let root = null;
  let mode = 'command';   // 'command' | 'bof'
  let suggestIndex = -1;
  let suggestions = [];
  let bofFile = null;

  const $ = id => (root ? root.querySelector('#' + id) : document.getElementById(id));

  function isOn(b) { return typeof isOnline === 'function' ? isOnline(b.last_seen) : false; }

  async function ensureData() {
    if (!beacons.length) {
      try {
        const r = await authFetch('/api/beacons?limit=500');
        if (r && r.ok) { const j = await r.json(); beacons = j.beacons || (j.data && j.data.beacons) || []; }
      } catch (e) {}
    }
    if (bofs === null) {
      try {
        const r = await authFetch('/api/bofs');
        if (r && r.ok) { const j = await r.json(); bofs = j.data || j.bofs || []; }
      } catch (e) { bofs = []; }
      if (!Array.isArray(bofs)) bofs = [];
    }
  }

  function build() {
    root = document.createElement('div');
    root.className = 'cmd-bg';
    root.innerHTML = `
      <div class="cmd-box" role="dialog" aria-modal="true" aria-labelledby="cmdTitle">
        <div class="cmd-head">
          <h3 id="cmdTitle">Send command</h3>
          <button type="button" class="cmd-x" aria-label="Close">✕</button>
        </div>

        <div class="cmd-section">
          <div class="cmd-label">Targets</div>
          <div class="cmd-chips" id="cmdChips"></div>
          <div class="cmd-search-wrap">
            <input type="text" id="cmdBeaconSearch" class="cmd-input" placeholder="Add beacon (hostname, IP, id)..." autocomplete="off">
            <div class="cmd-drop" id="cmdBeaconList" hidden></div>
          </div>
          <div class="cmd-summary" id="cmdSummary"></div>
        </div>

        <div class="cmd-section">
          <div class="cmd-label">Payload</div>
          <div class="cmd-modes" role="tablist" aria-label="Payload type">
            <button type="button" class="cmd-mode active" data-mode="command" role="tab" aria-selected="true">Command</button>
            <button type="button" class="cmd-mode" data-mode="bof" role="tab" aria-selected="false">Load BOF file</button>
          </div>

          <div id="cmdModeCommand">
            <div class="cmd-editor-wrap">
              <textarea id="cmdInput" class="cmd-text" rows="2" spellcheck="false" placeholder="Shell command, or bof:<name> for a module registered on your beacons"></textarea>
              <div class="cmd-drop" id="cmdSuggest" hidden></div>
            </div>
            <div class="cmd-meta">
              <span id="cmdEstimate"></span>
              <span id="cmdUsage"></span>
            </div>
          </div>

          <div id="cmdModeBof" hidden>
            <label class="cmd-file" for="cmdBofFile">
              <span class="cmd-file-btn">Choose .bof / .o / .obj</span>
              <span class="cmd-file-name" id="cmdBofFileName">No file selected</span>
              <input type="file" id="cmdBofFile" accept=".bof,.o,.obj" hidden>
            </label>
            <input type="text" id="cmdBofArgs" class="cmd-input" placeholder="arguments (optional)" autocomplete="off" style="margin-top: 8px;">
            <div class="cmd-meta"><span id="cmdBofNote">The object is delivered inside the task and loaded in-process by the beacon.</span></div>
          </div>
        </div>

        <div class="cmd-section" id="cmdHistoryWrap" hidden>
          <div class="cmd-label">Recent</div>
          <div class="cmd-lib" id="cmdHistory"></div>
        </div>

        <div class="cmd-foot">
          <span class="cmd-hint" id="cmdHint"></span>
          <button type="button" class="cmd-cancel">Cancel</button>
          <button type="button" class="cmd-send" id="cmdSend">Send</button>
        </div>
      </div>`;
    document.body.appendChild(root);

    root.querySelector('.cmd-x').addEventListener('click', close);
    root.querySelector('.cmd-cancel').addEventListener('click', close);
    root.addEventListener('click', e => { if (e.target === root) close(); });
    $('cmdSend').addEventListener('click', send);

    const search = $('cmdBeaconSearch');
    search.addEventListener('focus', renderBeaconList);
    search.addEventListener('click', renderBeaconList);
    search.addEventListener('input', renderBeaconList);
    search.addEventListener('keydown', e => {
      if (e.key === 'Enter') { const first = $('cmdBeaconList').querySelector('.cmd-drop-item'); if (first) { e.preventDefault(); first.click(); } }
      if (e.key === 'Escape') { e.stopPropagation(); if (!$('cmdBeaconList').hidden) $('cmdBeaconList').hidden = true; else close(); }
    });
    search.addEventListener('blur', () => setTimeout(() => { const l = $('cmdBeaconList'); if (l && document.activeElement !== search) l.hidden = true; }, 150));

    const input = $('cmdInput');
    input.addEventListener('input', onCommandInput);
    input.addEventListener('keydown', onCommandKey);

    // mode switch
    root.querySelectorAll('.cmd-mode').forEach(b => b.addEventListener('click', () => setMode(b.dataset.mode)));

    // BOF file picker
    $('cmdBofFile').addEventListener('change', e => {
      bofFile = (e.target.files && e.target.files[0]) || null;
      $('cmdBofFileName').textContent = bofFile ? bofFile.name + ' (' + Math.max(1, Math.round(bofFile.size / 1024)) + ' KB)' : 'No file selected';
      updateSendState();
    });
    $('cmdBofArgs').addEventListener('input', updateSendState);
  }

  function setMode(m) {
    mode = m;
    root.querySelectorAll('.cmd-mode').forEach(b => { const on = b.dataset.mode === m; b.classList.toggle('active', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); });
    $('cmdModeCommand').hidden = m !== 'command';
    $('cmdModeBof').hidden = m !== 'bof';
    updateSendState();
  }

  // ---------- targets ----------
  function renderChips() {
    const host = $('cmdChips');
    if (!selected.length) { host.innerHTML = '<span class="cmd-empty">No targets yet - search below or open this from a beacon.</span>'; }
    else {
      host.innerHTML = selected.map(b =>
        `<span class="cmd-chip"><span class="cmd-dot${isOn(b) ? ' on' : ''}"></span>${escapeHtml(b.hostname || b.id)}<button type="button" class="cmd-chip-x" data-id="${escapeHtml(b.id)}" aria-label="Remove ${escapeHtml(b.hostname || b.id)}">✕</button></span>`).join('');
    }
    const online = selected.filter(isOn).length, offline = selected.length - online;
    $('cmdSummary').textContent = selected.length
      ? `${online} online${offline ? ' · ' + offline + ' offline will queue' : ''}`
      : '';
    updateSendState();
  }

  function renderBeaconList() {
    const list = $('cmdBeaconList');
    if (!list) return;
    const q = ($('cmdBeaconSearch').value || '').toLowerCase().trim();
    const chosen = new Set(selected.map(b => b.id));
    const pool = beacons.filter(b => !chosen.has(b.id));
    const hits = (q ? pool.filter(b => [b.hostname, b.id, b.ip_address, b.username, b.beacon_name].some(v => (v || '').toLowerCase().includes(q))) : pool).slice(0, 50);
    if (!hits.length) {
      list.innerHTML = '<div class="cmd-drop-empty">' + (q ? 'No matching beacons' : 'No beacons available') + '</div>';
      list.hidden = false; return;
    }
    list.innerHTML = hits.map(b =>
      `<button type="button" class="cmd-drop-item" data-id="${escapeHtml(b.id)}">
         <span class="cmd-dot${isOn(b) ? ' on' : ''}"></span>
         <span class="cmd-drop-main">${escapeHtml(b.hostname || b.id)}<span class="cmd-drop-sub">${escapeHtml(b.id)} · ${escapeHtml(b.ip_address || '')} · ${escapeHtml(b.username || '')}</span></span>
       </button>`).join('');
    list.hidden = false;
  }

  // ---------- command input ----------
  function currentBofToken() {
    const v = $('cmdInput').value;
    const m = v.match(/(?:^|\s)bof:([A-Za-z0-9_-]*)$/);
    return m ? { match: m[0], prefix: m[1] } : null;
  }

  function onCommandInput() {
    updateEstimate();
    const tok = currentBofToken();
    const list = $('cmdSuggest');
    if (!tok || !bofs) { list.hidden = true; suggestions = []; suggestIndex = -1; return; }
    suggestions = bofs.filter(m => m.name.toLowerCase().startsWith(tok.prefix.toLowerCase())).slice(0, 8);
    if (!suggestions.length) { list.hidden = true; return; }
    suggestIndex = -1;
    list.innerHTML = suggestions.map((m, i) =>
      `<button type="button" class="cmd-drop-item" data-i="${i}">
         <span class="cmd-drop-main">bof:${escapeHtml(m.name)}<span class="cmd-drop-sub">${escapeHtml(m.desc || '')}${m.args ? ' · args: ' + escapeHtml(m.args) : ''}</span></span>
       </button>`).join('');
    list.hidden = false;
  }

  function acceptSuggestion(i) {
    const m = suggestions[i];
    if (!m) return;
    const v = $('cmdInput').value;
    const tok = currentBofToken();
    if (!tok) return;
    $('cmdInput').value = v.slice(0, v.length - tok.match.length) + (tok.match.startsWith(' ') ? ' ' : '') + 'bof:' + m.name + ' ';
    $('cmdSuggest').hidden = true;
    suggestions = [];
    $('cmdInput').focus();
    updateEstimate();
  }

  function onCommandKey(e) {
    const list = $('cmdSuggest');
    if (!list.hidden && suggestions.length) {
      if (e.key === 'ArrowDown') { e.preventDefault(); suggestIndex = Math.min(suggestions.length - 1, suggestIndex + 1); highlight(); return; }
      if (e.key === 'ArrowUp') { e.preventDefault(); suggestIndex = Math.max(0, suggestIndex - 1); highlight(); return; }
      if (e.key === 'Tab' || (e.key === 'Enter' && suggestIndex >= 0)) { e.preventDefault(); acceptSuggestion(suggestIndex < 0 ? 0 : suggestIndex); return; }
      if (e.key === 'Escape') { list.hidden = true; return; }
    }
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); send(); }
  }

  function highlight() {
    const items = $('cmdSuggest').querySelectorAll('.cmd-drop-item');
    items.forEach((el, i) => el.classList.toggle('active', i === suggestIndex));
  }

  function updateEstimate() {
    const cmd = ($('cmdInput').value || '').trim();
    const len = cmd.length;
    const reqs = len ? Math.max(1, Math.ceil(len / 180)) : 0;
    const secs = reqs * 5;
    $('cmdEstimate').textContent = len ? `DNS: ${len} chars · ${reqs} request${reqs === 1 ? '' : 's'} · ~${secs}s to deliver` : '';
    const m = cmd.match(/^bof:([A-Za-z0-9_-]+)/);
    const usage = $('cmdUsage');
    if (m && bofs) {
      const mod = bofs.find(x => x.name === m[1]);
      usage.textContent = mod ? (mod.desc || '') + (mod.args ? ' · args: ' + mod.args : '') : 'Module not in this deployment\'s registry';
    } else { usage.textContent = ''; }
    updateSendState();
  }

  function updateSendState() {
    const btn = $('cmdSend');
    if (!btn) return;
    if (mode === 'bof') { btn.disabled = !selected.length || !bofFile; return; }
    const cmd = ($('cmdInput').value || '').trim();
    btn.disabled = !selected.length || !cmd;
  }

  function renderHistory() {
    const wrap = $('cmdHistoryWrap'), hist = $('cmdHistory');
    if (!wrap) return;
    if (!history.length) { wrap.hidden = true; return; }
    wrap.hidden = false;
    hist.innerHTML = history.slice(0, 6).map(c => `<button type="button" class="cmd-lib-item cmd-hist" data-cmd="${escapeHtml(c)}">${escapeHtml(c)}</button>`).join('');
  }

  function useCommand(cmd) {
    $('cmdInput').value = cmd;
    onCommandInput();
    $('cmdInput').focus();
  }

  function remember(cmd) {
    history = [cmd, ...history.filter(c => c !== cmd)].slice(0, 10);
    try { localStorage.setItem(LS_HISTORY, JSON.stringify(history)); } catch (e) {}
  }

  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result).split(',')[1] || '');
      r.onerror = () => reject(new Error('read failed'));
      r.readAsDataURL(file);
    });
  }

  async function send() {
    const ids = selected.map(b => b.id);
    if (!selected.length) { $('cmdHint').textContent = 'Select at least one target'; return; }
    const btn = $('cmdSend');
    const hint = $('cmdHint');
    hint.textContent = '';

    if (mode === 'bof') {
      if (!bofFile) { hint.textContent = 'Choose a BOF file first'; return; }
      btn.disabled = true; btn.textContent = 'Sending...';
      try {
        const data = await readFileAsBase64(bofFile);
        const args = $('cmdBofArgs').value || '';
        let ok = 0;
        for (const id of ids) {
          const r = await authFetch('/api/beacons/' + encodeURIComponent(id) + '/bof', {
            method: 'POST',
            body: JSON.stringify({ name: bofFile.name, args: args, data: data })
          });
          if (r && r.ok) ok++;
        }
        if (!ok) throw new Error('request failed');
        if (typeof showToast === 'function') showToast(`BOF sent to ${ok} beacon${ok === 1 ? '' : 's'}`, 'success');
        document.dispatchEvent(new CustomEvent('composer:sent', { detail: { bof: bofFile.name, beaconIds: ids } }));
        close();
      } catch (e) {
        hint.textContent = 'Failed to send BOF - try again';
        btn.disabled = false; btn.textContent = 'Send';
      }
      return;
    }

    const cmd = ($('cmdInput').value || '').trim();
    if (!cmd) { hint.textContent = 'Enter a command'; return; }
    btn.disabled = true; btn.textContent = 'Sending...';
    try {
      const r = await authFetch('/api/beacons/bulk/task', {
        method: 'POST',
        body: JSON.stringify({ beacon_ids: ids, command: cmd })
      });
      if (!r || !r.ok) throw new Error('request failed');
      remember(cmd);
      if (typeof showToast === 'function') showToast(`Sent to ${ids.length} beacon${ids.length === 1 ? '' : 's'}`, 'success');
      document.dispatchEvent(new CustomEvent('composer:sent', { detail: { command: cmd, beaconIds: ids } }));
      close();
    } catch (e) {
      hint.textContent = 'Failed to send - try again';
      btn.disabled = false; btn.textContent = 'Send';
    }
  }

  function close() {
    if (root) { root.remove(); root = null; }
  }

  function onKey(e) {
    if (e.key === 'Escape' && root) close();
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && !root) { e.preventDefault(); open(); }
  }

  async function open(opts) {
    opts = opts || {};
    if (root) close();
    mode = 'command'; bofFile = null; suggestions = []; suggestIndex = -1;
    build();
    renderChips();
    renderHistory();
    document.addEventListener('keydown', onKey);
    await ensureData();
    renderHistory();
    const wanted = opts.beaconIds || (opts.beacons || []).map(b => b.id);
    if (wanted && wanted.length) {
      wanted.forEach(id => {
        const b = beacons.find(x => x.id === id) || { id, hostname: id };
        if (!selected.some(s => s.id === id)) selected.push(b);
      });
      renderChips();
    }
    if (opts.command) useCommand(opts.command);

    root.addEventListener('click', e => {
      const x = e.target.closest('.cmd-chip-x');
      if (x) { selected = selected.filter(b => b.id !== x.dataset.id); renderChips(); return; }
      const bi = e.target.closest('#cmdBeaconList .cmd-drop-item');
      if (bi) {
        const b = beacons.find(x => x.id === bi.dataset.id);
        if (b && !selected.some(s => s.id === b.id)) { selected.push(b); renderChips(); }
        $('cmdBeaconSearch').value = '';
        $('cmdBeaconList').hidden = true;
        $('cmdBeaconSearch').focus();
        return;
      }
      const si = e.target.closest('#cmdSuggest .cmd-drop-item');
      if (si) { acceptSuggestion(+si.dataset.i); return; }
      const li = e.target.closest('.cmd-lib-item');
      if (li) { useCommand(li.dataset.cmd); return; }
    });
    $('cmdInput').focus();
  }

  window.Composer = { open };
  document.addEventListener('keydown', onKey);
})();
