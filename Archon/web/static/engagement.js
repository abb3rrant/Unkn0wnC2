/* Engagement selector backed by the authenticated engagement API. */
(() => {
  const KEY = 'unkn0wnc2.engagement';
  const wrap = document.getElementById('engWrap');
  if (!wrap) return;
  const btn = document.getElementById('engBtn');
  const menu = document.getElementById('engMenu');
  const nameEl = document.getElementById('engName');
  const dotEl = btn && btn.querySelector('.eng-dot');
  if (!btn || !menu || !nameEl || !dotEl) return;
  let engagements = [];
  let current = null;

  function paint() {
    const fallback = !current;
    nameEl.textContent = fallback ? 'No engagement' : current.name;
    dotEl.classList.toggle('archived', fallback || current.status !== 'active');
    btn.title = fallback ? 'No engagement available' : current.name + ' (' + current.code + ') - ' + current.status;
    btn.dataset.initial = fallback ? '?' : (current.name || '?').trim().charAt(0).toUpperCase();
    document.body.dataset.engagement = fallback ? '' : current.id;
    document.body.dataset.engagementCode = fallback ? '' : current.code;
    renderMenu();
    document.dispatchEvent(new Event('engagement:change'));
  }
  function renderMenu() {
    menu.innerHTML = '';
    engagements.forEach(e => {
      const item = document.createElement('button');
      item.type = 'button';
      item.className = 'eng-item' + (current && e.id === current.id ? ' current' : '');
      item.setAttribute('role', 'option');
      item.setAttribute('aria-selected', current && e.id === current.id ? 'true' : 'false');
      item.dataset.id = e.id;
      item.innerHTML = '<span class="eng-dot' + (e.status !== 'active' ? ' archived' : '') + '" aria-hidden="true"></span><span class="eng-item-text"><span class="eng-item-name"></span><span class="eng-item-sub"></span></span><span class="eng-item-code"></span>';
      item.querySelector('.eng-item-name').textContent = e.name || e.code;
      item.querySelector('.eng-item-sub').textContent = (e.client || '') + ' · ' + e.status;
      item.querySelector('.eng-item-code').textContent = e.code;
      item.addEventListener('click', () => { closeMenu(); if (!current || e.id !== current.id) switchTo(e); });
      menu.appendChild(item);
    });
    if (!engagements.length) {
      const empty = document.createElement('div');
      empty.className = 'eng-menu-note';
      empty.textContent = 'No engagement';
      menu.appendChild(empty);
    } else {
      const note = document.createElement('div');
      note.className = 'eng-menu-note';
      note.textContent = 'Only engagements your account has access to are listed.';
      menu.appendChild(note);
    }
  }
  function openMenu() { menu.hidden = false; btn.setAttribute('aria-expanded', 'true'); }
  function closeMenu() { menu.hidden = true; btn.setAttribute('aria-expanded', 'false'); }
  btn.addEventListener('click', () => (menu.hidden ? openMenu() : closeMenu()));
  document.addEventListener('click', e => { if (!wrap.contains(e.target)) closeMenu(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeMenu(); });
  async function switchTo(target) {
    const ok = await confirmDialog({
      title: 'Switch engagement?',
      message: 'You are about to work in a different engagement. Everything you do from now on - tasks, builds, results - is recorded under this engagement only.',
      confirmLabel: 'Switch engagement'
    });
    if (!ok) return;
    current = target;
    try { localStorage.setItem(KEY, current.id); } catch (err) {}
    paint();
    toast('Engagement switched to ' + current.name);
    location.reload();
  }
  function toast(msg) {
    const t = document.createElement('div'); t.className = 'eng-toast'; t.textContent = msg;
    document.body.appendChild(t); setTimeout(() => t.classList.add('show'), 10);
    setTimeout(() => { t.classList.remove('show'); setTimeout(() => t.remove(), 300); }, 2600);
  }
  async function init() {
    let stored = null;
    try { stored = localStorage.getItem(KEY); } catch (error) {}
    const load = async () => {
      try {
        const response = await authFetch('/api/engagements');
        if (!response || !response.ok) return null;
        const payload = await response.json();
        const data = payload && payload.data || payload || {};
        return Array.isArray(data.engagements) ? data.engagements : [];
      } catch (error) { return null; }
    };
    let list = await load();
    if (list === null && stored) {
      // The stored engagement is no longer accessible (e.g. a different
      // operator signed in on this browser). Drop it and retry unscoped.
      try { localStorage.removeItem(KEY); } catch (error) {}
      list = await load();
    }
    engagements = list || [];
    current = engagements.find(e => e.id === stored) || engagements.find(e => e.status === 'active') || engagements[0] || null;
    if (current && current.id !== stored) {
      try { localStorage.setItem(KEY, current.id); } catch (error) {}
      paint();
      if (stored) {
        // Earlier requests in this page load carried the stale header; reload
        // so every fetch is scoped to the engagement we actually landed on.
        location.reload();
        return;
      }
    }
    if (!current) { try { localStorage.removeItem(KEY); } catch (error) {} }
    paint();
  }
  window.__engReady = init();
  document.addEventListener('engagements:changed', () => { window.__engReady = init(); });
})();
