/* Engagement selector for the Unkn0wnC2 lab UI (mock data).
   The real app will fetch the list from the API, scoped to the user's grants;
   switching will set the engagement context for every request. */
(() => {
  // Only engagements this account may access - the server filters this list.
  const ENGAGEMENTS = [
    { id: 'lab',       name: 'Internal Lab',          code: 'LAB-01',   client: 'Unkn0wnC2', status: 'active' },
    { id: 'acme',      name: 'ACME Corp - Q4 2026',   code: 'ACM-26Q4', client: 'ACME',      status: 'active' },
    { id: 'northwind', name: 'Northwind Retest',      code: 'NW-26',    client: 'Northwind', status: 'archived' },
  ];
  const KEY = 'unkn0wnc2.engagement';
  const byId = id => ENGAGEMENTS.find(e => e.id === id) || ENGAGEMENTS[0];
  let current = byId(localStorage.getItem(KEY));

  const wrap = document.getElementById('engWrap');
  if (!wrap) return;
  const btn = document.getElementById('engBtn');
  const menu = document.getElementById('engMenu');
  const nameEl = document.getElementById('engName');
  const dotEl = btn.querySelector('.eng-dot');

  function paint() {
    nameEl.textContent = current.name;
    dotEl.classList.toggle('archived', current.status !== 'active');
    btn.title = current.name + ' (' + current.code + ') - ' + current.status;
    btn.dataset.initial = (current.name || '?').trim().charAt(0).toUpperCase();
    document.body.dataset.engagement = current.id;
    document.body.dataset.engagementCode = current.code;
    renderMenu();
  }

  function renderMenu() {
    menu.innerHTML = '';
    ENGAGEMENTS.forEach(e => {
      const item = document.createElement('button');
      item.type = 'button';
      item.className = 'eng-item' + (e.id === current.id ? ' current' : '');
      item.setAttribute('role', 'option');
      item.setAttribute('aria-selected', e.id === current.id ? 'true' : 'false');
      item.dataset.id = e.id;
      item.innerHTML =
        '<span class="eng-dot' + (e.status !== 'active' ? ' archived' : '') + '" aria-hidden="true"></span>' +
        '<span class="eng-item-text"><span class="eng-item-name"></span>' +
        '<span class="eng-item-sub"></span></span>' +
        '<span class="eng-item-code"></span>';
      item.querySelector('.eng-item-name').textContent = e.name;
      item.querySelector('.eng-item-sub').textContent = e.client + ' · ' + e.status;
      item.querySelector('.eng-item-code').textContent = e.code;
      item.addEventListener('click', () => { closeMenu(); if (e.id !== current.id) switchTo(e); });
      menu.appendChild(item);
    });
    const note = document.createElement('div');
    note.className = 'eng-menu-note';
    note.textContent = 'Only engagements your account has access to are listed.';
    menu.appendChild(note);
  }

  function openMenu() { menu.hidden = false; btn.setAttribute('aria-expanded', 'true'); }
  function closeMenu() { menu.hidden = true; btn.setAttribute('aria-expanded', 'false'); }
  btn.addEventListener('click', () => (menu.hidden ? openMenu() : closeMenu()));
  document.addEventListener('click', e => { if (!wrap.contains(e.target)) closeMenu(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeMenu(); });

  // Switching is immediate - no confirmation step.
  function switchTo(target) {
    current = target;
    try { localStorage.setItem(KEY, current.id); } catch (err) {}
    paint();
    toast('Engagement switched to ' + current.name);
    document.dispatchEvent(new CustomEvent('engagement:change', { detail: current }));
  }

  function toast(msg) {
    const t = document.createElement('div');
    t.className = 'eng-toast';
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(() => t.classList.add('show'), 10);
    setTimeout(() => { t.classList.remove('show'); setTimeout(() => t.remove(), 300); }, 2600);
  }

  paint();
})();
