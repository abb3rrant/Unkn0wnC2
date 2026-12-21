/* Sidebar collapse toggle: icon-only rail that shows just the logo. */
(() => {
  const KEY = 'unkn0wnc2.sidebar.collapsed';
  const btn = document.getElementById('sideToggle');
  if (!btn) return;

  function apply(collapsed) {
    document.body.classList.toggle('side-collapsed', collapsed);
    btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
    btn.title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
    btn.setAttribute('aria-label', btn.title);
  }

  let collapsed = false;
  try { collapsed = localStorage.getItem(KEY) === '1'; } catch (e) {}
  apply(collapsed);

  btn.addEventListener('click', () => {
    collapsed = !collapsed;
    try { localStorage.setItem(KEY, collapsed ? '1' : '0'); } catch (e) {}
    apply(collapsed);
  });
})();
