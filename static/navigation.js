(() => {
  const nav = document.querySelector('header nav');
  if (!nav) return;
  document.addEventListener('keydown', event => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      const input = document.getElementById('search-q');
      if (input) input.select();
      else nav.querySelector('.quick-search').click();
    }
  });
  const strip = nav.querySelector('.nav-strip');
  const row = strip.querySelector('.nav-links');
  const more = strip.querySelector('.nav-more');
  const toggle = more.querySelector('summary');
  const panel = more.querySelector('.nav-panel');
  const extra = more.querySelector('.nav-extra');
  const tools = nav.querySelector('.nav-tools');
  const links = Array.from(row.children);
  const current = links.find(link => link.pathname === location.pathname);
  if (current) current.setAttribute('aria-current', 'page');
  const mobile = matchMedia('(max-width: 760px)');

  function layout() {
    more.open = false;
    more.hidden = true;
    toggle.textContent = mobile.matches ? '菜单' : '更多';
    if (mobile.matches) {
      panel.append(tools);
      extra.append(...links);
      more.hidden = false;
    } else {
      nav.append(tools);
      row.append(...links);
      // Measure the rendered text, including the configured brand and account name.
      while (row.lastElementChild && row.scrollWidth > row.clientWidth) {
        more.hidden = false;
        extra.prepend(row.lastElementChild);
      }
    }
    more.classList.toggle('current', Boolean(current && extra.contains(current)));
  }

  layout();
  const observer = new ResizeObserver(layout);
  observer.observe(nav);
  mobile.addEventListener('change', layout);
  document.addEventListener('click', event => {
    if (!more.contains(event.target)) more.open = false;
  });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && more.open) {
      more.open = false;
      toggle.focus();
    }
  });
})();
