(() => {
  const nav = document.getElementById('liquidBottomNav');
  if (!nav) return;
  const items = [...nav.querySelectorAll('.liquid-nav-item')];
  const bg = nav.querySelector('.liquid-nav-bg');
  const svg = document.getElementById('liquidNavSvg');
  const path = document.getElementById('liquidNavPath');
  const orb = document.getElementById('liquidFloatingOrb');
  const orbIcon = document.getElementById('liquidOrbIcon');

  /* Ikon 24x24, stroke 1.9, ujung bulat — ukuran & gaya diatur dari CSS agar seragam */
  const icon = {
    home: '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M3.5 10.6 12 3.5l8.5 7.1"/><path d="M5.5 9.4V19a1.5 1.5 0 0 0 1.5 1.5h10a1.5 1.5 0 0 0 1.5-1.5V9.4"/><path d="M9.8 20.5v-5.2a1 1 0 0 1 1-1h2.4a1 1 0 0 1 1 1v5.2"/></svg>',
    bag: '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M5.2 8h13.6l-.9 11.2a1.6 1.6 0 0 1-1.6 1.5H7.7a1.6 1.6 0 0 1-1.6-1.5z"/><path d="M8.8 8V6.6a3.2 3.2 0 0 1 6.4 0V8"/></svg>',
    qr: '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><rect x="3.5" y="3.5" width="6.5" height="6.5" rx="1.4"/><rect x="14" y="3.5" width="6.5" height="6.5" rx="1.4"/><rect x="3.5" y="14" width="6.5" height="6.5" rx="1.4"/><path d="M14 14h2.6v2.6H14zM20.5 14v2.6M14 20.5h2.6M18.4 18.4h2.1v2.1"/></svg>',
    docs: '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M14 3.5H7.5A1.5 1.5 0 0 0 6 5v14a1.5 1.5 0 0 0 1.5 1.5h9A1.5 1.5 0 0 0 18 19V7.5z"/><path d="M14 3.5V7a.5.5 0 0 0 .5.5H18"/><path d="M9.2 12.5h5.6M9.2 16h5.6"/></svg>',
    user: '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="8.2" r="3.7"/><path d="M4.8 20.2v-.9a5.6 5.6 0 0 1 5.6-5.6h3.2a5.6 5.6 0 0 1 5.6 5.6v.9"/></svg>'
  };

  /* Struktur & urutan TETAP (0..4) di semua halaman */
  const config = [
    ['Beranda', '/dashboard', 'home'],
    ['Paket',   '/plans',     'bag'],
    ['QRIS',    '/qris',      'qr'],
    ['Docs',    '/docs',      'docs'],
    ['Profil',  '/profile',   'user']
  ];
  const CENTER = 2;

  /* Halaman turunan ikut menandai tombol induknya */
  const alias = {
    '/': '/dashboard', '/index': '/dashboard',
    '/transactions': '/qris', '/payout': '/qris', '/console': '/dashboard',
    '/login': '/profile'
  };
  let route = (location.pathname.replace(/\.html$/, '').replace(/\/+$/, '')) || '/';
  const current = alias[route] || route;

  items.forEach((item, i) => {
    const c = config[i];
    if (!c) return;
    const [label, href, key] = c;
    item.href = href;
    item.dataset.path = href;
    item.dataset.index = String(i);
    item.innerHTML = `<span class="nav-icon">${icon[key]}</span><span class="nav-label">${label}</span>`;
    item.setAttribute('aria-label', label);
    if (i === CENTER) item.dataset.center = 'true'; else delete item.dataset.center;
  });

  /* Lapisan blur kaca yang mengikuti bentuk lekuk (clip-path) */
  let blur = null;
  if (bg) {
    blur = bg.querySelector('.liquid-nav-blur');
    if (!blur) {
      blur = document.createElement('div');
      blur.className = 'liquid-nav-blur';
      bg.insertBefore(blur, bg.firstChild);
    }
  }

  let active = items.findIndex(x => x.getAttribute('href') === current);
  const width = () => Math.max(280, Math.round(nav.getBoundingClientRect().width));
  const height = () => Math.max(56, Math.round(nav.getBoundingClientRect().height));

  /* Lekuk selalu di tengah (tempat orb QRIS), sudut atas membulat natural */
  function notch(w, h) {
    const cx = w / 2, y0 = 1.5, r = 20, half = 50, depth = 34;
    const left = cx - half, right = cx + half;
    return `M 0,${h} L 0,${y0 + r} Q 0,${y0} ${r},${y0} L ${left},${y0} ` +
      `C ${left + 20},${y0} ${cx - 21},${depth} ${cx},${depth} ` +
      `C ${cx + 21},${depth} ${right - 20},${y0} ${right},${y0} ` +
      `L ${w - r},${y0} Q ${w},${y0} ${w},${y0 + r} L ${w},${h} Z`;
  }

  function draw() {
    const w = width(), h = height(), d = notch(w, h);
    if (svg && path) {
      svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
      svg.setAttribute('preserveAspectRatio', 'none');
      path.setAttribute('d', d);
    }
    if (blur) { const cp = `path("${d}")`; blur.style.clipPath = cp; blur.style.webkitClipPath = cp; }
    if (orb) orb.style.left = '50%';
  }

  function activate(index, animate = false) {
    active = index;
    draw();
    items.forEach((item, i) => {
      const on = i === index;
      item.classList.toggle('active', on);
      if (on) item.setAttribute('aria-current', 'page'); else item.removeAttribute('aria-current');
    });
    if (orb) orb.classList.toggle('is-active', index === CENTER);
    const iconNode = items[CENTER] && items[CENTER].querySelector('svg');
    if (iconNode && orbIcon) orbIcon.innerHTML = iconNode.outerHTML;
    if (animate && orb && orb.animate) orb.animate(
      [{ transform: 'translateY(0) scale(.94)' }, { transform: 'translateY(-5px) scale(1.04)' }, { transform: 'translateY(0) scale(1)' }],
      { duration: 360, easing: 'cubic-bezier(.2,.8,.2,1)' }
    );
  }

  items.forEach((item, i) => item.addEventListener('click', e => {
    const href = item.getAttribute('href');
    if (!href || href === route) return;
    e.preventDefault(); activate(i, true); window.setTimeout(() => { location.href = href; }, 160);
  }));

  activate(active, false);
  const redraw = () => draw();
  window.addEventListener('resize', redraw, { passive: true });
  window.addEventListener('orientationchange', redraw, { passive: true });
  if (window.ResizeObserver) new ResizeObserver(redraw).observe(nav);
})();
