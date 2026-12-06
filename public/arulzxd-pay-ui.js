(() => {
  const init = () => {
    const nav = document.getElementById('liquidBottomNav');
    if (!nav) return;
    const items = [...nav.querySelectorAll('.liquid-nav-item')];
    if (!items.length) return;
    const path = location.pathname.replace(/\/$/, '') || '/dashboard';
    let active = items.findIndex(a => (a.dataset.path || a.getAttribute('href')) === path);
    if (active < 0 && (path === '/privacy' || path === '/terms' || path === '/console')) active = items.findIndex(a => a.dataset.path === '/docs');
    if (active < 0 && path === '/login') active = items.findIndex(a => a.dataset.path === '/profile');
    if (active < 0) active = 0;
    items.forEach((item, index) => item.classList.toggle('active', index === active));
    const orb = document.getElementById('liquidFloatingOrb');
    const icon = document.getElementById('liquidOrbIcon');
    const activeSvg = items[active]?.querySelector('svg');
    if (orb) {
      orb.style.left = `${((active + .5) / items.length) * 100}%`;
      if (icon && activeSvg) icon.innerHTML = activeSvg.outerHTML;
      orb.classList.remove('orb-bounce');
      void orb.offsetWidth;
      orb.classList.add('orb-bounce');
    }
    const svg = document.getElementById('liquidNavSvg');
    const curve = document.getElementById('liquidNavPath');
    if (svg && curve) {
      const w = Math.max(300, Math.round(nav.getBoundingClientRect().width));
      const h = Math.max(66, Math.round(nav.getBoundingClientRect().height));
      svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
      const cx = ((active + .5) / items.length) * w, half = 40, depth = 24;
      curve.setAttribute('d', `M0 1.5 H${cx-half} C${cx-half+18} 1.5 ${cx-16} ${depth} ${cx} ${depth} C${cx+16} ${depth} ${cx+half-18} 1.5 ${cx+half} 1.5 H${w} V${h} H0 Z`);
    }
    items.forEach(item => item.addEventListener('click', event => {
      const href = item.getAttribute('href');
      if (!href || href === path) return;
      event.preventDefault();
      item.classList.add('nav-bounce');
      setTimeout(() => { location.href = href; }, 180);
    }));
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, {once:true});
  else init();
})();
