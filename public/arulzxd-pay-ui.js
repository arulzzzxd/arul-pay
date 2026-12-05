(() => {
  const nav = document.getElementById('liquidBottomNav');
  if (!nav) return;
  const items = [...nav.querySelectorAll('.liquid-nav-item')];
  const svg = document.getElementById('liquidNavSvg');
  const path = document.getElementById('liquidNavPath');
  const orb = document.getElementById('liquidFloatingOrb');
  const orbIcon = document.getElementById('liquidOrbIcon');
  const icon = {
    home: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/></svg>',
    bag: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M6 7l1 14h10l1-14M9 7V4a3 3 0 0 1 6 0v3"/></svg>',
    qr: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM19 14v3M14 19h3M19 19h2"/></svg>',
    docs: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 3h9l4 4v14H6zM14 3v5h5M9 13h7M9 17h7"/></svg>',
    user: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/></svg>',
    tx: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 4h14v16H5zM8 8h8M8 12h8M8 16h5"/></svg>',
    payout: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 10h18M7 15h4"/></svg>'
  };
  const route = location.pathname.replace(/\/+$/, '') || '/';
  const sets = {
    '/': [['Beranda','/dashboard','home'],['Paket','/plans','bag'],['QRIS','/qris','qr'],['Docs','/docs','docs'],['Profil','/profile','user']],
    '/dashboard': [['Beranda','/dashboard','home'],['Paket','/plans','bag'],['QRIS','/qris','qr'],['Transaksi','/transactions','tx'],['Profil','/profile','user']],
    '/plans': [['Beranda','/dashboard','home'],['Paket','/plans','bag'],['QRIS','/qris','qr'],['Docs','/docs','docs'],['Profil','/profile','user']],
    '/docs': [['Beranda','/dashboard','home'],['Paket','/plans','bag'],['QRIS','/qris','qr'],['Dokumentasi','/docs','docs'],['Profil','/profile','user']],
    '/profile': [['Beranda','/dashboard','home'],['Paket','/plans','bag'],['QRIS','/qris','qr'],['Docs','/docs','docs'],['Profil','/profile','user']],
    '/qris': [['Beranda','/dashboard','home'],['Transaksi','/transactions','tx'],['QRIS','/qris','qr'],['Payout','/payout','payout'],['Profil','/profile','user']],
    '/transactions': [['Beranda','/dashboard','home'],['Transaksi','/transactions','tx'],['QRIS','/qris','qr'],['Payout','/payout','payout'],['Profil','/profile','user']],
    '/payout': [['Beranda','/dashboard','home'],['Transaksi','/transactions','tx'],['QRIS','/qris','qr'],['Payout','/payout','payout'],['Profil','/profile','user']],
    '/login': [['Beranda','/dashboard','home'],['Paket','/plans','bag'],['QRIS','/qris','qr'],['Docs','/docs','docs'],['Masuk','/login','user']]
  };
  const config = sets[route] || sets['/dashboard'];
  items.forEach((item, i) => {
    const [label, href, key] = config[i];
    item.href = href;
    item.dataset.path = href;
    item.dataset.index = String(i);
    item.innerHTML = `${icon[key]}<span class="nav-label">${label}</span>`;
    item.classList.remove('active');
    item.setAttribute('aria-label', label);
    if (href === route || (route === '/' && href === '/dashboard')) item.classList.add('active');
    if (key === 'qr') item.dataset.center = 'true'; else delete item.dataset.center;
  });
  let active = Math.max(0, items.findIndex(x => x.classList.contains('active')));
  const width = () => Math.max(320, Math.round(nav.getBoundingClientRect().width));
  const height = () => Math.max(74, Math.round(nav.getBoundingClientRect().height));
  function notch(cx, w, h) {
    const half = 42, depth = 25, left = Math.max(2, cx-half), right = Math.min(w-2,cx+half);
    return `M 0,1.5 L ${left},1.5 C ${left+19},1.5 ${cx-16},${depth} ${cx},${depth} C ${cx+16},${depth} ${right-19},1.5 ${right},1.5 L ${w},1.5 L ${w},${h} L 0,${h} Z`;
  }
  function activate(index, animate=false) {
    active = index;
    const w=width(), h=height(), x=((index+.5)/items.length)*w;
    if (svg && path) {
      svg.setAttribute('viewBox',`0 0 ${w} ${h}`);
      svg.setAttribute('preserveAspectRatio','none');
      path.setAttribute('d',notch(x,w,h));
      path.setAttribute('fill','#fff');
    }
    if (orb) orb.style.left='50%';
    items.forEach((item,i)=>item.classList.toggle('active',i===index));
    const iconNode=items[2]?.querySelector('svg');
    if(iconNode && orbIcon) orbIcon.innerHTML=iconNode.outerHTML;
    if(animate && orb) orb.animate([{transform:'translateY(0) scale(.94)'},{transform:'translateY(-5px) scale(1.04)'},{transform:'translateY(0) scale(1)'}],{duration:360,easing:'cubic-bezier(.2,.8,.2,1)'});
  }
  items.forEach((item,i)=>item.addEventListener('click',e=>{
    const href=item.getAttribute('href');
    if(!href || href===route) return;
    e.preventDefault(); activate(i,true); window.setTimeout(()=>location.href=href,160);
  }));
  activate(active,false);
  window.addEventListener('resize',()=>activate(active,false),{passive:true});
})();
