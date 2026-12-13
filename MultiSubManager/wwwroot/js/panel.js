window.panelInterop = {
  themeEffective(m) {
    if (m === 'auto') {
      const h = new Date().getHours();
      return (h >= 6 && h < 18) ? 'light' : 'dark';
    }
    return m;
  },
  getTheme() {
    try { return localStorage.getItem('panelTheme') || 'auto'; } catch { return 'auto'; }
  },
  applyTheme(mode, snap) {
    const root = document.documentElement;
    if (snap) root.classList.add('theme-switching');
    const eff = this.themeEffective(mode || this.getTheme());
    root.setAttribute('data-bs-theme', eff);
    if (snap) {
      void root.offsetHeight;
      requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('theme-switching')));
    }
  },
  cycleTheme() {
    const modes = ['auto', 'light', 'dark'];
    const cur = this.getTheme();
    const next = modes[(modes.indexOf(cur) + 1) % 3];
    try { localStorage.setItem('panelTheme', next); } catch {}
    this.applyTheme(next, true);
    return next;
  },
  getLang() {
    try {
      return localStorage.getItem('panelLang')
        || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en');
    } catch { return 'zh'; }
  },
  setLang(lang) {
    try { localStorage.setItem('panelLang', lang); } catch {}
  },
  async copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    }
  },
  launchUrl(url) {
    window.location.href = url;
  },
  closeOffcanvas(id) {
    const el = document.getElementById(id);
    if (el && window.bootstrap) {
      const inst = bootstrap.Offcanvas.getInstance(el);
      if (inst) inst.hide();
    }
  }
};

setInterval(() => {
  if (window.panelInterop && window.panelInterop.getTheme() === 'auto') {
    window.panelInterop.applyTheme('auto', false);
  }
}, 60000);
