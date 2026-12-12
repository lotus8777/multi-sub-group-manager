"""Shared UI design system, tokens, stylesheets, and auth page shell.

Crafted for the Multi-Subscription Group Routing System with a cohesive
Technical Ops Console design system (Light & Dark modes, WCAG AA+ contrast,
IBM Plex Sans + JetBrains Mono typography, and reduced-motion support).
"""

import html as _html

THEME_PREINIT_JS = (
    "<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;"
    "if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}"
    "document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>"
)

BOOTSTRAP_CSS_TAGS = (
    '<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" '
    'rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">\n'
    '<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" '
    'rel="stylesheet" integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">\n'
    '<link href="https://cdn.jsdelivr.net/npm/@fontsource/ibm-plex-sans@5.1.1/400.css" rel="stylesheet">\n'
    '<link href="https://cdn.jsdelivr.net/npm/@fontsource/ibm-plex-sans@5.1.1/500.css" rel="stylesheet">\n'
    '<link href="https://cdn.jsdelivr.net/npm/@fontsource/ibm-plex-sans@5.1.1/600.css" rel="stylesheet">\n'
    '<link href="https://cdn.jsdelivr.net/npm/@fontsource/ibm-plex-sans@5.1.1/700.css" rel="stylesheet">\n'
    '<link href="https://cdn.jsdelivr.net/npm/@fontsource/jetbrains-mono@5.1.1/400.css" rel="stylesheet">\n'
    '<link href="https://cdn.jsdelivr.net/npm/@fontsource/jetbrains-mono@5.1.1/500.css" rel="stylesheet">'
)

BOOTSTRAP_JS_TAG = (
    '<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js" '
    'integrity="sha384-YvpcrYf0tY3lHB60NNkmXc5s9fDVZLESaAA55NDzOxhy9GkcIdslK1eN7N6jIeHz" crossorigin="anonymous"></script>'
)

SHARED_BASE_CSS = r"""
:root{
  --font-sans:"IBM Plex Sans","PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans SC",system-ui,-apple-system,sans-serif;
  --font-mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
  --radius-sm:8px;
  --radius-md:12px;
  --radius-lg:16px;
  --transition-fast:150ms cubic-bezier(.4,0,.2,1);
  --transition-base:200ms cubic-bezier(.4,0,.2,1);
}
html[data-bs-theme=light]{
  --bg-canvas:#F1F5F9;
  --bg-surface:#FFFFFF;
  --bg-surface-elevated:#FFFFFF;
  --bg-surface-subtle:#F8FAFC;
  --bg-sidebar:#F8FAFC;
  --text-primary:#0F172A;
  --text-secondary:#475569;
  --text-muted:#64748B;
  --border-subtle:#E2E8F0;
  --border-strong:#CBD5E1;
  --console-accent:#2563EB;
  --console-accent-hover:#1D4ED8;
  --console-accent-soft:rgba(37,99,235,.09);
  --console-accent-border:rgba(37,99,235,.28);
  --console-surface:#FFFFFF;
  --console-surface-alt:#F8FAFC;
  --console-ok:#15803D;
  --console-ok-soft:rgba(22,163,74,.11);
  --console-ok-border:rgba(22,163,74,.28);
  --console-warn:#B45309;
  --console-warn-soft:rgba(217,119,6,.12);
  --console-warn-border:rgba(217,119,6,.30);
  --console-err:#B91C1C;
  --console-err-soft:rgba(220,38,38,.10);
  --console-err-border:rgba(220,38,38,.28);
  --console-info:#0369A1;
  --console-info-soft:rgba(2,132,199,.10);
  --console-info-border:rgba(2,132,199,.28);
  --shadow-sm:0 1px 2px rgba(15,23,42,.05);
  --shadow-md:0 8px 24px rgba(15,23,42,.07);
  --focus-ring:0 0 0 3px rgba(37,99,235,.28);
  --bs-body-bg:var(--bg-canvas);
  --bs-body-color:var(--text-primary);
  --bs-secondary-color:var(--text-secondary);
  --bs-secondary-bg:#E2E8F0;
  --bs-tertiary-bg:var(--bg-surface-subtle);
  --bs-border-color:var(--border-subtle);
  --bs-card-bg:var(--bg-surface);
  --bs-modal-bg:var(--bg-surface-elevated);
  --bs-dropdown-bg:var(--bg-surface-elevated);
  --bs-primary:var(--console-accent);
  --bs-primary-rgb:37,99,235;
}
html[data-bs-theme=dark]{
  --bg-canvas:#090E1A;
  --bg-surface:#0F172A;
  --bg-surface-elevated:#162033;
  --bg-surface-subtle:#131C31;
  --bg-sidebar:#0C1322;
  --text-primary:#F1F5F9;
  --text-secondary:#94A3B8;
  --text-muted:#7E90A8;
  --border-subtle:rgba(148,163,184,.16);
  --border-strong:rgba(148,163,184,.28);
  --console-accent:#3B82F6;
  --console-accent-hover:#60A5FA;
  --console-accent-soft:rgba(59,130,246,.16);
  --console-accent-border:rgba(59,130,246,.42);
  --console-surface:#0F172A;
  --console-surface-alt:#131C31;
  --console-ok:#22C55E;
  --console-ok-soft:rgba(34,197,94,.16);
  --console-ok-border:rgba(34,197,94,.36);
  --console-warn:#F59E0B;
  --console-warn-soft:rgba(245,158,11,.16);
  --console-warn-border:rgba(245,158,11,.36);
  --console-err:#F87171;
  --console-err-soft:rgba(239,68,68,.16);
  --console-err-border:rgba(239,68,68,.38);
  --console-info:#38BDF8;
  --console-info-soft:rgba(56,189,248,.16);
  --console-info-border:rgba(56,189,248,.34);
  --shadow-sm:0 1px 2px rgba(0,0,0,.24);
  --shadow-md:0 12px 32px rgba(0,0,0,.40);
  --focus-ring:0 0 0 3px rgba(59,130,246,.38);
  --bs-body-bg:var(--bg-canvas);
  --bs-body-color:var(--text-primary);
  --bs-secondary-color:var(--text-secondary);
  --bs-secondary-bg:#162033;
  --bs-tertiary-bg:var(--bg-surface-subtle);
  --bs-border-color:var(--border-subtle);
  --bs-card-bg:var(--bg-surface);
  --bs-modal-bg:var(--bg-surface-elevated);
  --bs-dropdown-bg:var(--bg-surface-elevated);
  --bs-table-bg:transparent;
  --bs-primary:var(--console-accent);
  --bs-primary-rgb:59,130,246;
}
*{box-sizing:border-box}
body{
  font-family:var(--font-sans);
  background:var(--bg-canvas);
  color:var(--text-primary);
  font-variant-numeric:tabular-nums;
  -webkit-font-smoothing:antialiased;
  -moz-osx-font-smoothing:grayscale;
  line-height:1.5;
}
code,pre,.font-monospace{font-family:var(--font-mono)}
code{
  font-size:.84em;
  padding:.12rem .38rem;
  border-radius:6px;
  background:var(--console-accent-soft);
  color:var(--console-accent);
  border:1px solid var(--console-accent-border);
}
pre code{padding:0;background:transparent;border:none;color:inherit}
a{color:var(--console-accent);transition:color var(--transition-fast)}
a:hover{color:var(--console-accent-hover)}
button,[role="button"],a,[onclick],.badge-toggle{cursor:pointer}
:focus-visible{outline:none;box-shadow:var(--focus-ring)!important}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{
    animation-duration:.01ms!important;
    animation-iteration-count:1!important;
    transition-duration:.01ms!important;
    scroll-behavior:auto!important;
  }
}
html.theme-switching,html.theme-switching *,html.theme-switching *::before,html.theme-switching *::after{
  transition:none!important;
}

/* Buttons */
.btn{
  border-radius:var(--radius-sm);
  font-weight:500;
  transition:border-color var(--transition-fast),color var(--transition-fast),box-shadow var(--transition-fast);
}
.btn-primary{
  --bs-btn-bg:var(--console-accent);
  --bs-btn-border-color:var(--console-accent);
  --bs-btn-hover-bg:var(--console-accent-hover);
  --bs-btn-hover-border-color:var(--console-accent-hover);
  --bs-btn-active-bg:var(--console-accent-hover);
  --bs-btn-active-border-color:var(--console-accent-hover);
  --bs-btn-disabled-bg:var(--console-accent);
  --bs-btn-disabled-border-color:var(--console-accent);
}
.btn-outline-primary{
  --bs-btn-color:var(--console-accent);
  --bs-btn-border-color:var(--console-accent-border);
  --bs-btn-hover-bg:var(--console-accent);
  --bs-btn-hover-border-color:var(--console-accent);
  --bs-btn-hover-color:#fff;
  --bs-btn-active-bg:var(--console-accent-hover);
  --bs-btn-active-border-color:var(--console-accent-hover);
}
.btn-outline-secondary{
  --bs-btn-color:var(--text-secondary);
  --bs-btn-border-color:var(--border-strong);
  --bs-btn-hover-bg:var(--bg-surface-subtle);
  --bs-btn-hover-border-color:var(--border-strong);
  --bs-btn-hover-color:var(--text-primary);
}
.circle-btn{
  width:38px;height:38px;
  border-radius:10px;
  border:1px solid var(--border-subtle);
  background:var(--bg-surface);
  color:var(--text-secondary);
  display:inline-flex;align-items:center;justify-content:center;
  text-decoration:none;cursor:pointer;font-weight:700;font-size:.88rem;flex:0 0 auto;
  box-shadow:var(--shadow-sm);
  transition:color var(--transition-fast),border-color var(--transition-fast),background var(--transition-fast);
}
.circle-btn:hover{
  color:var(--console-accent);
  border-color:var(--console-accent-border);
  background:var(--console-accent-soft);
}

/* Surfaces & Cards */
.card{
  border-radius:var(--radius-lg);
  border:1px solid var(--border-subtle);
  background:var(--bg-surface);
  box-shadow:var(--shadow-sm);
}
.card-header{
  background:var(--bg-surface-subtle);
  border-bottom:1px solid var(--border-subtle);
}
.card-body{padding:1.25rem}
.card-title{font-size:1.05rem;font-weight:600;color:var(--text-primary)}
.impact-note{
  font-size:.8125rem;
  color:var(--text-secondary);
  display:flex;align-items:center;gap:.4rem;flex-wrap:wrap;
}

/* Semantic Badges */
.badge{font-weight:600;letter-spacing:.01em;border-radius:6px;padding:.3em .55em}
.badge-ok{background:var(--console-ok-soft);color:var(--console-ok);border:1px solid var(--console-ok-border)}
.badge-err{background:var(--console-err-soft);color:var(--console-err);border:1px solid var(--console-err-border)}
.badge-warn{background:var(--console-warn-soft);color:var(--console-warn);border:1px solid var(--console-warn-border)}
.badge-info{background:var(--console-info-soft);color:var(--console-info);border:1px solid var(--console-info-border)}
.badge-accent{background:var(--console-accent-soft);color:var(--console-accent);border:1px solid var(--console-accent-border)}
.badge-muted{background:rgba(148,163,184,.14);color:var(--text-secondary);border:1px solid var(--border-strong)}
.badge-toggle{cursor:pointer;transition:transform var(--transition-fast),filter var(--transition-fast)}
.badge-toggle:hover{filter:brightness(1.06)}

/* Forms & Modals */
.form-control,.form-select{
  background-color:var(--bg-surface-subtle);
  border-color:var(--border-strong);
  color:var(--text-primary);
  border-radius:var(--radius-sm);
}
.form-select{
  -webkit-appearance:none;
  -moz-appearance:none;
  appearance:none;
  white-space:nowrap;
}
.form-control:focus,.form-select:focus{
  background-color:var(--bg-surface);
  border-color:var(--console-accent);
  box-shadow:var(--focus-ring);
  color:var(--text-primary);
}
.input-group-text{
  background-color:var(--bg-surface-subtle);
  border-color:var(--border-strong);
  color:var(--text-secondary);
}
.modal-content{
  border-radius:var(--radius-lg);
  border:1px solid var(--border-strong);
  background:var(--bg-surface-elevated);
  box-shadow:var(--shadow-md);
}
.modal-header{border-bottom:1px solid var(--border-subtle);padding:1rem 1.25rem}
.modal-footer{border-top:1px solid var(--border-subtle);padding:.85rem 1.25rem}
.dropdown-menu{
  border-radius:var(--radius-md);
  border:1px solid var(--border-strong);
  background:var(--bg-surface-elevated);
  padding:.4rem;
  box-shadow:var(--shadow-md);
}
.dropdown-item{border-radius:8px;padding:.48rem .75rem;font-size:.9rem;color:var(--text-primary)}
.dropdown-item:hover{background:var(--console-accent-soft);color:var(--console-accent)}
.dropdown-item.active,.dropdown-item:active{background:var(--console-accent);color:#fff}

/* Tables */
.table-responsive{border-radius:var(--radius-md);border:1px solid var(--border-subtle)}
.table{margin-bottom:0;--bs-table-hover-bg:var(--console-accent-soft)}
.table thead th{
  background:var(--bg-surface-subtle);
  color:var(--text-secondary);
  font-size:.78rem;
  font-weight:600;
  text-transform:uppercase;
  letter-spacing:.03em;
  border-bottom:1px solid var(--border-strong);
  padding:.68rem .8rem;
  white-space:nowrap;
}
.table tbody td{
  padding:.72rem .8rem;
  border-bottom:1px solid var(--border-subtle);
  vertical-align:middle;
}
.table tbody tr:last-child td{border-bottom:none}

/* Console / Log Viewer */
pre.logbox{
  max-height:360px;
  overflow:auto;
  white-space:pre-wrap;
  word-break:break-word;
  font-size:.82rem;
  line-height:1.55;
  background:#090E1A;
  color:#E2E8F0;
  border:1px solid var(--border-strong);
  border-radius:var(--radius-md);
  padding:.9rem 1rem;
}
html[data-bs-theme=light] pre.logbox{
  background:#0F172A;
  color:#E2E8F0;
}

/* KPI Grid */
.kpi-card{
  display:flex;flex-direction:column;justify-content:space-between;
  background:var(--bg-surface);
  border:1px solid var(--border-subtle);
  border-top:3px solid var(--console-accent);
  border-radius:var(--radius-md);
  padding:1rem 1.05rem;
  text-decoration:none;
  color:inherit;
  box-shadow:var(--shadow-sm);
  transition:transform var(--transition-fast),border-color var(--transition-fast),box-shadow var(--transition-fast);
}
.kpi-card:hover{
  transform:translateY(-2px);
  box-shadow:var(--shadow-md);
  border-color:var(--border-strong);
}
.kpi-card.kpi-ok{border-top-color:var(--console-ok)}
.kpi-card.kpi-err{border-top-color:var(--console-err)}
.kpi-card.kpi-warn{border-top-color:var(--console-warn)}
.kpi-title{
  font-size:.8rem;font-weight:600;color:var(--text-secondary);
  display:flex;align-items:center;justify-content:space-between;gap:.5rem;
}
.kpi-icon-box{
  width:28px;height:28px;border-radius:8px;
  display:inline-flex;align-items:center;justify-content:center;
  background:var(--console-accent-soft);color:var(--console-accent);font-size:.9rem;
}
.kpi-ok .kpi-icon-box{background:var(--console-ok-soft);color:var(--console-ok)}
.kpi-err .kpi-icon-box{background:var(--console-err-soft);color:var(--console-err)}
.kpi-warn .kpi-icon-box{background:var(--console-warn-soft);color:var(--console-warn)}
.kpi-val{font-size:1.6rem;font-weight:700;line-height:1.2;margin:.42rem 0 .22rem;letter-spacing:-.02em}
.kpi-val.kpi-val-sm{font-size:1.12rem;line-height:1.45;letter-spacing:0}
.kpi-sub{font-size:.78rem;color:var(--text-secondary)}

/* Chips */
.pg-chip{
  display:inline-block;
  padding:.14rem .48rem;
  border-radius:6px;
  font-size:.74rem;
  font-weight:500;
  background:var(--bg-surface-subtle);
  border:1px solid var(--border-subtle);
  color:var(--text-primary);
  white-space:nowrap;
}
.pg-more-btn{
  display:inline-block;padding:.14rem .48rem;border-radius:6px;
  font-size:.74rem;font-weight:600;
  background:var(--console-accent-soft);
  border:1px solid var(--console-accent-border);
  color:var(--console-accent);
  cursor:pointer;white-space:nowrap;line-height:1.25;
  transition:background var(--transition-fast),color var(--transition-fast);
}
.pg-more-btn:hover{background:var(--console-accent);color:#fff}
"""

AUTH_CSS = SHARED_BASE_CSS + r"""
.auth-backdrop{
  position:fixed;inset:0;z-index:-2;overflow:hidden;
  background:
    radial-gradient(900px 520px at 15% 10%, rgba(37,99,235,.22), transparent 60%),
    radial-gradient(760px 480px at 88% 85%, rgba(34,197,94,.12), transparent 60%),
    var(--bg-canvas);
}
.auth-grid-lines{
  position:fixed;inset:0;z-index:-1;pointer-events:none;
  background-image:
    linear-gradient(to right, rgba(148,163,184,.07) 1px, transparent 1px),
    linear-gradient(to bottom, rgba(148,163,184,.07) 1px, transparent 1px);
  background-size:40px 40px;
  mask-image:radial-gradient(ellipse 75% 70% at 50% 45%, #000 35%, transparent 100%);
}
.bg-video{position:fixed;inset:0;width:100%;height:100%;object-fit:cover;z-index:-2;opacity:.42}
html[data-bs-theme=light] .bg-video{opacity:.22}
.bg-overlay{
  position:fixed;inset:0;z-index:-1;
  background:linear-gradient(160deg,rgba(9,14,26,.72) 0%,rgba(15,23,42,.55) 55%,rgba(9,14,26,.78) 100%);
}
html[data-bs-theme=light] .bg-overlay{
  background:linear-gradient(160deg,rgba(241,245,249,.78) 0%,rgba(248,250,252,.65) 55%,rgba(226,232,240,.82) 100%);
}
.auth-topbar{
  position:fixed;top:1rem;right:1rem;z-index:20;
  display:flex;align-items:center;gap:.5rem;
}
.auth-top-btn{
  height:38px;min-width:38px;padding:0 .75rem;
  border-radius:10px;
  border:1px solid var(--border-strong);
  background:var(--bg-surface);
  color:var(--text-primary);
  display:inline-flex;align-items:center;justify-content:center;gap:.35rem;
  font-size:.85rem;font-weight:600;
  box-shadow:var(--shadow-sm);
  transition:border-color var(--transition-fast),color var(--transition-fast),background var(--transition-fast);
}
.auth-top-btn:hover{
  border-color:var(--console-accent-border);
  color:var(--console-accent);
  background:var(--bg-surface-elevated);
}
.auth-card{
  width:min(94vw,448px);
  border-radius:20px;
  border:1px solid var(--border-strong);
  background:rgba(15,23,42,.86);
  backdrop-filter:blur(18px) saturate(1.3);
  -webkit-backdrop-filter:blur(18px) saturate(1.3);
  box-shadow:var(--shadow-md),inset 0 1px 0 rgba(255,255,255,.06);
  color:var(--text-primary);
}
html[data-bs-theme=light] .auth-card{
  background:rgba(255,255,255,.92);
  border-color:var(--border-strong);
  box-shadow:0 20px 50px rgba(15,23,42,.12),inset 0 1px 0 rgba(255,255,255,.9);
}
.auth-logo{
  width:56px;height:56px;border-radius:16px;margin:0 auto;
  display:flex;align-items:center;justify-content:center;
  font-size:1.55rem;color:#fff;
  background:linear-gradient(135deg,#2563EB,#1D4ED8 60%,#1E40AF);
  box-shadow:0 10px 24px rgba(37,99,235,.32);
  border:1px solid rgba(255,255,255,.18);
  overflow:hidden;
}
.auth-title{font-size:1.32rem;font-weight:700;letter-spacing:-.01em;margin:.75rem 0 .2rem}
.auth-sub{font-size:.84rem;color:var(--text-secondary);margin-bottom:1.25rem}
.auth-card .input-group-text{
  background:var(--bg-surface-subtle);
  border:1px solid var(--border-strong);
  border-right:none;
  color:var(--console-accent);
  border-radius:10px 0 0 10px;
  padding:.6rem .8rem;
}
.auth-card .form-control{
  background:var(--bg-surface-subtle);
  border:1px solid var(--border-strong);
  color:var(--text-primary);
  border-radius:10px;
  padding:.62rem .85rem;
  font-size:.94rem;
}
.auth-card .input-group .form-control{border-left:none;border-radius:0 10px 10px 0}
.auth-card .form-control::placeholder{color:var(--text-muted);opacity:1}
.auth-card .form-control:focus{
  background:var(--bg-surface);
  border-color:var(--console-accent);
  box-shadow:var(--focus-ring);
}
.auth-btn{
  background:linear-gradient(135deg,var(--console-accent),var(--console-accent-hover));
  border:none;border-radius:10px;padding:.68rem 1rem;
  font-weight:600;letter-spacing:.04em;color:#fff;
  box-shadow:0 8px 20px rgba(37,99,235,.28);
  transition:transform var(--transition-fast),box-shadow var(--transition-fast),filter var(--transition-fast);
}
.auth-btn:hover,.auth-btn:focus{
  color:#fff;filter:brightness(1.06);
  box-shadow:0 10px 24px rgba(37,99,235,.36);
}
.auth-link{color:var(--console-accent);text-decoration:none;font-size:.875rem;font-weight:500}
.auth-link:hover{color:var(--console-accent-hover);text-decoration:underline}
.cap-btn{
  padding:0;border:1px solid var(--border-strong);border-radius:10px;
  background:#f8fafc;overflow:hidden;flex:0 0 auto;cursor:pointer;
  height:44px;display:inline-flex;align-items:center;
}
.cap-btn:hover{border-color:var(--console-accent)}
.cap-img{height:42px;display:block}
.auth-social{
  display:inline-flex;align-items:center;justify-content:center;
  width:36px;height:36px;border-radius:10px;
  border:1px solid var(--border-subtle);
  background:var(--bg-surface-subtle);
  color:var(--text-secondary);
  text-decoration:none;font-size:1.05rem;
  transition:color var(--transition-fast),border-color var(--transition-fast),background var(--transition-fast);
}
.auth-social:hover{
  color:var(--console-accent);
  border-color:var(--console-accent-border);
  background:var(--console-accent-soft);
}
"""

AUTH_I18N_THEME_JS = r"""
const I18N_EN = {
  '多订阅分组分流系统登录':'Multi-Subscription Group Routing System Login',
  '多订阅分组分流系统':'Multi-Subscription Group Routing System',
  '订阅融合与分流规则管理':'Subscription Merging & Routing Rules',
  '用户名':'Username',
  '用户名或邮箱':'Username or Email',
  '请输入密码':'Enter password',
  '登录':'Log In',
  '记住登录 7 天':'Remember me for 7 days',
  '注册账号':'Create Account',
  '用户名或密码错误':'Wrong username or password',
  '验证码':'Captcha',
  '验证码不正确':'Incorrect captcha',
  '点击刷新验证码':'Click to refresh captcha',
  '使用说明':'User Guide',
  '忘记密码':'Forgot Password',
  '重发验证邮件':'Resend Verification Email',
  '邮箱尚未验证，请点击验证邮件中的链接完成验证；没收到可':'Email not verified yet — click the link in the verification email; or',
  '重新发送验证邮件':'resend the verification email',
  '邮箱（找回密码用）':'Email (for password recovery)',
  '邮箱格式不正确':'Invalid email address',
  '邮箱已被使用':'Email already in use',
  '用户名或邮箱已被注册':'Username or email is already registered',
  '密码已重置，请登录':'Password reset. Please log in.',
  '注册成功，验证邮件已发送，请查收并点击链接完成验证':'Registered. A verification email has been sent — click the link to verify.',
  '尝试次数过多，请 15 分钟后再试':'Too many attempts. Try again in 15 minutes.',
  '该 IP 今日注册次数已达上限，请明天再试':'Daily registration limit reached for this IP. Try again tomorrow.',
  '用户名（3-32 位字母/数字/._-）':'Username (3-32 letters/digits/._-)',
  '密码（至少 8 位）':'Password (min 8 chars)',
  '再次输入密码':'Confirm Password',
  '注册码':'Reg Code',
  '注册码（向管理员索取）':'Reg Code (ask the admin)',
  '注册码无效或已用完':'Invalid or exhausted reg code',
  '注册':'Register',
  '返回登录':'Back to Login',
  '注册未开放，请联系管理员':'Registration is closed. Contact the admin.',
  '当前未开放注册：需要管理员提供有效注册码才能注册。':'Registration is currently closed: a valid registration code from an admin is required.',
  '注册成功，请登录':'Registered. Please log in.',
  '注册未开放':'Registration closed',
  '用户名需为 3-32 位字母、数字或 ._-，且不能为 admin':'Username must be 3-32 letters/digits/._- and cannot be admin',
  '用户名已存在':'Username already exists',
  '密码至少 8 位':'Password must be at least 8 characters',
  '两次输入的密码不一致':'Passwords do not match',
  '注册码不正确':'Incorrect reg code',
  '注册码需为 4-64 位字母、数字或 -_':'Reg code must be 4-64 letters/digits/-_',
  '注册码已用完':'Reg code exhausted',
  '注册码已禁用':'Reg code disabled',
  '重置密码':'Reset Password',
  '发送重置链接':'Send Reset Link',
  '如果该账号存在且绑定了已验证的邮箱，重置链接已发送，请查收（30 分钟内有效）':'If the account exists and has a verified email, a reset link has been sent (valid 30 minutes).',
  '发送验证邮件':'Send Verification Email',
  '如果该账号存在且邮箱未验证，验证邮件已发送，请查收':'If the account exists and its email is unverified, a verification email has been sent.',
  '请求太频繁，请稍后再试':'Too many requests. Please try again later.',
  '新密码（至少 8 位）':'New Password (min 8 chars)',
  '再次输入新密码':'Confirm New Password',
  '确认重置':'Reset Password',
  '两次输入的新密码不一致':'Passwords do not match',
  '新密码至少 8 位':'New password must be at least 8 characters',
  '链接无效或已过期，请重新申请':'Invalid or expired link. Please request a new one.',
  '邮箱验证成功，现在可以用邮箱找回密码了':'Email verified. You can now recover your password by email.',
  '验证链接无效或已过期，请登录后重新绑定邮箱':'Invalid or expired verification link. Log in and bind your email again.',
  '点击下方按钮确认验证邮箱。':'Click the button below to confirm email verification.',
  '确认验证':'Confirm Verification',
  '确认退出当前账号？':'Are you sure you want to log out?',
  '退出登录':'Log Out',
  '提示':'Notice',
  '返回首页':'Home',
  '主题：自动 / 浅色 / 深色（点击切换）':'Theme: Auto / Light / Dark (click to switch)'
};
function themeEffective(m){
  if(m==='auto'){var h=new Date().getHours();return(h>=6&&h<18)?'light':'dark';}
  return m;
}
function applyThemeMode(snap){
  var root=document.documentElement;
  if(snap)root.classList.add('theme-switching');
  var m='auto';
  try{m=localStorage.getItem('panelTheme')||'auto';}catch(e){}
  root.setAttribute('data-bs-theme',themeEffective(m));
  var ti=document.getElementById('themeCycleIcon');
  if(ti)ti.innerHTML=m==='auto'?'A':m==='light'?'<i class="bi bi-sun" aria-hidden="true"></i>':'<i class="bi bi-moon" aria-hidden="true"></i>';
  if(snap){
    void root.offsetHeight;
    requestAnimationFrame(function(){requestAnimationFrame(function(){root.classList.remove('theme-switching');});});
  }
}
function cycleTheme(){
  var ms=['auto','light','dark'],c='auto';
  try{c=localStorage.getItem('panelTheme')||'auto';}catch(e){}
  var next=ms[(ms.indexOf(c)+1)%3];
  try{localStorage.setItem('panelTheme',next);}catch(e){}
  applyThemeMode(true);
}
applyThemeMode();
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
(function(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.title = I18N_EN[document.title.trim()] || document.title;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const p = n.parentElement;
      if(!p || p.tagName==='SCRIPT' || p.tagName==='STYLE') return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while(walker.nextNode()) nodes.push(walker.currentNode);
  for(const n of nodes){
    const raw = n.nodeValue, key = raw.trim();
    if(key && I18N_EN[key] !== undefined) n.nodeValue = raw.replace(key, I18N_EN[key]);
  }
  ['placeholder','title','aria-label'].forEach(attr=>{
    document.querySelectorAll('['+attr+']').forEach(el=>{
      const v = el.getAttribute(attr);
      if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute(attr, I18N_EN[v.trim()]);
    });
  });
})();
"""


def render_auth_page(
    title: str,
    heading: str,
    subtitle: str,
    body_html: str,
    fallback_icon: str = "bi-globe2",
    show_social: bool = False,
    extra_js: str = "",
    center_card: bool = False,
) -> str:
    """Render an authentication/notice HTML template using the shared design system.

    Preserves __PREFIX__, __ERR__, __FORM__, __TOKEN__, __MSG__ placeholders verbatim
    for substitution by admin.py handlers.
    """
    esc_title = _html.escape(title)
    esc_heading = _html.escape(heading)
    esc_sub = _html.escape(subtitle)
    social_block = (
        '<div class="d-flex justify-content-center gap-2 mt-3 pt-3 border-top" '
        'style="border-color:var(--border-subtle)!important">'
        '<a class="auth-social" href="https://t.me/KIRBYOFPOPSTAR" target="_blank" rel="noopener" title="Telegram" aria-label="Telegram"><i class="bi bi-telegram" aria-hidden="true"></i></a>'
        '<a class="auth-social" href="https://x.com/capybalago" target="_blank" rel="noopener" title="X" aria-label="X"><i class="bi bi-twitter-x" aria-hidden="true"></i></a>'
        '<a class="auth-social" href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" rel="noopener" title="GitHub" aria-label="GitHub"><i class="bi bi-github" aria-hidden="true"></i></a>'
        '</div>'
        if show_social
        else ""
    )
    body_pad_cls = "p-4 p-sm-5 text-center" if center_card else "p-4 p-sm-5"
    return (
        '<!DOCTYPE html>\n'
        '<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f'<title>{esc_title}</title>\n'
        '<link rel="icon" href="__PREFIX__/static/kitty-icon.png">\n'
        + THEME_PREINIT_JS + '\n'
        + BOOTSTRAP_CSS_TAGS + '\n'
        + f'<style>{AUTH_CSS}</style>\n'
        '</head><body class="d-flex align-items-center justify-content-center min-vh-100 py-5 px-2">\n'
        '<div class="auth-backdrop" aria-hidden="true"></div>'
        '<div class="auth-grid-lines" aria-hidden="true"></div>'
        '<video class="bg-video" autoplay muted loop playsinline poster="__PREFIX__/static/login-bg.webp">'
        '<source src="__PREFIX__/static/login-bg.mp4" type="video/mp4"></video>'
        '<div class="bg-overlay" aria-hidden="true"></div>\n'
        '<div class="auth-topbar">'
        '<button type="button" class="auth-top-btn" onclick="cycleTheme()" title="主题：自动 / 浅色 / 深色（点击切换）" aria-label="主题：自动 / 浅色 / 深色（点击切换）"><span id="themeCycleIcon">A</span></button>'
        '<button type="button" class="auth-top-btn" onclick="toggleLang()" title="Language / 语言" aria-label="Language / 语言"><i class="bi bi-translate" aria-hidden="true"></i><span id="langBtnLabel">EN</span></button>'
        '</div>\n'
        '<main class="auth-card">\n'
        f'<div class="{body_pad_cls}">\n'
        '<div class="text-center">\n'
        f'<div class="auth-logo"><img src="__PREFIX__/static/kitty-icon.png" alt="Logo" style="width:100%;height:100%;object-fit:cover" onerror="this.outerHTML=\'<i class=&quot;bi {fallback_icon}&quot; aria-hidden=&quot;true&quot;></i>\'"></div>\n'
        f'<h1 class="auth-title">{esc_heading}</h1>\n'
        f'<div class="auth-sub">{esc_sub}</div>\n'
        '</div>\n'
        f'{body_html}\n'
        f'{social_block}\n'
        '</div>\n'
        '</main>\n'
        '<script>\n'
        + AUTH_I18N_THEME_JS
        + (f'\n{extra_js}\n' if extra_js else '')
        + '</script>\n'
        '</body></html>'
    )
