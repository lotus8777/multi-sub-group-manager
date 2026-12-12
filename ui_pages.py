"""Refactored HTML templates and page renderers for Multi-Subscription Group Routing System."""

import html as _html
import json as _json
from ui_theme import (
    BOOTSTRAP_CSS_TAGS,
    BOOTSTRAP_JS_TAG,
    SHARED_BASE_CSS,
    THEME_PREINIT_JS,
    render_auth_page,
)


def _js_json(obj) -> str:
    """Embed JSON safely inside <script> (escape <>& to prevent </script> injection)."""
    return _json.dumps(obj, ensure_ascii=False).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')


# ---------------------------------------------------------------------------
# Auth & Notice Pages
# ---------------------------------------------------------------------------

LOGIN_HTML = render_auth_page(
    title="多订阅分组分流系统登录",
    heading="多订阅分组分流系统",
    subtitle="订阅融合与分流规则管理",
    fallback_icon="bi-globe2",
    show_social=True,
    extra_js="window.addEventListener('pageshow',function(e){if(e.persisted)location.reload();});",
    body_html="""<form method="POST" action="__PREFIX__/login">
__ERR__
<div class="mb-3">
  <label for="loginUsername" class="visually-hidden">用户名或邮箱</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-person" aria-hidden="true"></i></span>
    <input id="loginUsername" type="text" class="form-control" name="username" placeholder="用户名或邮箱" autocomplete="username" autofocus>
  </div>
</div>
<div class="mb-3">
  <label for="loginPassword" class="visually-hidden">请输入密码</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-lock" aria-hidden="true"></i></span>
    <input id="loginPassword" type="password" class="form-control" name="password" placeholder="请输入密码" autocomplete="current-password" required>
  </div>
</div>
<div class="d-flex gap-2 mb-3 align-items-stretch">
  <div class="input-group flex-grow-1">
    <label for="loginCaptcha" class="visually-hidden">验证码</label>
    <span class="input-group-text"><i class="bi bi-shield-check" aria-hidden="true"></i></span>
    <input id="loginCaptcha" type="text" class="form-control" name="captcha" placeholder="验证码" autocomplete="off" autocapitalize="characters" required>
  </div>
  <button type="button" class="cap-btn" title="点击刷新验证码" aria-label="点击刷新验证码" onclick="var i=this.querySelector('img');if(i)i.src='__PREFIX__/captcha?t='+Date.now()">
    <img class="cap-img" src="__PREFIX__/captcha" alt="验证码">
  </button>
</div>
<div class="form-check mb-3">
  <input class="form-check-input" type="checkbox" name="remember" value="1" id="rememberMe">
  <label class="form-check-label small" for="rememberMe">记住登录 7 天</label>
</div>
<button type="submit" class="btn auth-btn w-100">登录</button>
<div class="text-center mt-3 d-flex flex-wrap justify-content-center align-items-center gap-2 small">
  <a class="auth-link" href="__PREFIX__/register">注册账号</a>
  <span class="opacity-25">·</span>
  <a class="auth-link" href="__PREFIX__/forgot">忘记密码</a>
  <span class="opacity-25">·</span>
  <a class="auth-link" href="__PREFIX__/resend-verify">重发验证邮件</a>
  <span class="opacity-25">·</span>
  <a class="auth-link" href="__PREFIX__/guide">使用说明</a>
</div>
</form>""",
)

REGISTER_FORM = """<form method="POST" action="__PREFIX__/register">
<div class="mb-3">
  <label for="regUsername" class="visually-hidden">用户名（3-32 位字母/数字/._-）</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-person" aria-hidden="true"></i></span>
    <input id="regUsername" type="text" class="form-control" name="username" placeholder="用户名（3-32 位字母/数字/._-）" autocomplete="username" required autofocus>
  </div>
</div>
<div class="mb-3">
  <label for="regPw" class="visually-hidden">密码（至少 8 位）</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-lock" aria-hidden="true"></i></span>
    <input id="regPw" type="password" class="form-control" name="password" placeholder="密码（至少 8 位）" autocomplete="new-password" required>
  </div>
</div>
<div class="mb-3">
  <label for="regPw2" class="visually-hidden">再次输入密码</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-lock-fill" aria-hidden="true"></i></span>
    <input id="regPw2" type="password" class="form-control" name="password2" placeholder="再次输入密码" autocomplete="new-password" required>
  </div>
</div>
<div class="mb-3">
  <label for="regEmail" class="visually-hidden">邮箱（找回密码用）</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-envelope" aria-hidden="true"></i></span>
    <input id="regEmail" type="email" class="form-control" name="email" placeholder="邮箱（找回密码用）" autocomplete="email" required>
  </div>
</div>
<div class="mb-3">
  <label for="regCode" class="visually-hidden">注册码（向管理员索取）</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-key" aria-hidden="true"></i></span>
    <input id="regCode" type="text" class="form-control" name="reg_code" placeholder="注册码（向管理员索取）" autocomplete="off" autocapitalize="none" spellcheck="false" required>
  </div>
</div>
<div class="d-flex gap-2 mb-3 align-items-stretch">
  <div class="input-group flex-grow-1">
    <label for="regCaptcha" class="visually-hidden">验证码</label>
    <span class="input-group-text"><i class="bi bi-shield-check" aria-hidden="true"></i></span>
    <input id="regCaptcha" type="text" class="form-control" name="captcha" placeholder="验证码" autocomplete="off" autocapitalize="characters" required>
  </div>
  <button type="button" class="cap-btn" title="点击刷新验证码" aria-label="点击刷新验证码" onclick="var i=this.querySelector('img');if(i)i.src='__PREFIX__/captcha?t='+Date.now()">
    <img class="cap-img" src="__PREFIX__/captcha" alt="验证码">
  </button>
</div>
<button type="submit" class="btn auth-btn w-100">注册</button>
</form>"""

REGISTER_HTML = render_auth_page(
    title="注册账号",
    heading="注册账号",
    subtitle="订阅融合与分流规则管理",
    fallback_icon="bi-person-plus",
    body_html="""__ERR__
__FORM__
<div class="text-center mt-3"><a class="auth-link" href="__PREFIX__/">返回登录</a></div>""",
)

FORGOT_HTML = render_auth_page(
    title="忘记密码",
    heading="忘记密码",
    subtitle="订阅融合与分流规则管理",
    fallback_icon="bi-envelope",
    body_html="""<form method="POST" action="__PREFIX__/forgot">
__ERR__
<div class="mb-3">
  <label for="forgotAccount" class="visually-hidden">用户名或邮箱</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-person" aria-hidden="true"></i></span>
    <input id="forgotAccount" type="text" class="form-control" name="account" placeholder="用户名或邮箱" autocomplete="username" autofocus required>
  </div>
</div>
<div class="d-flex gap-2 mb-3 align-items-stretch">
  <div class="input-group flex-grow-1">
    <label for="forgotCaptcha" class="visually-hidden">验证码</label>
    <span class="input-group-text"><i class="bi bi-shield-check" aria-hidden="true"></i></span>
    <input id="forgotCaptcha" type="text" class="form-control" name="captcha" placeholder="验证码" autocomplete="off" autocapitalize="characters" required>
  </div>
  <button type="button" class="cap-btn" title="点击刷新验证码" aria-label="点击刷新验证码" onclick="var i=this.querySelector('img');if(i)i.src='__PREFIX__/captcha?t='+Date.now()">
    <img class="cap-img" src="__PREFIX__/captcha" alt="验证码">
  </button>
</div>
<button type="submit" class="btn auth-btn w-100">发送重置链接</button>
<div class="text-center mt-3"><a class="auth-link" href="__PREFIX__/">返回登录</a></div>
</form>""",
)

RESEND_HTML = render_auth_page(
    title="重发验证邮件",
    heading="重发验证邮件",
    subtitle="订阅融合与分流规则管理",
    fallback_icon="bi-envelope-check",
    body_html="""<form method="POST" action="__PREFIX__/resend-verify">
__ERR__
<div class="mb-3">
  <label for="resendAccount" class="visually-hidden">用户名或邮箱</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-person" aria-hidden="true"></i></span>
    <input id="resendAccount" type="text" class="form-control" name="account" placeholder="用户名或邮箱" autocomplete="username" autofocus required>
  </div>
</div>
<div class="d-flex gap-2 mb-3 align-items-stretch">
  <div class="input-group flex-grow-1">
    <label for="resendCaptcha" class="visually-hidden">验证码</label>
    <span class="input-group-text"><i class="bi bi-shield-check" aria-hidden="true"></i></span>
    <input id="resendCaptcha" type="text" class="form-control" name="captcha" placeholder="验证码" autocomplete="off" autocapitalize="characters" required>
  </div>
  <button type="button" class="cap-btn" title="点击刷新验证码" aria-label="点击刷新验证码" onclick="var i=this.querySelector('img');if(i)i.src='__PREFIX__/captcha?t='+Date.now()">
    <img class="cap-img" src="__PREFIX__/captcha" alt="验证码">
  </button>
</div>
<button type="submit" class="btn auth-btn w-100">发送验证邮件</button>
<div class="text-center mt-3"><a class="auth-link" href="__PREFIX__/">返回登录</a></div>
</form>""",
)

RESET_HTML = render_auth_page(
    title="重置密码",
    heading="重置密码",
    subtitle="订阅融合与分流规则管理",
    fallback_icon="bi-key",
    body_html="""<form method="POST" action="__PREFIX__/reset">
__ERR__
<input type="hidden" name="token" value="__TOKEN__">
<div class="mb-3">
  <label for="resetPw" class="visually-hidden">新密码（至少 8 位）</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-lock" aria-hidden="true"></i></span>
    <input id="resetPw" type="password" class="form-control" name="password" placeholder="新密码（至少 8 位）" autocomplete="new-password" required autofocus>
  </div>
</div>
<div class="mb-3">
  <label for="resetPw2" class="visually-hidden">再次输入新密码</label>
  <div class="input-group">
    <span class="input-group-text"><i class="bi bi-lock-fill" aria-hidden="true"></i></span>
    <input id="resetPw2" type="password" class="form-control" name="password2" placeholder="再次输入新密码" autocomplete="new-password" required>
  </div>
</div>
<button type="submit" class="btn auth-btn w-100">确认重置</button>
<div class="text-center mt-3"><a class="auth-link" href="__PREFIX__/">返回登录</a></div>
</form>""",
)

MSG_HTML = render_auth_page(
    title="提示",
    heading="提示",
    subtitle="订阅融合与分流规则管理",
    fallback_icon="bi-info-circle",
    center_card=True,
    body_html="""__MSG__
<div class="mt-3"><a class="auth-link" href="__PREFIX__/">返回登录</a></div>""",
)


# ---------------------------------------------------------------------------
# User Guide Page
# ---------------------------------------------------------------------------

GUIDE_CSS = SHARED_BASE_CSS + r"""
.guide-topbar{
  position:sticky;top:0;z-index:1030;
  background:rgba(241,245,249,.86);
  backdrop-filter:blur(12px);
  border-bottom:1px solid var(--border-subtle);
}
html[data-bs-theme=dark] .guide-topbar{background:rgba(9,14,26,.86)}
.guide-topbar-inner{
  max-width:1180px;margin:0 auto;padding:.75rem 1.25rem;
  display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem;
}
.guide-brand{
  display:flex;align-items:center;gap:.6rem;font-weight:700;font-size:1rem;color:var(--text-primary);text-decoration:none;
}
.guide-brand-icon{
  width:32px;height:32px;border-radius:9px;
  background:linear-gradient(135deg,var(--console-accent),var(--console-accent-hover));
  color:#fff;display:inline-flex;align-items:center;justify-content:center;font-size:1rem;overflow:hidden;
}
.guide-shell{
  max-width:1180px;margin:0 auto;padding:1.5rem 1.25rem 3.5rem;
  display:grid;grid-template-columns:230px minmax(0,1fr);gap:1.5rem;align-items:start;
}
@media (max-width:991.98px){
  .guide-shell{grid-template-columns:1fr;gap:1rem;padding:1rem 1rem 3rem}
}
.guide-toc{
  position:sticky;top:76px;
  background:var(--bg-surface);
  border:1px solid var(--border-subtle);
  border-radius:var(--radius-lg);
  padding:1rem;
  box-shadow:var(--shadow-sm);
}
@media (max-width:991.98px){
  .guide-toc{position:static;display:flex;flex-wrap:wrap;gap:.4rem;padding:.75rem}
  .guide-toc-title{display:none}
}
.guide-toc-title{
  font-size:.74rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;
  color:var(--text-muted);margin-bottom:.6rem;padding:0 .5rem;
}
.guide-toc-link{
  display:flex;align-items:center;gap:.5rem;
  padding:.45rem .65rem;border-radius:8px;
  color:var(--text-secondary);text-decoration:none;font-size:.875rem;font-weight:500;
  transition:background var(--transition-fast),color var(--transition-fast);
}
.guide-toc-link:hover{background:var(--console-accent-soft);color:var(--console-accent)}
.guide-content section{scroll-margin-top:80px}
.guide-card{margin-bottom:1rem}
.guide-card h2{
  font-size:1.08rem;font-weight:700;color:var(--text-primary);
  display:flex;align-items:center;gap:.55rem;margin-bottom:.85rem;
}
.guide-card h2 .g-ico{
  width:30px;height:30px;border-radius:8px;
  background:var(--console-accent-soft);color:var(--console-accent);
  display:inline-flex;align-items:center;justify-content:center;font-size:.95rem;flex:0 0 auto;
}
.guide-steps{list-style:none;padding:0;margin:0;display:grid;gap:.65rem}
.guide-steps li{
  display:flex;align-items:flex-start;gap:.75rem;
  padding:.75rem .9rem;border-radius:var(--radius-md);
  background:var(--bg-surface-subtle);border:1px solid var(--border-subtle);
}
.step-num{
  display:inline-flex;width:1.65rem;height:1.65rem;border-radius:8px;flex:0 0 auto;
  background:var(--console-accent);color:#fff;
  align-items:center;justify-content:center;font-size:.82rem;font-weight:700;margin-top:.05rem;
}
.guide-list{padding-left:1.15rem;margin-bottom:0;display:grid;gap:.5rem}
.guide-list li{color:var(--text-primary)}
.guide-callout{
  margin-top:.85rem;padding:.7rem .9rem;border-radius:10px;
  background:var(--console-info-soft);border:1px solid var(--console-info-border);
  color:var(--text-primary);font-size:.86rem;display:flex;align-items:flex-start;gap:.55rem;
}
.guide-qr{
  width:148px;height:148px;border-radius:12px;
  border:1px solid var(--border-strong);background:#fff;padding:6px;
}
"""

GUIDE_HTML = (
    '<!DOCTYPE html>\n'
    '<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8">'
    '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
    '<title>使用说明 · 多订阅分组分流系统</title>\n'
    '<link rel="icon" href="__PREFIX__/static/kitty-icon.png">\n'
    + THEME_PREINIT_JS + '\n'
    + BOOTSTRAP_CSS_TAGS + '\n'
    + f'<style>{GUIDE_CSS}</style>\n'
    '</head><body>\n'
    """<header class="guide-topbar">
  <div class="guide-topbar-inner">
    <a class="guide-brand" href="__PREFIX__/">
      <span class="guide-brand-icon"><img src="__PREFIX__/static/kitty-icon.png" alt="Logo" style="width:100%;height:100%;object-fit:cover" onerror="this.outerHTML='<i class=&quot;bi bi-book&quot; aria-hidden=&quot;true&quot;></i>'"></span>
      <span><span class="lang-zh">多订阅分组分流系统 · 使用说明</span><span class="lang-en" style="display:none">Multi-Subscription Group Routing · Guide</span></span>
    </a>
    <div class="d-flex align-items-center gap-2">
      <button type="button" class="circle-btn" onclick="cycleTheme()" title="主题：自动 / 浅色 / 深色（点击切换）" aria-label="Theme"><span id="themeCycleIcon">A</span></button>
      <button type="button" class="btn btn-sm btn-outline-secondary d-inline-flex align-items-center gap-1" onclick="toggleLang()"><i class="bi bi-translate" aria-hidden="true"></i><span id="langBtnLabel">EN</span></button>
      <a class="btn btn-sm btn-primary d-inline-flex align-items-center gap-1" href="__PREFIX__/"><i class="bi bi-house" aria-hidden="true"></i> <span class="lang-zh">返回首页</span><span class="lang-en" style="display:none">Home</span></a>
    </div>
  </div>
</header>

<div class="guide-shell">
  <aside class="guide-toc" aria-label="目录">
    <div class="guide-toc-title"><span class="lang-zh">目录导航</span><span class="lang-en" style="display:none">Contents</span></div>
    <a class="guide-toc-link" href="#g-about"><i class="bi bi-info-circle" aria-hidden="true"></i><span class="lang-zh">这是什么</span><span class="lang-en" style="display:none">Overview</span></a>
    <a class="guide-toc-link" href="#g-start"><i class="bi bi-rocket-takeoff" aria-hidden="true"></i><span class="lang-zh">快速开始</span><span class="lang-en" style="display:none">Quick Start</span></a>
    <a class="guide-toc-link" href="#g-pages"><i class="bi bi-grid" aria-hidden="true"></i><span class="lang-zh">各页面说明</span><span class="lang-en" style="display:none">Pages</span></a>
    <a class="guide-toc-link" href="#g-clients"><i class="bi bi-phone" aria-hidden="true"></i><span class="lang-zh">客户端导入</span><span class="lang-en" style="display:none">Clients</span></a>
    <a class="guide-toc-link" href="#g-updates"><i class="bi bi-arrow-repeat" aria-hidden="true"></i><span class="lang-zh">更新机制</span><span class="lang-en" style="display:none">Updates</span></a>
    <a class="guide-toc-link" href="#g-security"><i class="bi bi-shield-lock" aria-hidden="true"></i><span class="lang-zh">安全说明</span><span class="lang-en" style="display:none">Security</span></a>
    <a class="guide-toc-link" href="#g-faq"><i class="bi bi-question-circle" aria-hidden="true"></i><span class="lang-zh">常见问题</span><span class="lang-en" style="display:none">FAQ</span></a>
    <a class="guide-toc-link" href="#g-contact"><i class="bi bi-chat-dots" aria-hidden="true"></i><span class="lang-zh">联系管理员</span><span class="lang-en" style="display:none">Contact</span></a>
  </aside>

  <main class="guide-content">
    <div class="lang-zh">
      <section id="g-about" class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-info-circle" aria-hidden="true"></i></span> 这是什么</h2>
        <p class="mb-0">把多个机场订阅和零散的个人节点合并成<b>一份</b>订阅，统一分组和分流规则，生成 Clash、V2Ray、Shadowrocket 三种格式。客户端只需要导入一份链接，就能用到全部节点，并按服务（Google、Meta、Claude、Apple、AI、YouTube 等）自动分流。</p>
      </div></section>

      <section id="g-start" class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-rocket-takeoff" aria-hidden="true"></i></span> 快速开始（5 步）</h2>
        <ol class="guide-steps">
          <li><span class="step-num">1</span><div><b>注册</b>：在注册页填写用户名、密码和邮箱（邮箱用于找回密码，注册后会收到一封验证邮件，点击链接验证后才能登录）。</div></li>
          <li><span class="step-num">2</span><div><b>添加订阅</b>：进入「机场来源」，点「添加订阅」或使用批量添加，粘贴你的机场订阅链接并保存。</div></li>
          <li><span class="step-num">3</span><div><b>构建</b>：回到「运营总览」，点「立即构建并发布订阅」，等构建完成（可在「发布记录」看进度）。</div></li>
          <li><span class="step-num">4</span><div><b>复制或扫码</b>：在「HTTPS 订阅地址」里点击复制对应格式的链接，或直接扫码 / 一键导入。</div></li>
          <li><span class="step-num">5</span><div><b>导入客户端</b>：把链接粘贴到 Clash / Shadowrocket 等客户端的订阅（配置）里并更新，选好节点即可使用。</div></li>
        </ol>
        <div class="guide-callout"><i class="bi bi-lightbulb text-primary flex-shrink-0 mt-1" aria-hidden="true"></i><span>没有机场订阅也可以只用「个人节点」：粘贴节点分享链接（<code>ss://</code>、<code>vmess://</code>、<code>vless://</code>、<code>trojan://</code>、<code>hysteria2://</code>、<code>anytls://</code> 等）添加，然后构建。</span></div>
      </div></section>

      <section id="g-pages" class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-grid" aria-hidden="true"></i></span> 各页面说明</h2>
        <ul class="guide-list">
          <li><b>运营总览</b>：健康 KPI 概览、拉取异常提示、你的三条订阅链接（Clash / V2Ray / Shadowrocket，复制/扫码/一键导入）、构建按钮、推荐客户端列表。</li>
          <li><b>机场来源</b>：管理机场订阅源——单个/批量添加、编辑、启用/停用；「拉取」可立即重新拉取节点；编辑时可勾选该订阅节点加入哪些策略组（默认加入全部公共组）。</li>
          <li><b>个人节点</b>：粘贴分享链接添加零散节点，支持批量启停与批量分配策略组。</li>
          <li><b>机场节点</b>：查看全部上游节点，按来源/国家/关键词/状态筛选和搜索；可批量启用/停用或调整策略组。改完记得重新构建。</li>
          <li><b>策略组管理</b>：策略组就是客户端里选节点的列表。类型有手动选择、自动选择（测速选最快）、故障转移（坏了自动换）。<b>公共组</b>是模板，新用户注册时自动获得一份；<b>私有组</b>只有自己可见。所有国家的组在界面上合并显示为一个「国家分组」。组里的「包含国家分组」勾上后，该组可直接选某个国家组。</li>
          <li><b>内置分流规则</b>：系统预置的分流规则（哪些域名/IP 走哪个组）。「默认分组」是系统默认，「当前分组」是你自己的设置，点「修改」可改；带「自定义」标记表示和默认不同。来源徽章：内联＝规则写在订阅里，链接＝客户端定时拉取的规则集，内置＝客户端自带数据。</li>
          <li><b>个人分流规则</b>：添加你自己的规则，例如让某个域名直连或走某个组，优先级高于内置规则。</li>
          <li><b>发布记录</b>：每次构建的记录（手动/自动）和详情，保留最近 30 天。构建失败时先来这里看原因。</li>
          <li><b>账号管理</b>（仅管理员）：查看用户与邮箱，可禁用或删除账号（禁用后该用户无法登录，订阅链接停止提供）。</li>
          <li><b>账户信息</b>：查看自己的注册时间，修改邮箱与密码，或删除自己的账号（需输入确认文字；订阅链接、节点、分组等数据会一并删除）。</li>
          <li><b>设置</b>（仅管理员）：配置邮件发送（SMTP），用于邮箱验证与密码重置邮件。</li>
        </ul>
      </div></section>

      <section id="g-clients" class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-phone" aria-hidden="true"></i></span> 客户端导入</h2>
        <ul class="guide-list">
          <li><b>Clash 系列</b>（Clash Verge、FlClash、Clash Meta 等）：配置 → 新建 → 粘贴 Clash 订阅链接 → 更新（或直接点「一键导入」）。</li>
          <li><b>Shadowrocket（小火箭）</b>：首页右上角 + → 类型选 Subscribe → 粘贴 Shadowrocket 链接（或扫码导入）。</li>
          <li><b>V2Ray 系列</b>（v2rayNG、v2rayN 等）：订阅 → 添加订阅链接 → 更新订阅。</li>
          <li>下载的订阅文件名是你的用户名（如 <code>alice.yaml</code>），方便区分。</li>
          <li>运营总览的「推荐客户端」卡片按平台列出了常用客户端及官网链接。</li>
        </ul>
      </div></section>

      <section id="g-updates" class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-arrow-repeat" aria-hidden="true"></i></span> 更新机制</h2>
        <ul class="guide-list">
          <li>系统每 6 小时自动拉取全部订阅并重新构建，你的订阅链接不变，客户端更新订阅即可拿到最新节点。</li>
          <li>你手动改了订阅、节点、分组或规则后，需要点「立即构建并发布订阅」才会生效，之后在客户端更新一次订阅。</li>
        </ul>
      </div></section>

      <section id="g-security" class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-shield-lock" aria-hidden="true"></i></span> 安全说明</h2>
        <ul class="guide-list">
          <li><b>订阅链接会被别人盗用吗？</b>链接本身就是钥匙：任何拿到链接的人都能拉取你的订阅。链接是 32 位随机字符，无法被猜出；请不要把链接发到群聊、论坛或截图里。如果怀疑泄露，在总览页点「重置订阅链接」，旧链接立即失效，然后在各客户端重新导入新链接即可。</li>
          <li><b>链接会泄露给第三方吗？</b>全站使用 HTTPS 加密传输；你的订阅链接和数据只保存在你自己的服务器和你自己的客户端中，不会发送给任何第三方。验证/重置邮件经配置好的 SMTP 发送，邮件里只有一次性链接，不包含订阅链接。</li>
          <li><b>我的密码安全吗？</b>密码以 PBKDF2 哈希形式存放在服务器上，管理员也看不到原文。登录有验证码和失败锁定（5 次失败锁定 15 分钟）；修改或重置密码后，其他设备上的登录状态会立即失效。</li>
          <li><b>别人能看到我的订阅和节点吗？</b>账号之间数据隔离，普通用户互相看不到对方的数据；管理员只能看到账号信息（用户名、注册时间、邮箱及验证状态），看不到你的订阅源、节点、分组和订阅链接，也看不到任何人的密码。</li>
          <li><b>注册为什么要验证邮箱？</b>防止冒用他人邮箱注册账号；未点击验证链接的账号无法登录。忘记密码时，通过邮箱收到的一次性链接重置（30 分钟内有效，用过即失效）。</li>
          <li><b>账号被禁用/删除会怎样？</b>被管理员禁用的账号无法登录，订阅链接也停止提供；账号被删除（管理员删除或自己在「账户信息」里删除）后，其订阅链接、订阅源、节点、分组、规则和构建记录会全部删除，无法恢复。</li>
        </ul>
      </div></section>

      <section id="g-faq" class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-question-circle" aria-hidden="true"></i></span> 常见问题</h2>
        <ul class="guide-list">
          <li><b>订阅里没有节点</b>：检查是否已添加订阅链接（总览会有提醒），以及是否构建成功（看发布记录）。</li>
          <li><b>改了设置没生效</b>：先点「立即构建并发布订阅」，再在客户端更新订阅；两者缺一不可。</li>
          <li><b>某个节点超时</b>：在客户端里对分组做一次测速，换一个节点；自动选择/故障转移组会自动避开坏节点。机场节点本身失效时，等下次自动拉取或联系机场。</li>
          <li><b>某个网站打不开</b>：在「个人分流规则」里给它加一条规则（指定走某个组或直连），构建后更新订阅再试。</li>
          <li><b>忘记密码</b>：在登录页点「忘记密码」，输入用户名或邮箱，重置链接会发到你绑定的邮箱（30 分钟有效）；没绑定邮箱或收不到邮件时联系管理员。</li>
          <li><b>注册后无法登录</b>：请先点击验证邮件中的链接完成邮箱验证；没收到可在登录页点「重发验证邮件」。</li>
        </ul>
      </div></section>

      <section id="g-contact" class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-chat-dots" aria-hidden="true"></i></span> 联系管理员</h2>
        <p>使用中遇到问题？联系网站管理员：</p>
        <p>本项目开源在 GitHub：<a href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" rel="noopener">lotus8777/multi-sub-group-manager</a>（欢迎 Star / 提 Issue）</p>
        <img class="guide-qr" src="__PREFIX__/static/tg-qr.png" alt="Telegram 二维码" onerror="this.remove()">
        <div class="d-flex flex-wrap gap-2 mt-3">
          <a class="btn btn-outline-primary" href="https://t.me/KIRBYOFPOPSTAR" target="_blank" rel="noopener" title="Telegram" aria-label="Telegram"><i class="bi bi-telegram" aria-hidden="true"></i> Telegram</a>
          <a class="btn btn-outline-secondary" href="https://x.com/capybalago" target="_blank" rel="noopener" title="X" aria-label="X"><i class="bi bi-twitter-x" aria-hidden="true"></i> X</a>
          <a class="btn btn-outline-secondary" href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" rel="noopener" title="GitHub" aria-label="GitHub"><i class="bi bi-github" aria-hidden="true"></i> GitHub</a>
        </div>
      </div></section>
    </div>

    <div class="lang-en" style="display:none">
      <section class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-info-circle" aria-hidden="true"></i></span> What is this</h2>
        <p class="mb-0">Merge multiple airport subscriptions and loose personal nodes into <b>one</b> subscription with unified groups and routing rules, generated in Clash, V2Ray and Shadowrocket formats. Import a single link in your client and route traffic per service (Google, Meta, Claude, Apple, AI, YouTube, …) automatically.</p>
      </div></section>

      <section class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-rocket-takeoff" aria-hidden="true"></i></span> Quick start (5 steps)</h2>
        <ol class="guide-steps">
          <li><span class="step-num">1</span><div><b>Register</b>: sign up with a username, password and email (the email is for password recovery; click the verification link in the email before logging in).</div></li>
          <li><span class="step-num">2</span><div><b>Add a subscription</b>: go to “Airports”, click “Add Subscription” or use Batch Add, paste your airport subscription URL and save.</div></li>
          <li><span class="step-num">3</span><div><b>Build</b>: back on “Overview”, click “Build &amp; Publish Now” and wait for the build (see “Publish Log” for progress).</div></li>
          <li><span class="step-num">4</span><div><b>Copy or Scan</b>: under “HTTPS Subscription URLs” on Overview, copy the URL, scan QR, or use One-Click Import.</div></li>
          <li><span class="step-num">5</span><div><b>Import into your client</b>: paste the link into Clash / Shadowrocket etc. as a subscription/profile and update.</div></li>
        </ol>
        <div class="guide-callout"><i class="bi bi-lightbulb text-primary flex-shrink-0 mt-1" aria-hidden="true"></i><span>No airport subscription? Use “Personal Nodes” instead: paste node share links (<code>ss://</code>, <code>vmess://</code>, <code>vless://</code>, <code>trojan://</code>, <code>hysteria2://</code>, <code>anytls://</code>, …), then build.</span></div>
      </div></section>

      <section class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-grid" aria-hidden="true"></i></span> Pages</h2>
        <ul class="guide-list">
          <li><b>Overview</b>: health KPIs, fetch anomaly alerts, your three subscription links (Clash / V2Ray / Shadowrocket, copy / QR / one-click import), the build button, and recommended clients.</li>
          <li><b>Airports</b>: manage airport sources — single or batch add, edit, enable/disable; “Fetch” re-pulls a source immediately; choose which policy groups its nodes join (all public groups by default).</li>
          <li><b>Personal Nodes</b>: add loose nodes by share link; batch enable/disable or assign policy groups.</li>
          <li><b>Airport Nodes</b>: browse all upstream nodes, filter by source/country/status, search; batch enable/disable or change group membership. Rebuild after changes.</li>
          <li><b>Policy Groups</b>: policy groups are the node lists you pick from in the client — manual select, auto-select (fastest by latency), or fallback. <b>Public groups</b> are templates copied to new users at registration; <b>private groups</b> are visible only to you. All country groups appear as one “Country Groups” entry.</li>
          <li><b>Built-in Rules</b>: preset routing rules (which domains/IPs go to which group). “Default Group” is the system default, “Current Group” is yours — click “Modify” to change it; a “Custom” badge means it differs.</li>
          <li><b>Personal Rules</b>: your own rules (e.g. send a domain direct or to a group); they take precedence over built-in rules.</li>
          <li><b>Publish Log</b>: every build (manual/auto) with details, kept for 30 days. Check here first when a build fails.</li>
          <li><b>Accounts</b> (admin only): view users and their emails; disable or delete accounts.</li>
          <li><b>Account</b>: see your registration date, change your email or password, or delete your own account.</li>
          <li><b>Settings</b> (admin only): configure outgoing mail (SMTP) for email verification and password resets.</li>
        </ul>
      </div></section>

      <section class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-phone" aria-hidden="true"></i></span> Importing into clients</h2>
        <ul class="guide-list">
          <li><b>Clash family</b> (Clash Verge, FlClash, Clash Meta, …): Profiles → New → paste the Clash link → update.</li>
          <li><b>Shadowrocket</b>: + (top right) → type Subscribe → paste the Shadowrocket link.</li>
          <li><b>V2Ray family</b> (v2rayNG, v2rayN, …): Subscriptions → add the V2Ray link → update.</li>
          <li>Downloaded subscription files are named after your username (e.g. <code>alice.yaml</code>).</li>
          <li>The “Recommended Clients” card on Overview lists popular clients per platform with official links.</li>
        </ul>
      </div></section>

      <section class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-arrow-repeat" aria-hidden="true"></i></span> Updates</h2>
        <ul class="guide-list">
          <li>The system re-fetches all sources and rebuilds every 6 hours; your links stay the same — just update the subscription in your client.</li>
          <li>After changing subscriptions, nodes, groups or rules, click “Build &amp; Publish Now”, then update the subscription in your client.</li>
        </ul>
      </div></section>

      <section class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-shield-lock" aria-hidden="true"></i></span> Security</h2>
        <ul class="guide-list">
          <li><b>Can someone steal my subscription link?</b> The link itself is the key: anyone who has it can fetch your subscription. It is a 32-character random string; do not post it publicly. If you suspect a leak, click “Reset Subscription Links” on Overview — old links stop working immediately.</li>
          <li><b>Will my links leak to third parties?</b> Your links and data live only on your own server and in your own clients, and are never sent to any third party.</li>
          <li><b>Is my password safe?</b> Passwords are stored as PBKDF2 hashes on the server. Login has captcha protection and lockout (5 failures lock for 15 minutes).</li>
          <li><b>Can others see my subscriptions and nodes?</b> Accounts are isolated — regular users cannot see each other's data.</li>
          <li><b>Why verify email at registration?</b> Prevents impersonation and enables self-service password reset via a 30-minute one-time link.</li>
        </ul>
      </div></section>

      <section class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-question-circle" aria-hidden="true"></i></span> FAQ</h2>
        <ul class="guide-list">
          <li><b>No nodes in the subscription</b>: make sure you added a subscription source and the build succeeded (check Publish Log).</li>
          <li><b>Changes have no effect</b>: you need both steps — “Build &amp; Publish Now”, then update the subscription in your client.</li>
          <li><b>A node times out</b>: run a latency test in your client and switch nodes; auto-select/fallback groups avoid dead nodes automatically.</li>
          <li><b>A website won’t load</b>: add a Personal Rule for it (a specific group or DIRECT), rebuild, update, retry.</li>
          <li><b>Forgot password</b>: click “Forgot Password” on the login page and enter your username or email.</li>
        </ul>
      </div></section>

      <section class="card guide-card"><div class="card-body">
        <h2><span class="g-ico"><i class="bi bi-chat-dots" aria-hidden="true"></i></span> Contact the Admin</h2>
        <p>Having trouble? Contact the site admin:</p>
        <p>Open source on GitHub: <a href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" rel="noopener">lotus8777/multi-sub-group-manager</a> (stars and issues welcome)</p>
        <img class="guide-qr" src="__PREFIX__/static/tg-qr.png" alt="Telegram QR code" onerror="this.remove()">
        <div class="d-flex flex-wrap gap-2 mt-3">
          <a class="btn btn-outline-primary" href="https://t.me/KIRBYOFPOPSTAR" target="_blank" rel="noopener" title="Telegram" aria-label="Telegram"><i class="bi bi-telegram" aria-hidden="true"></i> Telegram</a>
          <a class="btn btn-outline-secondary" href="https://x.com/capybalago" target="_blank" rel="noopener" title="X" aria-label="X"><i class="bi bi-twitter-x" aria-hidden="true"></i> X</a>
          <a class="btn btn-outline-secondary" href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" rel="noopener" title="GitHub" aria-label="GitHub"><i class="bi bi-github" aria-hidden="true"></i> GitHub</a>
        </div>
      </div></section>
    </div>
  </main>
</div>

<script>
function themeEffective(m){if(m==='auto'){var h=new Date().getHours();return(h>=6&&h<18)?'light':'dark';}return m;}
function applyThemeMode(snap){
  var root=document.documentElement;
  if(snap)root.classList.add('theme-switching');
  var m='auto';try{m=localStorage.getItem('panelTheme')||'auto';}catch(e){}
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
  try{localStorage.setItem('panelTheme',ms[(ms.indexOf(c)+1)%3]);}catch(e){}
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
  document.title = 'User Guide · Multi-Subscription Group Routing System';
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.querySelectorAll('.lang-zh').forEach(el=>el.style.display='none');
  document.querySelectorAll('.lang-en').forEach(el=>el.style.display='');
})();
</script>
</body></html>"""
)


# ---------------------------------------------------------------------------
# Main Console App (Sidebar + Sticky Topbar + All Operational Views)
# ---------------------------------------------------------------------------

APP_CSS = SHARED_BASE_CSS + r"""
.url-cell{max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.app-shell{display:flex;min-height:100vh}
.app-sidebar{
  width:252px;flex:0 0 252px;
  background:var(--bg-sidebar);
  border-right:1px solid var(--border-subtle);
  display:flex;flex-direction:column;
  position:sticky;top:0;height:100vh;overflow-y:auto;z-index:1035;
}
.sidebar-brand{
  display:flex;align-items:center;gap:.65rem;
  padding:1rem 1rem .9rem;
  border-bottom:1px solid var(--border-subtle);
  text-decoration:none;color:var(--text-primary);
}
.sidebar-brand-mark{
  width:34px;height:34px;border-radius:10px;flex:0 0 auto;
  background:linear-gradient(135deg,var(--console-accent),var(--console-accent-hover));
  color:#fff;display:inline-flex;align-items:center;justify-content:center;
  font-size:1rem;overflow:hidden;box-shadow:0 4px 12px rgba(37,99,235,.28);
}
.sidebar-brand-title{font-weight:700;font-size:.93rem;line-height:1.2}
.sidebar-brand-sub{font-size:.72rem;color:var(--text-muted);margin-top:2px}
.sidebar-nav{padding:.75rem .7rem;flex:1;display:flex;flex-direction:column;gap:.2rem}
.nav-section-label{
  font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;
  color:var(--text-muted);padding:.65rem .65rem .25rem;
}
.nav-section-label:first-child{padding-top:.15rem}
.side-link{
  display:flex;align-items:center;gap:.6rem;
  padding:.52rem .72rem;border-radius:10px;
  color:var(--text-secondary);text-decoration:none;
  font-size:.89rem;font-weight:500;
  border:1px solid transparent;
  transition:background var(--transition-fast),color var(--transition-fast),border-color var(--transition-fast);
}
.side-link i{font-size:1rem;width:18px;text-align:center;flex:0 0 auto}
.side-link:hover{background:var(--console-accent-soft);color:var(--console-accent)}
.side-link.active{
  background:var(--console-accent-soft);
  color:var(--console-accent);
  border-color:var(--console-accent-border);
  font-weight:600;
}
.sidebar-footer{
  padding:.75rem .85rem;
  border-top:1px solid var(--border-subtle);
  display:flex;flex-direction:column;gap:.55rem;
}
.sidebar-social{display:flex;align-items:center;gap:.45rem}
.sidebar-social .circle-btn{width:32px;height:32px;border-radius:8px;font-size:.84rem}

.app-workspace{flex:1;min-width:0;display:flex;flex-direction:column}
.app-topbar{
  height:60px;position:sticky;top:0;z-index:1030;
  display:flex;align-items:center;justify-content:space-between;gap:.75rem;
  padding:0 1.25rem;
  background:rgba(241,245,249,.86);
  backdrop-filter:blur(12px);
  border-bottom:1px solid var(--border-subtle);
}
html[data-bs-theme=dark] .app-topbar{background:rgba(9,14,26,.86)}
.topbar-left{display:flex;align-items:center;gap:.75rem;min-width:0}
.topbar-page-title{
  font-size:1.02rem;font-weight:700;color:var(--text-primary);
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin:0;
}
.header-actions{display:flex;align-items:center;gap:.5rem;flex-shrink:0}
.user-btn{background:var(--console-accent-soft);color:var(--console-accent);border-color:var(--console-accent-border)}

.panel-main{padding:1.15rem 1.35rem 2.75rem;max-width:1380px;width:100%;margin:0 auto}
@media (max-width:991.98px){
  .app-sidebar.desktop-only{display:none}
  .panel-main{padding:.9rem .85rem 2.25rem}
  .app-topbar{padding:0 .85rem}
}
.offcanvas.app-drawer{width:264px;background:var(--bg-sidebar);border-right:1px solid var(--border-subtle)}

/* Pipeline Stepper */
.pipeline-bar{
  display:flex;align-items:center;flex-wrap:wrap;gap:.45rem;
  padding:.6rem .9rem;
  background:var(--bg-surface);
  border:1px solid var(--border-subtle);
  border-radius:var(--radius-md);
  box-shadow:var(--shadow-sm);
}
.pipeline-label{font-size:.76rem;color:var(--text-muted);font-weight:700;text-transform:uppercase;letter-spacing:.04em;margin-right:.25rem}
.pipeline-step{
  display:inline-flex;align-items:center;gap:.4rem;
  padding:.3rem .68rem;border-radius:8px;
  border:1px solid var(--border-subtle);
  background:var(--bg-surface-subtle);
  color:var(--text-primary);text-decoration:none;font-size:.82rem;font-weight:500;
  transition:border-color var(--transition-fast),color var(--transition-fast),background var(--transition-fast);
}
.pipeline-step:hover{border-color:var(--console-accent-border);color:var(--console-accent)}
.pipeline-step.active{
  background:var(--console-accent-soft);border-color:var(--console-accent);
  color:var(--console-accent);font-weight:600;
}
.pipeline-arrow{color:var(--text-muted);font-size:.75rem}

.kpi-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:.8rem}
@media (max-width:1199.98px){.kpi-grid{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media (max-width:575.98px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}

.anomaly-banner{
  background:var(--console-err-soft);
  border:1px solid var(--console-err-border);
  border-left:4px solid var(--console-err);
  border-radius:var(--radius-md);
  padding:.9rem 1rem;
}
.anomaly-item{
  display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.65rem;
  padding:.6rem .8rem;border-radius:10px;
  background:var(--bg-surface);border:1px solid var(--console-err-border);
}
.anomaly-item + .anomaly-item{margin-top:.5rem}

.build-progress-banner{
  display:none;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.75rem;
  background:var(--console-accent-soft);
  border:1px solid var(--console-accent-border);
  border-left:4px solid var(--console-accent);
  border-radius:var(--radius-md);
  padding:.85rem 1rem;
}
.build-progress-banner.active{display:flex}

.bulk-bar{
  display:none;align-items:center;flex-wrap:wrap;gap:.5rem;
  padding:.65rem .9rem;margin-bottom:.8rem;
  border-radius:10px;
  background:var(--console-accent-soft);
  border:1px solid var(--console-accent-border);
}
.bulk-bar.active{display:flex}

/* Subscription Link Cards */
.sub-card{
  display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:1rem;
  background:var(--bg-surface-subtle);
  border:1px solid var(--border-subtle);
  border-radius:var(--radius-md);
  padding:.95rem 1.05rem;
  transition:border-color var(--transition-fast),box-shadow var(--transition-fast);
}
.sub-card:hover{border-color:var(--console-accent-border);box-shadow:var(--shadow-sm)}
.sub-card + .sub-card{margin-top:.65rem}
.sub-url-box{
  display:block;
  font-family:var(--font-mono);font-size:.79rem;
  background:var(--bg-surface);
  border:1px solid var(--border-subtle);
  border-radius:8px;
  padding:.42rem .65rem;
  color:var(--text-secondary);
  word-break:break-all;
}
.sub-qr-btn{
  background:#fff;border:1px solid var(--border-strong);border-radius:12px;
  padding:5px;cursor:pointer;flex:0 0 auto;line-height:0;
  transition:border-color var(--transition-fast),box-shadow var(--transition-fast);
}
.sub-qr-btn:hover{border-color:var(--console-accent);box-shadow:0 4px 12px rgba(37,99,235,.22)}
.sub-qr-btn img{width:84px;height:84px;display:block;image-rendering:pixelated;border-radius:7px}
.qr-modal-img{
  display:block;width:240px;max-width:100%;height:auto;image-rendering:pixelated;
  background:#fff;padding:8px;border-radius:14px;border:1px solid var(--border-strong);margin:0 auto;
}

/* Recommended Clients */
.platform-tile{
  width:100%;border:1px solid var(--border-subtle);
  background:var(--bg-surface-subtle);
  border-radius:12px;padding:.85rem .5rem;text-align:center;color:var(--text-primary);
  transition:border-color var(--transition-fast),background var(--transition-fast),transform var(--transition-fast);
}
.platform-tile:hover{border-color:var(--console-accent-border);background:var(--console-accent-soft)}
.platform-tile.active{
  border-color:var(--console-accent);
  background:var(--console-accent-soft);
  box-shadow:inset 0 0 0 1px var(--console-accent-border);
}
.client-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(138px,1fr));gap:.6rem}
.client-tile{
  display:flex;flex-direction:column;align-items:center;justify-content:center;gap:.45rem;
  border:1px solid var(--border-subtle);
  background:var(--bg-surface-subtle);
  border-radius:12px;padding:.8rem .6rem;
  text-decoration:none;color:var(--text-primary);text-align:center;
  transition:border-color var(--transition-fast),background var(--transition-fast),transform var(--transition-fast);
}
.client-tile:hover{
  border-color:var(--console-accent-border);
  background:var(--bg-surface);
  transform:translateY(-1px);
  color:var(--console-accent);
}

/* Batch Add Panel */
.batch-panel{
  background:var(--bg-surface-subtle);
  border:1px dashed var(--border-strong);
  border-radius:var(--radius-md);
  padding:1rem;
}

.pg-summary{display:inline-flex;flex-wrap:wrap;align-items:center;gap:.25rem}
.tab-panel{display:none}
.tab-panel.active{display:block}
.sub-panel{display:none}
.sub-panel.active{display:block}
"""

_SIDEBAR_NAV_ITEMS = """
<div class="nav-section-label">总览与发布</div>
<a class="side-link" data-tab="subs" href="__PREFIX__/subs"><i class="bi bi-speedometer2" aria-hidden="true"></i><span>运营总览</span></a>
<a class="side-link" data-tab="log" href="__PREFIX__/log"><i class="bi bi-clock-history" aria-hidden="true"></i><span>发布记录</span></a>

<div class="nav-section-label">资源接入</div>
<a class="side-link" data-tab="sources" href="__PREFIX__/sources"><i class="bi bi-cloud-arrow-down" aria-hidden="true"></i><span>机场来源</span></a>
<a class="side-link" data-tab="upnodes" href="__PREFIX__/upnodes"><i class="bi bi-hdd-stack" aria-hidden="true"></i><span>机场节点</span></a>
<a class="side-link" data-tab="nodes" href="__PREFIX__/nodes"><i class="bi bi-puzzle" aria-hidden="true"></i><span>个人节点</span></a>

<div class="nav-section-label">分流编排</div>
<a class="side-link" data-tab="groups" href="__PREFIX__/groups"><i class="bi bi-diagram-3" aria-hidden="true"></i><span>策略组管理</span></a>
<a class="side-link" data-tab="rules-builtin" href="__PREFIX__/rules-builtin"><i class="bi bi-list-check" aria-hidden="true"></i><span>内置分流规则</span></a>
<a class="side-link" data-tab="rules-personal" href="__PREFIX__/rules-personal"><i class="bi bi-pencil-square" aria-hidden="true"></i><span>个人分流规则</span></a>

<div class="nav-section-label" data-admin-only="1">系统管理</div>
<a class="side-link" data-tab="users" data-admin-only="1" href="__PREFIX__/users"><i class="bi bi-person-gear" aria-hidden="true"></i><span>账号管理</span></a>
<a class="side-link" data-tab="regcodes" data-admin-only="1" data-sso-hide="1" href="__PREFIX__/regcodes"><i class="bi bi-key" aria-hidden="true"></i><span>注册码管理</span></a>
<a class="side-link" data-tab="settings" data-admin-only="1" href="__PREFIX__/settings"><i class="bi bi-gear" aria-hidden="true"></i><span>设置</span></a>
"""

_SIDEBAR_FOOTER = """
<div class="sidebar-footer">
  <a class="side-link" href="__PREFIX__/guide" target="_blank" rel="noopener"><i class="bi bi-book" aria-hidden="true"></i><span>使用说明</span></a>
  <div class="sidebar-social">
    <a class="circle-btn" href="https://t.me/KIRBYOFPOPSTAR" target="_blank" rel="noopener" title="Telegram" aria-label="Telegram"><i class="bi bi-telegram" aria-hidden="true"></i></a>
    <a class="circle-btn" href="https://x.com/capybalago" target="_blank" rel="noopener" title="X" aria-label="X"><i class="bi bi-twitter-x" aria-hidden="true"></i></a>
    <a class="circle-btn" href="https://github.com/lotus8777/multi-sub-group-manager" target="_blank" rel="noopener" title="GitHub" aria-label="GitHub"><i class="bi bi-github" aria-hidden="true"></i></a>
  </div>
</div>
"""

APP_HTML = (
    r"""<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TAB_TITLE__ · 多订阅分组分流系统</title>
<link rel="icon" href="__PREFIX__/static/kitty-icon.png">
"""
    + THEME_PREINIT_JS
    + "\n"
    + BOOTSTRAP_CSS_TAGS
    + "\n<style>\n"
    + APP_CSS
    + "\n</style></head><body>\n"
    + r"""<div class="app-shell">
  <aside class="app-sidebar desktop-only" aria-label="主导航">
    <a class="sidebar-brand" href="__PREFIX__/subs">
      <span class="sidebar-brand-mark"><img src="__PREFIX__/static/kitty-icon.png" alt="Logo" style="width:100%;height:100%;object-fit:cover" onerror="this.outerHTML='<i class=&quot;bi bi-diagram-3-fill&quot; aria-hidden=&quot;true&quot;></i>'"></span>
      <div>
        <div class="sidebar-brand-title">多订阅分组分流系统</div>
        <div class="sidebar-brand-sub">订阅融合与策略控制台</div>
      </div>
    </a>
    <nav class="sidebar-nav">"""
    + _SIDEBAR_NAV_ITEMS
    + r"""</nav>"""
    + _SIDEBAR_FOOTER
    + r"""  </aside>

  <div class="offcanvas offcanvas-start app-drawer" tabindex="-1" id="mobileNavDrawer" aria-labelledby="mobileNavLabel">
    <div class="offcanvas-header border-bottom" style="border-color:var(--border-subtle)!important">
      <div class="d-flex align-items-center gap-2" id="mobileNavLabel">
        <span class="sidebar-brand-mark"><i class="bi bi-diagram-3-fill" aria-hidden="true"></i></span>
        <span class="fw-bold small">多订阅分组分流系统</span>
      </div>
      <button type="button" class="btn-close" data-bs-dismiss="offcanvas" aria-label="Close"></button>
    </div>
    <div class="offcanvas-body p-0 d-flex flex-column">
      <nav class="sidebar-nav">"""
    + _SIDEBAR_NAV_ITEMS
    + r"""</nav>"""
    + _SIDEBAR_FOOTER
    + r"""    </div>
  </div>

  <div class="app-workspace">
    <header class="app-topbar">
      <div class="topbar-left">
        <button type="button" class="circle-btn d-lg-none" data-bs-toggle="offcanvas" data-bs-target="#mobileNavDrawer" aria-controls="mobileNavDrawer" aria-label="打开导航菜单">
          <i class="bi bi-list" aria-hidden="true"></i>
        </button>
        <h1 class="topbar-page-title" id="topbarTabTitle">__TAB_TITLE__</h1>
      </div>
      <div class="header-actions">
        <button type="button" class="circle-btn" onclick="toggleLang()" title="Language / 语言" aria-label="Language / 语言"><span id="langBtnLabel">EN</span></button>
        <button type="button" class="circle-btn" onclick="cycleTheme()" title="主题：自动 / 浅色 / 深色（点击切换）" aria-label="主题：自动 / 浅色 / 深色（点击切换）"><span id="themeCycleIcon">A</span></button>
        <div class="dropdown">
          <button type="button" class="circle-btn user-btn" data-bs-toggle="dropdown" aria-expanded="false" title="用户菜单" aria-label="用户菜单"><i class="bi bi-person" aria-hidden="true"></i></button>
          <ul class="dropdown-menu dropdown-menu-end">
            <li><span class="dropdown-item-text fw-bold"><i class="bi bi-person-circle me-1" aria-hidden="true"></i><span id="menuUsername"></span></span></li>
            <li><hr class="dropdown-divider"></li>
            <li id="menuAdminUsers"><a class="dropdown-item" href="__PREFIX__/users"><i class="bi bi-person-gear me-1" aria-hidden="true"></i> 账号管理</a></li>
            <li id="menuAdminRegCodes"><a class="dropdown-item" href="__PREFIX__/regcodes"><i class="bi bi-key me-1" aria-hidden="true"></i> 注册码管理</a></li>
            <li id="menuAdminSettings"><a class="dropdown-item" href="__PREFIX__/settings"><i class="bi bi-gear me-1" aria-hidden="true"></i> 设置</a></li>
            <li id="menuSsoCenter" style="display:none"><a class="dropdown-item" id="menuSsoCenterLink" href="#"><i class="bi bi-shield-lock me-1" aria-hidden="true"></i> 统一账号中心</a></li>
            <li id="menuAccount"><a class="dropdown-item" href="__PREFIX__/account"><i class="bi bi-person-vcard me-1" aria-hidden="true"></i> 账户信息</a></li>
            <li id="menuChangePw"><button type="button" class="dropdown-item" onclick="openChangePwModal()"><i class="bi bi-lock me-1" aria-hidden="true"></i> 修改密码</button></li>
            <li id="menuBindEmail"><button type="button" class="dropdown-item" onclick="openEmailModal()"><i class="bi bi-envelope me-1" aria-hidden="true"></i> 绑定邮箱</button></li>
            <li><hr class="dropdown-divider"></li>
            <li><form method="POST" action="__PREFIX__/logout" class="m-0"><button type="submit" class="dropdown-item"><i class="bi bi-box-arrow-right me-1" aria-hidden="true"></i> 退出登录</button></form></li>
          </ul>
        </div>
      </div>
    </header>

<main class="panel-main">
  <div id="pipelineBar" class="pipeline-bar mb-3"></div>
  <div id="buildProgressBanner" class="build-progress-banner mb-3" role="status" aria-live="polite">
    <div class="d-flex align-items-center gap-2">
      <span class="spinner-border spinner-border-sm text-primary flex-shrink-0" role="status" aria-hidden="true"></span>
      <div>
        <div class="fw-semibold" id="buildProgressTitle">正在构建并发布订阅，请稍候…</div>
        <div class="small text-secondary" id="buildProgressDesc">正在拉取上游订阅源并生成最新配置，完成后将自动刷新构建记录。</div>
      </div>
    </div>
    <div class="d-flex align-items-center gap-2">
      <span class="badge badge-accent" id="buildProgressElapsed">已用时 0 秒</span>
      <a class="btn btn-sm btn-outline-primary" id="buildProgressLogLink" href="__PREFIX__/log" style="display:none"><i class="bi bi-clock-history" aria-hidden="true"></i> 查看发布记录</a>
    </div>
  </div>

  <div class="tab-panel" id="tab-sources">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">机场来源</h2>
        <div class="impact-note"><i class="bi bi-diagram-2" aria-hidden="true"></i><span>拉取并合并上游订阅源，直接影响「节点资源」与后续策略组分配（需发布生效）</span></div>
      </div>
      <button type="button" class="btn btn-primary" onclick="openAddSourceModal()"><i class="bi bi-plus-lg" aria-hidden="true"></i> 添加订阅</button>
    </div>
    <div class="batch-panel mb-3">
      <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
        <div class="small fw-semibold"><i class="bi bi-list-ul me-1" aria-hidden="true"></i>批量添加订阅 <span class="text-secondary fw-normal">支持逗号、分号、冒号、空格或换行分隔多个链接，自动识别并默认加入全部策略组</span></div>
        <span id="batchSrcCount" class="badge badge-muted">已识别 0 个链接</span>
      </div>
      <label for="batchSrcInput" class="visually-hidden">批量添加订阅链接</label>
      <textarea id="batchSrcInput" class="form-control form-control-sm font-monospace" rows="3" placeholder="一次粘贴多个机场订阅链接，支持逗号、分号、冒号、空格或换行分隔（可选「名称: 链接」格式）" oninput="updateBatchSrcPreview()"></textarea>
      <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mt-2">
        <div id="batchSrcPreview" class="small text-secondary"></div>
        <div class="d-flex gap-2">
          <button type="button" class="btn btn-sm btn-outline-secondary" onclick="clearBatchSrcInput()">清空</button>
          <button type="button" class="btn btn-sm btn-primary" id="btnBatchAddSrc" onclick="batchAddSources()"><i class="bi bi-plus-circle" aria-hidden="true"></i> 批量添加</button>
        </div>
      </div>
    </div>
    <div id="srcAnomalyZone" class="mb-3" style="display:none"></div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr>
        <th onclick="sortBy('src','status')" style="cursor:pointer">状态 <span data-sort-arrow="src:status"></span></th>
        <th onclick="sortBy('src','name')" style="cursor:pointer">名称 <span data-sort-arrow="src:name"></span></th>
        <th onclick="sortBy('src','count')" style="cursor:pointer">节点数 <span data-sort-arrow="src:count"></span></th>
        <th onclick="sortBy('src','countries')" style="cursor:pointer">覆盖国家 <span data-sort-arrow="src:countries"></span></th>
        <th onclick="sortBy('src','last_ok')" style="cursor:pointer">最后成功时间 <span data-sort-arrow="src:last_ok"></span></th>
        <th onclick="sortBy('src','delta')" style="cursor:pointer">变化数 <span data-sort-arrow="src:delta"></span></th>
        <th onclick="sortBy('src','groups')" style="cursor:pointer">策略组 <span data-sort-arrow="src:groups"></span></th>
        <th>操作</th></tr></thead>
      <tbody id="srcBody"></tbody>
    </table></div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-nodes">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">个人节点 <small class="text-secondary fw-normal">粘贴分享链接，自动转为 Clash 节点并随订阅发布</small></h2>
        <div class="impact-note"><i class="bi bi-diagram-2" aria-hidden="true"></i><span>影响链路：个人节点 → 策略组 → 订阅发布</span></div>
      </div>
      <button type="button" class="btn btn-primary" onclick="openAddNodeModal()"><i class="bi bi-plus-lg" aria-hidden="true"></i> 添加个人节点</button>
    </div>
    <div id="nodeBulkBar" class="bulk-bar">
      <span class="fw-semibold small" id="nodeBulkCount">已选 0 个</span>
      <button type="button" class="btn btn-sm btn-outline-success" onclick="batchPersonalAction('enable')"><i class="bi bi-check-circle" aria-hidden="true"></i> 批量启用</button>
      <button type="button" class="btn btn-sm btn-outline-warning" onclick="batchPersonalAction('disable')"><i class="bi bi-pause-circle" aria-hidden="true"></i> 批量停用</button>
      <button type="button" class="btn btn-sm btn-primary" onclick="openBatchPersonalGroupModal()"><i class="bi bi-diagram-3" aria-hidden="true"></i> 批量分组</button>
      <button type="button" class="btn btn-sm btn-outline-secondary ms-auto" onclick="clearNodeSelection()">清空选择</button>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr>
        <th style="width:36px"><input class="form-check-input" type="checkbox" id="nodeCheckAll" onchange="toggleSelectAllNodes(this.checked)" title="全选" aria-label="全选"></th>
        <th onclick="sortBy('node','enabled')" style="cursor:pointer">状态 <span data-sort-arrow="node:enabled"></span></th>
        <th onclick="sortBy('node','name')" style="cursor:pointer">名称 <span data-sort-arrow="node:name"></span></th>
        <th onclick="sortBy('node','groups')" style="cursor:pointer">策略组 <span data-sort-arrow="node:groups"></span></th>
        <th>操作</th></tr></thead>
      <tbody id="nodeBody"></tbody>
    </table></div>
    <pre id="nodePreview" class="logbox mt-3" style="display:none"></pre>
    <div class="small text-secondary mt-2">个人节点随全量订阅发布；策略组决定节点加入 Clash 配置里的哪些策略组。默认全部加入。添加后点“立即构建并发布订阅”生效。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-upnodes">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">机场节点 <small class="text-secondary fw-normal">搜索、停用、批量分配策略组；改完需发布生效</small></h2>
        <div class="impact-note"><i class="bi bi-diagram-2" aria-hidden="true"></i><span>来自「机场来源」快照，支持多选批量启用/停用/分配策略组，变更将在下次构建发布后写入订阅</span></div>
      </div>
      <button type="button" class="btn btn-outline-secondary" onclick="loadUpnodes()"><i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 刷新列表</button>
    </div>
    <div class="d-flex flex-wrap gap-2 mb-2">
      <select id="upSource" class="form-select" style="width:auto" aria-label="按来源筛选" onchange="applyUpFilter()">
        <option value="all">全部来源</option>
      </select>
      <select id="upCountry" class="form-select" style="width:auto" aria-label="按国家筛选" onchange="applyUpFilter()">
        <option value="all">全部国家</option>
      </select>
      <input id="upFilter" class="form-control" aria-label="搜索节点" placeholder="搜索：名称 / 服务器 / 协议 / 来源，例如 日本、洛杉矶、vless" style="flex:1;min-width:240px" oninput="applyUpFilter()">
      <select id="upStatus" class="form-select" style="width:auto" aria-label="按状态筛选" onchange="applyUpFilter()">
        <option value="all">全部节点</option>
        <option value="enabled">仅已启用</option>
        <option value="disabled">仅已停用</option>
        <option value="modified">仅已修改</option>
      </select>
    </div>
    <div id="upStats" class="small text-secondary mb-2"></div>
    <div id="upBulkBar" class="bulk-bar">
      <span class="fw-semibold small" id="upBulkCount">已选 0 个</span>
      <button type="button" class="btn btn-sm btn-outline-primary" onclick="selectAllFilteredUp()"><i class="bi bi-check2-square" aria-hidden="true"></i> 全选当前筛选</button>
      <button type="button" class="btn btn-sm btn-outline-success" onclick="batchUpAction('enable')"><i class="bi bi-check-circle" aria-hidden="true"></i> 批量启用</button>
      <button type="button" class="btn btn-sm btn-outline-warning" onclick="batchUpAction('disable')"><i class="bi bi-pause-circle" aria-hidden="true"></i> 批量停用</button>
      <button type="button" class="btn btn-sm btn-primary" onclick="openBatchUpGroupModal()"><i class="bi bi-diagram-3" aria-hidden="true"></i> 批量分组</button>
      <button type="button" class="btn btn-sm btn-outline-secondary" onclick="batchUpAction('reset')"><i class="bi bi-arrow-counterclockwise" aria-hidden="true"></i> 恢复默认</button>
      <button type="button" class="btn btn-sm btn-outline-secondary ms-auto" onclick="clearUpSelection()">清空选择</button>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr>
        <th style="width:36px"><input class="form-check-input" type="checkbox" id="upCheckAll" onchange="toggleSelectAllVisibleUp(this.checked)" title="全选当前筛选" aria-label="全选当前筛选"></th>
        <th onclick="sortBy('up','enabled','renderUpnodes')" style="cursor:pointer">状态 <span data-sort-arrow="up:enabled"></span></th>
        <th onclick="sortBy('up','name','renderUpnodes')" style="cursor:pointer">名称 <span data-sort-arrow="up:name"></span></th>
        <th onclick="sortBy('up','type','renderUpnodes')" style="cursor:pointer">协议 <span data-sort-arrow="up:type"></span></th>
        <th onclick="sortBy('up','region','renderUpnodes')" style="cursor:pointer">地区 <span data-sort-arrow="up:region"></span></th>
        <th onclick="sortBy('up','groups','renderUpnodes')" style="cursor:pointer">策略组 <span data-sort-arrow="up:groups"></span></th>
        <th>操作</th></tr></thead>
      <tbody id="upBody"></tbody>
    </table></div>
    <div id="upEmpty" class="small text-secondary py-3 text-center" style="display:none">没有匹配的节点，换个关键字试试。</div>
    <div class="small text-secondary mt-2">节点状态与策略组修改保存在覆盖规则中，点击「立即构建并发布订阅」后写入最终订阅。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-groups">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">策略组管理 <small class="text-secondary fw-normal">全部分组可编辑；公共组新用户注册时自动获得一份，私有组只有自己可见；改完需点“立即构建并发布订阅”生效</small></h2>
        <div class="impact-note"><i class="bi bi-diagram-2" aria-hidden="true"></i><span>策略组聚合「节点资源」并被「分流规则」引用，调整后需在运营总览或发布记录页重新发布</span></div>
      </div>
      <div class="d-flex gap-2">
        <button type="button" class="btn btn-outline-secondary" onclick="loadGroups()"><i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 刷新</button>
        <button type="button" class="btn btn-primary" onclick="openAddGroupModal()"><i class="bi bi-plus-lg" aria-hidden="true"></i> 新建分组</button>
      </div>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr>
        <th onclick="sortBy('group','idx','renderGroups')" style="cursor:pointer">序号 <span data-sort-arrow="group:idx"></span></th>
        <th onclick="sortBy('group','name','renderGroups')" style="cursor:pointer">组名 <span data-sort-arrow="group:name"></span></th>
        <th onclick="sortBy('group','type','renderGroups')" style="cursor:pointer">类型 <span data-sort-arrow="group:type"></span></th>
        <th onclick="sortBy('group','visibility','renderGroups')" style="cursor:pointer">属性 <span data-sort-arrow="group:visibility"></span></th>
        <th onclick="sortBy('group','sortorder','renderGroups')" style="cursor:pointer">排序 <span data-sort-arrow="group:sortorder"></span></th>
        <th>操作</th></tr></thead>
      <tbody id="groupBody"></tbody>
    </table></div>
    <div class="small text-secondary mt-2">节点加入哪个组由订阅源/节点的「策略组」勾选决定（缺省 = 全部公共组）。公共组是模板：新用户注册时复制一份，之后各自修改互不影响；私有组只在创建人名下。分组也可作为分流规则的目标。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-rules-builtin">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 mb-1">内置分流规则 <small class="text-secondary fw-normal">修改内置规则目标；同时生效于 Clash 与 Shadowrocket</small></h2>
      <div class="impact-note mb-3"><i class="bi bi-diagram-2" aria-hidden="true"></i><span>影响链路：内置规则目标 → 策略组 → 订阅发布（改目标后需重新构建并发布生效）</span></div>
      <div class="d-flex flex-wrap gap-2 mb-3 align-items-center">
        <input id="builtinFilter" class="form-control" aria-label="筛选内置规则" placeholder="筛选：服务 / 匹配内容 / 目标，例如 Apple、YouTube、DIRECT" style="flex:1;min-width:240px" oninput="applyBuiltinFilter()">
        <button type="button" class="btn btn-outline-primary" id="btnRefreshRules" onclick="refreshRules()"><i class="bi bi-cloud-arrow-down" aria-hidden="true"></i> 更新规则</button>
        <button type="button" class="btn btn-outline-secondary" onclick="resetAllOverrides()"><i class="bi bi-arrow-counterclockwise" aria-hidden="true"></i> 全部恢复默认</button>
      </div>
      <div class="table-responsive"><table class="table table-hover align-middle">
        <thead><tr>
          <th onclick="sortBuiltin('idx')" style="cursor:pointer"># <span id="sortArrow-idx"></span></th>
          <th onclick="sortBuiltin('label')" style="cursor:pointer">服务 <span id="sortArrow-label"></span></th>
          <th onclick="sortBuiltin('match')" style="cursor:pointer">匹配 <span id="sortArrow-match"></span></th>
          <th onclick="sortBuiltin('default')" style="cursor:pointer">默认分组 <span id="sortArrow-default"></span></th>
          <th onclick="sortBuiltin('effective')" style="cursor:pointer">当前分组 <span id="sortArrow-effective"></span></th>
          <th>操作</th></tr></thead>
        <tbody id="builtinBody"></tbody>
      </table></div>
      <div id="builtinEmpty" class="small text-secondary py-3 text-center" style="display:none">没有匹配的内置规则，换个关键字试试。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-rules-personal">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">个人分流规则 <small class="text-secondary fw-normal">高优先级；同时生效于 Clash 与 Shadowrocket</small></h2>
        <div class="impact-note"><i class="bi bi-diagram-2" aria-hidden="true"></i><span>影响链路：个人规则（优先匹配）→ 策略组 → 订阅发布</span></div>
      </div>
      <button type="button" class="btn btn-primary" onclick="openAddRuleModal()"><i class="bi bi-plus-lg" aria-hidden="true"></i> 添加规则</button>
    </div>
    <div class="d-flex flex-wrap gap-2 mb-3">
      <input id="ruleFilter" class="form-control" aria-label="筛选个人规则" placeholder="筛选：类型 / 匹配内容 / 目标 / 备注，例如 apple、DOMAIN" style="flex:1;min-width:240px" oninput="applyPersonalFilter()">
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr>
        <th onclick="sortBy('rule','enabled')" style="cursor:pointer">状态 <span data-sort-arrow="rule:enabled"></span></th>
        <th onclick="sortBy('rule','type')" style="cursor:pointer">类型 <span data-sort-arrow="rule:type"></span></th>
        <th onclick="sortBy('rule','value')" style="cursor:pointer">匹配内容 <span data-sort-arrow="rule:value"></span></th>
        <th onclick="sortBy('rule','target')" style="cursor:pointer">目标策略 <span data-sort-arrow="rule:target"></span></th>
        <th onclick="sortBy('rule','comment')" style="cursor:pointer">备注 <span data-sort-arrow="rule:comment"></span></th>
        <th>操作</th></tr></thead>
      <tbody id="ruleBody"></tbody>
    </table></div>
    <div id="ruleEmpty" class="small text-secondary py-3 text-center" style="display:none">没有匹配的个人规则，换个关键字试试。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-users">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 mb-3">已注册账号</h2>
    <div class="table-responsive"><table class="table table-hover align-middle mb-0">
      <thead><tr>
        <th onclick="sortBy('users','username')" style="cursor:pointer">用户名 <span data-sort-arrow="users:username"></span></th>
        <th onclick="sortBy('users','created')" style="cursor:pointer">注册时间 <span data-sort-arrow="users:created"></span></th>
        <th onclick="sortBy('users','email')" style="cursor:pointer">邮箱 <span data-sort-arrow="users:email"></span></th>
        <th onclick="sortBy('users','disabled')" style="cursor:pointer">状态 <span data-sort-arrow="users:disabled"></span></th>
        <th style="width:190px">操作</th></tr></thead>
      <tbody id="usersBody"></tbody>
    </table></div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-regcodes">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">注册码</h2>
        <div class="small text-secondary">注册必须凭有效注册码；没有可用注册码时注册页不提供表单</div>
      </div>
      <div class="d-flex gap-2">
        <button type="button" class="btn btn-outline-secondary" onclick="loadRegCodes()"><i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 刷新</button>
        <button type="button" class="btn btn-primary" onclick="openAddRegCodeModal()"><i class="bi bi-plus-lg" aria-hidden="true"></i> 新增注册码</button>
      </div>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle mb-0">
      <thead><tr>
        <th>注册码</th><th>可用次数</th><th>已用</th><th>状态</th><th>备注</th><th>创建时间</th><th style="width:230px">操作</th></tr></thead>
      <tbody id="regCodesBody"></tbody>
    </table></div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-account">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 mb-3">账户信息</h2>
    <div class="row g-3 align-items-center mb-2">
      <div class="col-sm-3 text-secondary">用户名</div>
      <div class="col-sm-9"><strong id="accUsername">—</strong> <span id="accAdminBadge"></span></div>
    </div>
    <div class="row g-3 align-items-center mb-2">
      <div class="col-sm-3 text-secondary">注册时间</div>
      <div class="col-sm-9" id="accCreated">—</div>
    </div>
    <div class="row g-3 align-items-center mb-2">
      <div class="col-sm-3 text-secondary">邮箱</div>
      <div class="col-sm-9 d-flex flex-wrap align-items-center gap-2"><span id="accEmail">—</span> <button type="button" class="btn btn-sm btn-outline-primary" onclick="openEmailModal()"><i class="bi bi-envelope" aria-hidden="true"></i> 修改邮箱</button></div>
    </div>
    <div class="row g-3 align-items-center">
      <div class="col-sm-3 text-secondary">密码</div>
      <div class="col-sm-9"><button type="button" class="btn btn-sm btn-outline-primary" onclick="openChangePwModal()"><i class="bi bi-lock" aria-hidden="true"></i> 修改密码</button></div>
    </div>
  </div></div>
  <div class="card mb-3" style="border-color:var(--console-err-border)"><div class="card-body">
    <h2 class="card-title h5 text-danger mb-2">删除账号</h2>
    <p class="text-secondary mb-3">删除后，你的订阅链接、订阅源、节点、分组、规则和构建记录将被全部删除，无法恢复。</p>
    <div id="accDeleteZone"></div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-settings">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 mb-1">邮件发送设置（SMTP）</h2>
    <p class="text-secondary small mb-3">用于发送邮箱验证和密码重置邮件。Brevo 示例：服务器 <code>smtp-relay.brevo.com</code>，端口 <code>587</code>，加密 STARTTLS，账号为 Brevo 登录邮箱，密码为 Brevo 的 SMTP 密钥。</p>
    <div class="row g-3">
      <div class="col-md-4"><label for="smtpHost" class="form-label">SMTP 服务器</label><input type="text" class="form-control" id="smtpHost" placeholder="smtp-relay.brevo.com"></div>
      <div class="col-md-2"><label for="smtpPort" class="form-label">端口</label><input type="text" class="form-control" id="smtpPort" placeholder="587"></div>
      <div class="col-md-3"><label for="smtpTls" class="form-label">加密方式</label><select class="form-select" id="smtpTls"><option value="starttls">STARTTLS</option><option value="ssl">SSL</option><option value="none">无</option></select></div>
      <div class="col-md-3"><label for="smtpFromName" class="form-label">发件人名称</label><input type="text" class="form-control" id="smtpFromName" placeholder="多订阅分组分流系统"></div>
      <div class="col-md-4"><label for="smtpUser" class="form-label">账号</label><input type="text" class="form-control" id="smtpUser" autocomplete="off"></div>
      <div class="col-md-4"><label for="smtpPass" class="form-label">密码 / 密钥</label><input type="password" class="form-control" id="smtpPass" autocomplete="new-password" placeholder="留空不修改"></div>
      <div class="col-md-4"><label for="smtpFrom" class="form-label">发件人邮箱</label><input type="email" class="form-control" id="smtpFrom" placeholder="you@example.com"></div>
    </div>
    <div class="d-flex gap-2 flex-wrap align-items-center mt-3">
      <button type="button" class="btn btn-primary" onclick="saveSmtp()"><i class="bi bi-save" aria-hidden="true"></i> 保存设置</button>
      <input type="email" class="form-control" id="smtpTestTo" aria-label="测试收件邮箱" placeholder="测试收件邮箱（留空发给自己）" style="max-width:260px">
      <button type="button" class="btn btn-outline-secondary" onclick="testSmtp()"><i class="bi bi-send" aria-hidden="true"></i> 发送测试邮件</button>
    </div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-log">
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">发布记录</h2>
        <div class="impact-note"><i class="bi bi-diagram-2" aria-hidden="true"></i><span>汇总机场来源、节点资源与策略分流规则，生成最终 Clash / V2Ray / Shadowrocket 订阅</span></div>
      </div>
      <button type="button" class="btn btn-primary" id="btnLogRebuild" onclick="rebuild()"><i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 立即构建并发布订阅</button>
    </div>
    <div class="table-responsive"><table class="table table-hover align-middle mb-0">
      <thead><tr><th>序号</th><th>时间</th><th>类型</th><th>摘要</th></tr></thead>
      <tbody id="buildRecordsBody"></tbody>
    </table></div>
    <div id="buildPager" class="d-flex flex-wrap justify-content-between align-items-center gap-2 mt-3"></div>
    <div id="buildRecordsEmpty" class="text-secondary py-3 text-center" style="display:none">（暂无构建记录。点击「立即构建并发布订阅」后，这里会保留你自己的构建日志）</div>
  </div></div>
  <div class="card mb-3" id="logCard"><div class="card-body">
    <div class="d-flex justify-content-between align-items-center mb-2">
      <h2 class="card-title h5 mb-0">构建日志详情</h2>
      <button type="button" class="btn btn-sm btn-outline-secondary" onclick="copyBuildLog()"><i class="bi bi-clipboard" aria-hidden="true"></i> 复制日志</button>
    </div>
    <pre id="buildLog" class="logbox mb-0"></pre>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-subs">
  <div id="anomalyZone" class="mb-3" style="display:none"></div>
  <div id="noSourceAlert" class="alert alert-warning mb-3" role="alert" style="display:none">
    <i class="bi bi-exclamation-triangle me-1" aria-hidden="true"></i> 还没有订阅链接或个人节点，构建出的订阅将没有节点。请至少添加一个订阅链接或个人节点。
    <a class="alert-link" href="__PREFIX__/sources">去添加</a>
  </div>
  <div id="healthKpis" class="kpi-grid mb-3"></div>
  <div class="card mb-3"><div class="card-body">
    <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mb-3">
      <div>
        <h2 class="card-title h5 mb-1">HTTPS 订阅地址（复制、扫码或一键导入）</h2>
        <div class="impact-note" id="overviewSubNote"><i class="bi bi-clock" aria-hidden="true"></i><span>系统每 6 小时自动拉取并发布；变更机场、节点或策略后需手动发布</span></div>
      </div>
      <div class="d-flex flex-wrap gap-2">
      <a class="btn btn-outline-secondary" href="__PREFIX__/guide" target="_blank" rel="noopener"><i class="bi bi-book" aria-hidden="true"></i> 使用说明</a>
      <button type="button" class="btn btn-outline-danger" onclick="resetSubToken()"><i class="bi bi-arrow-repeat" aria-hidden="true"></i> 重置订阅链接</button>
      <button type="button" class="btn btn-primary" id="btnRebuild" onclick="rebuild()"><i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 立即构建并发布订阅</button>
      </div>
    </div>
    <div id="subLinks"></div>
  </div></div>
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 mb-3">推荐客户端</h2>
    <div class="small text-secondary fw-semibold mb-2">系统</div>
    <div class="row g-2" id="clientPlatforms"></div>
    <hr class="my-3" style="border-color:var(--border-subtle)">
    <div class="small text-secondary fw-semibold mb-2" id="clientListTitle">客户端</div>
    <div id="clientList"></div>
  </div></div>
  </div>
</main>
  </div>
</div>

<div class="toast-container position-fixed bottom-0 end-0 p-3">
  <div id="toast" class="toast align-items-center text-bg-success border-0" role="alert" aria-live="assertive" aria-atomic="true">
    <div class="d-flex">
      <div class="toast-body" id="toastBody"></div>
      <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button>
    </div>
  </div>
</div>

<div class="modal fade" id="appModal" tabindex="-1" aria-hidden="true">
  <div class="modal-dialog modal-dialog-scrollable">
    <div class="modal-content">
      <div class="modal-header">
        <h5 class="modal-title" id="modalTitle"></h5>
        <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
      </div>
      <div class="modal-body" id="modalBody"></div>
      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" id="modalCancelBtn" data-bs-dismiss="modal">取消</button>
        <button type="button" class="btn btn-primary" id="modalSaveBtn" onclick="modalSave()">保存</button>
      </div>
    </div>
  </div>
</div>

"""
    + BOOTSTRAP_JS_TAG
    + "\n<script>\n"
    + r"""const P = "__PREFIX__";
const ACTIVE_TAB = "__ACTIVE_TAB__";
const ME = __ME__;
const IS_ADMIN = __IS_ADMIN__;
const SSO_AUTH_URL = __SSO_AUTH_URL__;
const RULE_TYPES = __RULE_TYPES__;
const TARGETS = __TARGETS__;
const SUBS = __SUBS__;
const PGROUPS = __PGROUPS__;
const PUBLIC_PGROUPS = __PUBLIC_PGROUPS__;
const COUNTRY_GROUPS = __COUNTRY_GROUPS__;
let state = {sources: [], rules: [], nodes: [], overrides: [], builtin: [], users: []};
let builtinSort = {key: null, dir: 1};
function sortBuiltin(key){
  if(builtinSort.key === key) builtinSort.dir *= -1;
  else builtinSort = {key, dir: 1};
  render();
  ['idx','label','match','default','effective'].forEach(k=>{
    const el = document.getElementById('sortArrow-' + k);
    if(el) el.textContent = builtinSort.key === k ? (builtinSort.dir > 0 ? '▲' : '▼') : '';
  });
}
const tableSorts = {group: {key:'idx', dir:1}};
function sortRows(rows, table, getters){
  const s = tableSorts[table];
  if(!s || !s.key || !getters[s.key]) return rows;
  const g = getters[s.key];
  return rows.slice().sort((a, b)=>{
    const va = g(a), vb = g(b);
    const c = (typeof va === 'number' && typeof vb === 'number') ? va - vb
      : String(va ?? '').localeCompare(String(vb ?? ''), 'zh', {numeric: true});
    return c * s.dir;
  });
}
function sortBy(table, key, fn){
  const s = tableSorts[table] || {key: null, dir: 1};
  if(s.key === key) s.dir *= -1; else { s.key = key; s.dir = 1; }
  tableSorts[table] = s;
  (fn ? window[fn] : render)();
  document.querySelectorAll(`[data-sort-arrow^="${table}:"]`).forEach(el=>{
    const k = el.dataset.sortArrow.split(':')[1];
    el.textContent = s.key === k ? (s.dir > 0 ? '▲' : '▼') : '';
  });
}

// ---- i18n (zh default; en via text-node dictionary) ----
const I18N_EN = {
'多订阅分组分流系统':'Multi-Subscription Group Routing System',
'订阅融合与策略控制台':'Subscription & Policy Console',
'总览与发布':'Overview & Publish','资源接入':'Sources & Nodes','分流编排':'Groups & Rules','系统管理':'Administration',
'复制日志':'Copy Log','打开导航菜单':'Open navigation menu',
'运营总览':'Overview','机场来源':'Airports','节点资源':'Nodes','策略与规则':'Policies & Rules','发布记录':'Publish Log',
'策略组管理':'Policy Groups','内置分流规则':'Built-in Rules','个人分流规则':'Personal Rules',
'拉取失败':'Fetch Failed','重试':'Retry','查看错误':'View Error','最后成功时间':'Last Success','覆盖国家':'Countries','变化数':'Delta','策略组':'Policy Groups',
'机场数':'Airports','可用节点':'Available Nodes','异常数':'Anomalies','最近发布时间':'Last Published','尚未发布':'Not published yet',
'操作方式':'Action','调整方式':'Mode','覆盖为所选策略组':'Replace with selected groups','追加所选策略组':'Add selected groups','从所选策略组移除':'Remove selected groups','目标策略组':'Target Policy Groups',
'全部健康':'All healthy','需要处理':'Needs attention','待发布变更':'Pending publish','已同步':'Synced','立即发布':'Publish Now',
'全选当前筛选':'Select Filtered','批量启用':'Enable Selected','批量停用':'Disable Selected','批量分组':'Assign Groups','恢复默认':'Reset Default','清空选择':'Clear Selection',
'调度链路':'Pipeline','1. 机场来源':'1. Airports','2. 节点资源':'2. Nodes','3. 策略组':'3. Policy Groups','4. 订阅发布':'4. Publish',
'拉取并合并上游订阅源，直接影响「节点资源」与后续策略组分配（需发布生效）':'Fetch & merge upstream sources; affects Nodes and Policy Groups (requires publish).',
'影响链路：个人节点 → 策略组 → 订阅发布':'Impact: Personal Nodes → Policy Groups → Publish',
'来自「机场来源」快照，支持多选批量启用/停用/分配策略组，变更将在下次构建发布后写入订阅':'From Airport snapshots; supports multi-select enable/disable/group assignment (published on next build).',
'策略组聚合「节点资源」并被「分流规则」引用，调整后需在运营总览或发布记录页重新发布':'Policy groups aggregate Nodes and are referenced by Rules; republish after changes.',
'影响链路：内置规则目标 → 策略组 → 订阅发布（改目标后需重新构建并发布生效）':'Impact: Built-in Rule Target → Policy Groups → Publish (republish to apply).',
'影响链路：个人规则（优先匹配）→ 策略组 → 订阅发布':'Impact: Personal Rules (high priority) → Policy Groups → Publish',
'汇总机场来源、节点资源与策略分流规则，生成最终 Clash / V2Ray / Shadowrocket 订阅':'Aggregates Airports, Nodes and Policy Rules into Clash / V2Ray / Shadowrocket subscriptions.',
'系统每 6 小时自动拉取并发布；变更机场、节点或策略后需手动发布':'Auto-fetches & publishes every 6 hours; manually publish after source/node/policy edits.',
'节点状态与策略组修改保存在覆盖规则中，点击「立即构建并发布订阅」后写入最终订阅。':'Node status and group overrides take effect in subscriptions after Build & Publish Now.',
'主页':'Home','订阅管理':'Subscriptions','节点管理':'Nodes','机场节点':'Airport Nodes','个人节点':'Personal Nodes','分组分流':'Groups & Rules',
'分组管理':'Groups','内置规则':'Built-in Rules','个人规则':'Personal Rules','构建日志':'Build Log',
'构建记录':'Build Records','构建日志详情':'Build Log Detail','手动构建':'Manual','自动构建':'Auto','摘要':'Summary','时间':'Time','无变化':'No changes','今天':'Today','昨天':'Yesterday','包含国家分组（成员后引用全部国家分组）':'Include country groups (reference all country groups after members)','默认分组':'Default Group','当前分组':'Current Group','默认分组（管理员）':'Default Group (Admin)','改默认分组对全部用户生效。':'Changing the default applies to all users.','待构建':'Pending build','自定义':'Custom','内联':'Inline','链接':'Link','内置':'Built-in',
'账号管理':'Accounts','设置':'Settings','序号':'No.','排序':'Order','更新规则':'Update Rules','确认文字不正确':'Confirmation text does not match','请输入「':'Type “','」确认删除':'” to confirm deletion','账户信息':'Account','状态':'Status','正常':'Active','已禁用':'Disabled','禁用':'Disable','启用':'Enable','已启用':'Enabled','删除账号':'Delete Account','删除我的账号':'Delete My Account','修改邮箱':'Change Email','账号已删除':'Account deleted','删除失败':'Delete failed','请输入密码':'Please enter your password','输入密码确认':'Enter password to confirm','管理员账号不能删除。':'The admin account cannot be deleted.','管理员账号不能禁用':'The admin account cannot be disabled','只有管理员可以禁用账号':'Only the admin can disable accounts','账号已被禁用，请联系管理员':'Account disabled. Please contact the admin.','删除后，你的订阅链接、订阅源、节点、分组、规则和构建记录将被全部删除，无法恢复。':'Deleting removes all your subscription links, sources, nodes, groups, rules and build records. This cannot be undone.','此操作无法撤销：你的订阅链接、订阅源、节点、分组、规则和构建记录将被全部删除。':'This cannot be undone: all your subscription links, sources, nodes, groups, rules and build records will be deleted.','联系管理员':'Contact Admin','重置订阅链接':'Reset Subscription Links','订阅链接已重置':'Subscription links reset','重置失败':'Reset failed','确定重置订阅链接？旧链接将立即失效，所有客户端需要重新导入新链接。怀疑链接泄露时使用。':'Reset your subscription links? The old links stop working immediately and every client must import the new ones. Use this if you suspect a leak.','欢迎回来':'Welcome back','上午好':'Good morning','中午好':'Good noon','下午好':'Good afternoon','晚上好':'Good evening','夜深了':'Working late','上一页':'Prev','下一页':'Next','关闭':'Close','正在拉取规则文件并检测全部链接规则集，请稍候…':'Fetching rule files and checking all linked rule sets…','已更新':'Updated','沿用旧快照':'Old snapshot kept','失效':'Broken','面板拉取的规则文件':'Rule files fetched by the panel','链接规则集检测':'Linked rule set check','序号（排序，数字越小越靠前）':'Order (smaller = earlier)','留空自动排到最后':'Leave empty to append at the end','序号（起始号，之后依次递增）':'Order (starting number, then increments)','注册码管理':'Reg Codes','退出登录':'Log Out','修改密码':'Change Password','用户菜单':'User Menu',
'主题：自动 / 浅色 / 深色（点击切换）':'Theme: Auto / Light / Dark (click to switch)',
'纯净专线':'Clean Line','专线自动选择':'Premium Auto','自动选择':'Auto Select','手动选择':'Manual Select','漏网之鱼':'Catch-All','故障转移':'Fallback',
'挖矿专用':'Mining','国家分组':'Country Groups','其他国家自动选择':'Other Countries Auto',
'US自动选择':'US Auto','JP自动选择':'JP Auto','SG自动选择':'SG Auto','TW自动选择':'TW Auto','KR自动选择':'KR Auto',
'HK自动选择':'HK Auto','GB自动选择':'GB Auto','IN自动选择':'IN Auto','DE自动选择':'DE Auto',
'保存':'Save','取消':'Cancel','确定':'OK','确认':'Confirm','删除':'Delete','编辑':'Edit','添加':'Add','新建':'New',
'复制':'Copy','刷新':'Refresh','刷新列表':'Refresh List','拉取':'Fetch','拉取最新':'Fetch Latest','拉取中':'Fetching','查看':'View','查看节点':'View Nodes',
'重置':'Reset','清空':'Clear','全选':'Select All','全部展开':'Expand All','全部收起':'Collapse All',
'全部恢复默认':'Reset All to Default','立即构建并发布订阅':'Build & Publish Now','使用说明':'User Guide','绑定邮箱':'Bind Email','邮箱':'Email','已验证':'Verified','未验证':'Unverified','未绑定':'Not bound','当前邮箱':'Current Email','新邮箱（找回密码用）':'New Email (for password recovery)','保存后会向新邮箱发送验证邮件，点击邮件中的链接完成验证。':'A verification email will be sent to the new address; click the link in it to verify.','请输入邮箱':'Please enter an email','验证邮件已发送，请到邮箱点击链接完成验证':'Verification email sent — click the link in your email to verify.','邮箱已保存':'Email saved','邮箱格式不正确':'Invalid email address','邮箱已被使用':'Email already in use','请求太频繁，请稍后再试':'Too many requests. Please try again later.','邮件发送设置（SMTP）':'Mail (SMTP) Settings','SMTP 服务器':'SMTP Host','端口':'Port','加密方式':'Encryption','发件人名称':'From Name','账号':'Username','密码 / 密钥':'Password / Key','发件人邮箱':'From Email','留空不修改':'Leave blank to keep','已保存（留空不修改）':'Saved (leave blank to keep)','保存设置':'Save Settings','发送测试邮件':'Send Test Email','测试邮件已发送':'Test email sent','发送失败':'Send failed','保存失败':'Save failed','测试收件邮箱（留空发给自己）':'Test recipient (blank = yourself)','收件邮箱格式不正确':'Invalid recipient email','端口必须是数字':'Port must be a number','只有管理员可以修改邮件设置':'Only the admin can change mail settings','验证邮件发送失败：':'Failed to send verification email: ','生成注册码':'Generate Code',
'添加注册码':'Add Code','新增注册码':'Add Code','添加订阅':'Add Subscription','添加个人节点':'Add Personal Node','添加规则':'Add Rule',
'添加个人规则':'Add Personal Rule','编辑个人规则':'Edit Personal Rule','新建分组':'New Group','去添加':'Add One','返回登录':'Back to Login',
'登录':'Log In','注册':'Register','编辑订阅源':'Edit Subscription','添加订阅源':'Add Subscription',
'名称':'Name','订阅名称':'Subscription Name','订阅链接':'Subscription URL','节点链接':'Node Link','协议':'Protocol',
'服务器':'Server','类型':'Type','组名':'Group Name','属性':'Visibility','备注':'Note','备注（可选）':'Note (optional)',
'状态':'Status','操作':'Actions','分组':'Groups','节点数':'Nodes','最后拉取':'Last Fetched','创建时间':'Created',
'注册时间':'Registered','用户名':'Username','用户名或邮箱':'Username or Email','所属用户':'Owner','匹配':'Match','匹配内容':'Match Value',
'目标策略':'Target','当前目标':'Current Target','默认目标':'Default Target','地区':'Region','地区过滤':'Region Filter',
'引用国家组':'Include Country Group','节点信息':'Node Info','加入的策略组':'Policy Groups','系统':'System','客户端':'Clients',
'服务':'Service','节点排序':'Sort Nodes','已用数量':'Used','已用':'Used','可用次数':'Max Uses','允许数量':'Max Uses','注册码':'Reg Code','注册必须凭有效注册码；没有可用注册码时注册页不提供表单':'Registration requires a valid code; when none are open, the register form is hidden.',
'公共':'Public','私有':'Private','公共（新用户注册时自动获得）':'Public (auto-granted to new users)','私有（只有自己）':'Private (only me)',
'启用':'Enable','停用':'Disable','已停用':'Disabled',
'可用':'Available','已用完':'Used Up','失败':'Failed','已修改':'Modified','已改':'Modified',
'不限':'Unlimited','无分组':'No Group','未分组节点':'Ungrouped Nodes','全部来源':'All Sources','全部国家':'All Countries',
'全部节点':'All Nodes','全量':'All','全部国家组':'All Country Groups','其他国家':'Other Countries','不限地区':'Any Region',
'除香港外':'Excl. Hong Kong','亚洲国家组':'Asian Countries','亚洲（JP/SG/TW/KR/HK）':'Asia (JP/SG/TW/KR/HK)','不引用':'None',
'多种':'Multiple','仅已启用':'Enabled Only','仅已停用':'Disabled Only','仅已修改':'Modified Only','原始顺序':'Original Order',
'名称 A→Z':'Name A→Z','名称 Z→A':'Name Z→A','长度短→长':'Length Short→Long','长度长→短':'Length Long→Short',
'select（手动选）':'select (manual)','url-test（自动测速）':'url-test (auto)','fallback（故障转移）':'fallback',
'HTTPS 订阅地址（复制、扫码或一键导入）':'HTTPS Subscription URLs (copy, scan QR or one-click import)','一键导入':'One-Click Import','Clash 一键导入':'Clash One-Click','正在唤起客户端（链接已同步复制，若未弹出请直接粘贴）':'Launching client (URL copied to clipboard as fallback)','桌面端 v2rayN 暂不支持协议唤起，请点击「复制」后粘贴导入':'Desktop v2rayN has no URI scheme — please click Copy and paste manually','扫码导入':'Scan QR','点击放大二维码':'Click to enlarge QR code','通用链接':'Direct URL','Clash 一键导入 (clash://)':'Clash One-Click (clash://)','小火箭扫码 (sub://)':'Shadowrocket (sub://)','小火箭配置 (shadowrocket://)':'Shadowrocket Config (shadowrocket://)','复制当前链接':'Copy Current Link','打开客户端扫一扫即可导入；二维码包含你的订阅凭证，请勿分享给他人。':'Scan with your client to import. This QR code contains your private subscription token — do not share it.','我的 Clash 订阅':'My Clash Subscription',
'我的 V2Ray/Shadowrocket 订阅':'My V2Ray/Shadowrocket Subscription','我的 Shadowrocket 原生规则 (.conf)':'My Shadowrocket Rules (.conf)',
'推荐客户端':'Recommended Clients','构建输出日志':'Build Output Log','已注册账号':'Registered Accounts','订阅源':'Subscription Sources',
'节点与规则管理后台':'Node & Rules Admin','使用 proxy-provider：':'Use proxy-provider: ','启用该订阅源':'Enable this source','启用该规则':'Enable this rule',
'无节点成员':'No members','请至少添加一个订阅链接':'Please add at least one subscription link','请先添加订阅链接或个人节点':'Add a subscription link or a personal node first','还没有订阅链接或个人节点，构建出的订阅将没有节点。请至少添加一个订阅链接或个人节点。':'No subscription links or personal nodes yet — the built subscription would have no nodes. Please add at least one.','（北京时间）':'(Beijing Time)',
'原密码':'Current Password','新密码（至少 8 位）':'New Password (min 8 chars)','再次输入新密码':'Confirm New Password',
'密码（至少 8 位）':'Password (min 8 chars)','再次输入密码':'Confirm Password','用户名（3-32 位字母/数字/._-）':'Username (3-32 letters/digits/._-)',
'注册码（留空自动生成）':'Reg Code (blank = auto-generate)','允许数量（0=不限）':'Max Uses (0 = unlimited)',
'测速间隔秒（可选，url-test/fallback）':'Test Interval Sec (optional, url-test/fallback)','容差（可选，url-test）':'Tolerance (optional, url-test)',
'名称（留空用链接里的名字）':'Name (blank = use link name)',
'前置引用（逗号分隔，可填组名/DIRECT/REJECT，如: 专线自动选择，故障转移）':'Prepend Refs (comma-separated, group names/DIRECT/REJECT)',
'后置引用（逗号分隔，如: DIRECT）':'Append Refs (comma-separated, e.g. DIRECT)','成员含香港等跨区节点（宽池）':'Wide pool (include cross-region nodes like HK)',
'跳过证书':'Skip Cert Verify','混合':'Mixed','默认 180 / 300':'Default 180 / 300','默认 25':'Default 25',
'筛选节点…':'Filter nodes…','如: 新订阅':'e.g. New Airport','如: 游戏加速':'e.g. Game Boost',
'搜索：名称 / 服务器 / 协议 / 来源，例如 日本、洛杉矶、vless':'Search: name / server / protocol / source, e.g. Japan, LA, vless',
'筛选：服务 / 匹配内容 / 目标，例如 Apple、YouTube、DIRECT':'Filter: service / match / target, e.g. Apple, YouTube, DIRECT',
'筛选：类型 / 匹配内容 / 目标 / 备注，例如 apple、DOMAIN':'Filter: type / match / target / note, e.g. apple, DOMAIN',
'域名/关键词/IP-CIDR (如 example.com)':'Domain / keyword / IP-CIDR (e.g. example.com)',
'粘贴 vless:// / vmess:// / trojan:// / ss:// / hysteria2:// 链接':'Paste a vless:// / vmess:// / trojan:// / ss:// / hysteria2:// link',
'美国':'United States','日本':'Japan','新加坡':'Singapore','香港':'Hong Kong','台湾':'Taiwan','韩国':'South Korea',
'英国':'United Kingdom','印度':'India','德国':'Germany','法国':'France','荷兰':'Netherlands','澳大利亚':'Australia',
'加拿大':'Canada','巴西':'Brazil','俄罗斯':'Russia','土耳其':'Turkey','越南':'Vietnam','泰国':'Thailand',
'菲律宾':'Philippines','马来西亚':'Malaysia','印度尼西亚':'Indonesia','西班牙':'Spain','意大利':'Italy',
'瑞士':'Switzerland','瑞典':'Sweden','希腊':'Greece','以色列':'Israel','沙特':'Saudi Arabia','阿联酋':'UAE',
'南非':'South Africa','墨西哥':'Mexico','阿根廷':'Argentina','智利':'Chile','哥伦比亚':'Colombia','尼日利亚':'Nigeria',
'US 美国':'US United States','JP 日本':'JP Japan','SG 新加坡':'SG Singapore','HK 香港':'HK Hong Kong','TW 台湾':'TW Taiwan',
'KR 韩国':'KR South Korea','GB 英国':'GB United Kingdom','IN 印度':'IN India','DE 德国':'DE Germany',
'已保存':'Saved','已删除':'Deleted','已复制':'Copied','修改失败':'Update failed','添加失败':'Add failed','新建失败':'Create failed','更新失败':'Update failed','操作失败':'Operation failed',
'密码已修改':'Password changed','已恢复默认':'Restored to default','已全部恢复默认':'All restored to default','已生效':'Applied',
'已更新，构建后生效':'Updated, takes effect after build','策略组已更新':'Policy groups updated','分组已保存':'Group saved',
'国家分组已保存':'Country groups saved','规则已保存':'Rule saved','订阅列表已保存':'Subscriptions saved',
'已移出全部策略组':'Removed from all policy groups','构建发布成功':'Build & publish succeeded','构建出错':'Build error',
'正在拉取并构建订阅，请稍候...':'Fetching & building, please wait...','正在执行 publish.py --force ...':'Running publish.py --force ...',
'正在构建并发布订阅，请稍候…':'Building & publishing subscriptions, please wait…',
'正在拉取上游订阅源并生成最新配置，完成后将自动刷新构建记录。':'Fetching upstream sources and generating configs. Build records will refresh automatically when done.',
'查看发布记录':'View Build Log','正在构建中…':'Building…','构建已完成':'Build finished',
'构建请求失败或超时，请稍后刷新查看构建日志':'Build request failed or timed out — refresh later to check the build log',
'原密码不正确':'Current password is incorrect','两次输入的新密码不一致':'New passwords do not match','两次输入的密码不一致':'Passwords do not match',
'新密码至少 8 位':'New password must be at least 8 characters','密码至少 8 位':'Password must be at least 8 characters',
'请填写组名':'Please enter a group name','请填写匹配内容':'Please enter a match value','请填写名称和订阅地址':'Please enter name and subscription URL',
'请粘贴一条 V2Ray 链接':'Please paste a V2Ray link','请至少选择一个策略组':'Select at least one policy group',
'至少要加入一个分组':'Join at least one group','至少要加入一个策略组':'Join at least one policy group',
'组名不能为空':'Group name cannot be empty','没有匹配的节点，换个关键字试试。':'No matching nodes, try another keyword.',
'没有匹配的内置规则，换个关键字试试。':'No matching built-in rules, try another keyword.',
'没有匹配的个人规则，换个关键字试试。':'No matching personal rules, try another keyword.','没有可更新的内容':'Nothing to update',
'暂无注册账号':'No registered accounts','暂无注册码，点「生成注册码」或直接添加':'No reg codes yet. Click Generate Code or add one.',
'（无成员列表）':'(no member list)','（暂无构建记录。点击「立即构建并发布订阅」后，这里会保留你自己的构建日志）':'(No build records yet. Click Build & Publish Now and your build log will be kept here.)',
'确定删除该个人节点？':'Delete this personal node?','确定删除该订阅源？':'Delete this subscription source?',
'确定把全部内置规则恢复默认吗？':'Reset all built-in rules to default?',
'全部分组可编辑；公共组新用户注册时自动获得一份，私有组只有自己可见；改完需点“立即构建并发布订阅”生效':'All groups are editable. Public groups are auto-granted to new users; private groups are only visible to you. Click Build & Publish Now to apply.',
'个人节点随全量订阅发布；策略组决定节点加入 Clash 配置里的哪些策略组。默认全部加入。添加后点“立即构建并发布订阅”生效。':'Single nodes are published with the full subscription. Policy groups decide which Clash groups a node joins (all by default). Click Build & Publish Now to apply.',
'订阅节点：搜索、停用、移动分组；改完需点“立即构建并发布订阅”生效':'Upstream nodes: search, disable, move groups. Click Build & Publish Now to apply.',
'修改内置规则目标；同时生效于 Clash 与 Shadowrocket':'Change built-in rule targets; applies to both Clash and Shadowrocket.',
'高优先级；同时生效于 Clash 与 Shadowrocket':'High priority; applies to both Clash and Shadowrocket.',
'改目标后需点“立即构建并发布订阅”生效':'Click Build & Publish Now after changing targets.',
'粘贴 V2Ray 链接，自动转成 Clash 节点，随订阅一起发布':'Paste a V2Ray link to auto-convert it to a Clash node, published with your subscription.',
'分组已新建，刷新页面后可在各处勾选':'Group created. Refresh the page to select it everywhere.',
'注册未开放，请联系管理员':'Registration is closed. Contact the admin.','注册成功，请登录':'Registered. Please log in.',
'用户名或密码错误':'Wrong username or password','尝试次数过多，请 15 分钟后再试':'Too many attempts. Try again in 15 minutes.',
'批量添加订阅':'Batch Add Subscriptions','批量添加':'Batch Add',
'支持逗号、分号、冒号、空格或换行分隔多个链接，自动识别并默认加入全部策略组':'Separate links with commas, semicolons, colons, spaces, or newlines; auto-detected and added to all policy groups by default',
'一次粘贴多个机场订阅链接，支持逗号、分号、冒号、空格或换行分隔（可选「名称: 链接」格式）':'Paste multiple subscription URLs separated by commas, semicolons, colons, spaces, or newlines (optional "Name: URL" per line)',
'已识别 0 个链接':'0 links detected','请先粘贴至少一个机场订阅链接':'Please paste at least one subscription URL','批量添加失败':'Batch add failed',
'节点加入哪个组由订阅源/节点的「策略组」勾选决定（缺省 = 全部公共组）。公共组是模板：新用户注册时复制一份，之后各自修改互不影响；私有组只在创建人名下。分组也可作为分流规则的目标。':'Group membership is controlled per source/node (default = all public groups). Public groups act as templates copied to new users; private groups stay under your account.',
'统一账号中心':'SSO Account Center'
};
let PANEL_LANG = 'zh';
try{ PANEL_LANG = localStorage.getItem('panelLang') || ((navigator.language || 'zh').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en'); }catch(e){}
function toggleLang(){
  const next = PANEL_LANG === 'en' ? 'zh' : 'en';
  try{ localStorage.setItem('panelLang', next); }catch(e){}
  location.reload();
}
function i18nTranslate(root){
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const p = n.parentElement;
      if(!p) return NodeFilter.FILTER_REJECT;
      const tag = p.tagName;
      if(tag==='SCRIPT'||tag==='STYLE'||tag==='TEXTAREA'||tag==='PRE'||tag==='CODE') return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while(walker.nextNode()) nodes.push(walker.currentNode);
  for(const n of nodes){
    const raw = n.nodeValue;
    const key = raw.trim();
    if(key && I18N_EN[key] !== undefined) n.nodeValue = raw.replace(key, I18N_EN[key]);
  }
  ['placeholder','title','aria-label'].forEach(attr=>{
    root.querySelectorAll('['+attr+']').forEach(el=>{
      const v = el.getAttribute(attr);
      if(v && I18N_EN[v.trim()] !== undefined) el.setAttribute(attr, I18N_EN[v.trim()]);
    });
  });
}
function applyI18N(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel');
  if(lbl) lbl.textContent = '中';
  document.title = document.title.split(' · ').map(p=> I18N_EN[p.trim()] || p).join(' · ');
  i18nTranslate(document.body);
  let scheduled = false;
  const obs = new MutationObserver(()=>{
    if(scheduled) return;
    scheduled = true;
    requestAnimationFrame(()=>{
      scheduled = false;
      obs.disconnect();
      i18nTranslate(document.body);
      obs.observe(document.body, {childList:true, subtree:true, characterData:true});
    });
  });
  obs.observe(document.body, {childList:true, subtree:true, characterData:true});
}
applyI18N();
// ---- /i18n ----

const TABS = ['sources', 'nodes', 'upnodes', 'groups', 'rules-builtin', 'rules-personal', 'subs', 'users', 'regcodes', 'account', 'settings', 'log'];
const TAB_TITLES_JS = {
  subs:'运营总览', sources:'机场来源', upnodes:'机场节点', nodes:'个人节点',
  groups:'策略组管理', 'rules-builtin':'内置分流规则', 'rules-personal':'个人分流规则',
  log:'发布记录', users:'账号管理', regcodes:'注册码管理', account:'账户信息', settings:'设置'
};
function showTab(name){
  if(!TABS.includes(name)) name = 'sources';
  TABS.forEach(t=>{
    const panel = document.getElementById('tab-' + t);
    if(panel) panel.classList.toggle('active', t === name);
    document.querySelectorAll('[data-tab="' + t + '"]').forEach(el=>el.classList.toggle('active', t === name));
  });
  const topTitle = document.getElementById('topbarTabTitle');
  if(topTitle){
    const raw = TAB_TITLES_JS[name] || name;
    topTitle.textContent = (PANEL_LANG === 'en' && I18N_EN[raw]) ? I18N_EN[raw] : raw;
  }
  const drawerEl = document.getElementById('mobileNavDrawer');
  if(drawerEl && window.bootstrap){
    const inst = bootstrap.Offcanvas.getInstance(drawerEl);
    if(inst) inst.hide();
  }
  try{ localStorage.setItem('panel-tab', name); }catch(e){}
  renderPipeline(name);
  if(name === 'upnodes') loadUpnodes();
  if(name === 'groups') loadGroups();
}

function rowMatches(tr, kw, cellIdx){
  if(!kw) return true;
  const text = cellIdx.map(i=>tr.cells[i] ? tr.cells[i].textContent : '').join(' ').toLowerCase();
  return text.includes(kw);
}
function applyBuiltinFilter(){
  const kw=(document.getElementById('builtinFilter').value||'').trim().toLowerCase();
  let shown=0;
  document.querySelectorAll('#builtinBody tr').forEach(tr=>{
    const hit=rowMatches(tr, kw, [0,1,2,4]);
    tr.style.display=hit?'':'none';
    if(hit) shown++;
  });
  document.getElementById('builtinEmpty').style.display = shown ? 'none' : 'block';
}
function applyPersonalFilter(){
  const kw=(document.getElementById('ruleFilter').value||'').trim().toLowerCase();
  let shown=0;
  document.querySelectorAll('#ruleBody tr').forEach(tr=>{
    const hit=rowMatches(tr, kw, [0,1,2,3,4]);
    tr.style.display=hit?'':'none';
    if(hit) shown++;
  });
  document.getElementById('ruleEmpty').style.display = shown ? 'none' : 'block';
}

function toast(msg, err=false){
  const t=document.getElementById('toast');
  t.classList.toggle('text-bg-danger', err);
  t.classList.toggle('text-bg-success', !err);
  document.getElementById('toastBody').textContent = msg;
  bootstrap.Toast.getOrCreateInstance(t, {delay:2400}).show();
}

let _modalSave = null, _bsModal = null;
function openModal(title, bodyHTML, onSave, saveLabel){
  document.getElementById('modalTitle').textContent = title;
  document.getElementById('modalBody').innerHTML = bodyHTML;
  document.getElementById('modalSaveBtn').textContent = saveLabel || '保存';
  const cancelBtn = document.getElementById('modalCancelBtn');
  if(cancelBtn) cancelBtn.style.display = onSave ? '' : 'none';
  _modalSave = onSave;
  if(!_bsModal) _bsModal = new bootstrap.Modal(document.getElementById('appModal'));
  _bsModal.show();
  const first = document.querySelector('#modalBody input[type=text], #modalBody select');
  if(first) setTimeout(()=>first.focus(), 350);
}
function closeModal(){
  if(_bsModal) _bsModal.hide();
  _modalSave = null;
}
async function modalSave(){
  if(!_modalSave){ closeModal(); return; }
  const ok = await _modalSave();
  if(ok !== false) closeModal();
}
function confirmModal(msg, onOk){
  openModal('确认', `<div>${esc(msg)}</div>`, async ()=>{ await onOk(); }, '确定');
}
function openChangePwModal(){
  if(SSO_AUTH_URL){ window.open(SSO_AUTH_URL + '/#/', '_blank'); return; }
  const body = `<div class="mb-3"><label for="cpOld" class="form-label">原密码</label><input type="password" class="form-control" id="cpOld" autocomplete="current-password"></div>
  <div class="mb-3"><label for="cpNew" class="form-label">新密码（至少 8 位）</label><input type="password" class="form-control" id="cpNew" autocomplete="new-password"></div>
  <div class="mb-1"><label for="cpNew2" class="form-label">再次输入新密码</label><input type="password" class="form-control" id="cpNew2" autocomplete="new-password"></div>`;
  openModal('修改密码', body, async ()=>{
    const old_password = document.getElementById('cpOld').value;
    const new_password = document.getElementById('cpNew').value;
    const new_password2 = document.getElementById('cpNew2').value;
    if(new_password.length < 8){ toast('新密码至少 8 位', true); return false; }
    if(new_password !== new_password2){ toast('两次输入的新密码不一致', true); return false; }
    const r = await api('/api/change_password', {old_password, new_password, new_password2});
    if(r && r.ok){ toast('密码已修改'); return true; }
    toast(r?.error || '修改失败', true); return false;
  }, '保存');
}
function openEmailModal(){
  if(SSO_AUTH_URL){ window.open(SSO_AUTH_URL + '/#/', '_blank'); return; }
  const cur = state.my_email || '';
  const badge = !cur ? '<span class="badge badge-muted">未绑定</span>'
    : state.my_email_verified ? '<span class="badge badge-ok">已验证</span>' : '<span class="badge badge-warn">未验证</span>';
  const body = `<div class="mb-3"><label class="form-label">当前邮箱 ${badge}</label><input type="text" class="form-control" value="${esc(cur)}" disabled></div>
  <div class="mb-1"><label for="bindEmail" class="form-label">新邮箱（找回密码用）</label><input type="email" class="form-control" id="bindEmail" autocomplete="email" placeholder="you@example.com"></div>
  <div class="form-text">保存后会向新邮箱发送验证邮件，点击邮件中的链接完成验证。</div>`;
  openModal('绑定邮箱', body, async ()=>{
    const email = document.getElementById('bindEmail').value.trim();
    if(!email){ toast('请输入邮箱', true); return false; }
    const r = await api('/api/email/bind', {email});
    if(r && r.ok){ toast(r.verified ? '邮箱已保存' : '验证邮件已发送，请到邮箱点击链接完成验证'); load(); return true; }
    toast(r?.error || '保存失败', true); return false;
  }, '保存');
}
function collapseCountry(list){
  if(!COUNTRY_GROUPS.length || !COUNTRY_GROUPS.every(g=>list.includes(g))) return list;
  const out = [];
  let done = false;
  list.forEach(g=>{
    if(COUNTRY_GROUPS.includes(g)){
      if(!done){ out.push('国家分组'); done = true; }
    } else out.push(g);
  });
  return out;
}
function pgCheckboxes(cls, checkedList){
  const hasCountry = COUNTRY_GROUPS.length && COUNTRY_GROUPS.every(g=>checkedList.includes(g));
  const items = [];
  PGROUPS.forEach(g=>{
    if(COUNTRY_GROUPS.includes(g)){
      if(!items.includes('__COUNTRY__')) items.push('__COUNTRY__');
    } else items.push(g);
  });
  const boxes = items.map(g=>{
    const isC = g === '__COUNTRY__';
    const checked = isC ? hasCountry : checkedList.includes(g);
    return `<div class="form-check"><input class="form-check-input ${cls}" type="checkbox" value="${esc(g)}" id="pg-${cls}-${esc(g)}" ${checked?'checked':''}><label class="form-check-label" for="pg-${cls}-${esc(g)}">${isC ? '国家分组' : esc(g)}</label></div>`;
  }).join('');
  return `<div class="d-flex flex-wrap gap-2">${boxes}</div>
  <div class="mt-2 d-flex gap-2"><button type="button" class="btn btn-sm btn-outline-secondary" onclick="document.querySelectorAll('.${cls}').forEach(c=>c.checked=true)">全选</button>
  <button type="button" class="btn btn-sm btn-outline-secondary" onclick="document.querySelectorAll('.${cls}').forEach(c=>c.checked=false)">清空</button></div>`;
}
function checkedValues(cls){
  const out = [];
  document.querySelectorAll('.' + cls).forEach(c=>{
    if(!c.checked) return;
    if(c.value === '__COUNTRY__') out.push(...COUNTRY_GROUPS);
    else out.push(c.value);
  });
  return out;
}

let _qrCurrentText = '';
function copySubUrl(i){
  const s = SUBS[i];
  if(!s) return;
  navigator.clipboard.writeText(s.url);
  toast('已复制');
}
function switchSubQrMode(i, mode){
  const s = SUBS[i];
  if(!s) return;
  const isScheme = mode === 'scheme' && !!s.scheme_qr;
  _qrCurrentText = isScheme ? s.scheme_url : s.url;
  const img = document.getElementById('subQrModalImg');
  if(img) img.src = isScheme ? s.scheme_qr : s.qr;
  const code = document.getElementById('subQrModalCode');
  if(code) code.textContent = _qrCurrentText;
  const btnUrl = document.getElementById('subQrModeUrl');
  const btnScheme = document.getElementById('subQrModeScheme');
  if(btnUrl){
    btnUrl.classList.toggle('btn-primary', !isScheme);
    btnUrl.classList.toggle('btn-outline-secondary', isScheme);
  }
  if(btnScheme){
    btnScheme.classList.toggle('btn-primary', isScheme);
    btnScheme.classList.toggle('btn-outline-secondary', !isScheme);
  }
}
function openSubQr(i){
  const s = SUBS[i];
  if(!s) return;
  _qrCurrentText = s.url;
  const switchHtml = s.scheme_qr ? `<div class="btn-group mb-3" role="group">
    <button type="button" class="btn btn-sm btn-primary" id="subQrModeUrl" onclick="switchSubQrMode(${i},'url')">通用链接</button>
    <button type="button" class="btn btn-sm btn-outline-secondary" id="subQrModeScheme" onclick="switchSubQrMode(${i},'scheme')">${esc(s.scheme_label)}</button>
  </div>` : '';
  const body = `<div class="text-center">
    ${switchHtml}
    <div><img id="subQrModalImg" class="qr-modal-img" src="${s.qr}" alt="订阅二维码"></div>
    <div class="mt-3"><code id="subQrModalCode" class="text-break small d-block p-2 border rounded">${esc(s.url)}</code></div>
    <div class="mt-2"><button type="button" class="btn btn-sm btn-outline-secondary" onclick="navigator.clipboard.writeText(_qrCurrentText);toast('已复制')"><i class="bi bi-clipboard" aria-hidden="true"></i> 复制当前链接</button></div>
    <div class="small text-secondary mt-2">打开客户端扫一扫即可导入；二维码包含你的订阅凭证，请勿分享给他人。</div>
  </div>`;
  openModal(s.label, body, null, '关闭');
}
function launchClientImport(subIdx, impIdx){
  const s = SUBS[subIdx];
  const imp = (s && s.imports || [])[impIdx];
  if(!s || !imp) return;
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(s.url).catch(()=>{});
  }
  toast('正在唤起客户端（链接已同步复制，若未弹出请直接粘贴）');
  window.location.href = imp.url;
}
function renderImportBtn(s, i){
  const imps = s.imports || [];
  if(!imps.length) return '';
  if(imps.length === 1){
    return `<button type="button" class="btn btn-sm btn-primary text-nowrap" onclick="launchClientImport(${i}, 0)"><i class="bi bi-box-arrow-up-right" aria-hidden="true"></i> 一键导入</button>`;
  }
  const menuItems = imps.map((imp, j)=>
    `<li><button type="button" class="dropdown-item" onclick="launchClientImport(${i}, ${j})"><i class="bi bi-box-arrow-up-right me-1" aria-hidden="true"></i> ${esc(imp.name)}</button></li>`
  ).join('');
  const noteItem = s.import_note
    ? `<li><hr class="dropdown-divider"></li><li><span class="dropdown-item-text small text-secondary" style="white-space:normal;max-width:240px">${esc(s.import_note)}</span></li>`
    : '';
  if(s.split_import){
    return `<div class="btn-group btn-group-sm">
      <button type="button" class="btn btn-primary text-nowrap" onclick="launchClientImport(${i}, 0)"><i class="bi bi-box-arrow-up-right" aria-hidden="true"></i> 一键导入</button>
      <button type="button" class="btn btn-primary dropdown-toggle dropdown-toggle-split" data-bs-toggle="dropdown" aria-expanded="false"><span class="visually-hidden">More</span></button>
      <ul class="dropdown-menu">${menuItems}${noteItem}</ul>
    </div>`;
  }
  return `<div class="dropdown">
    <button type="button" class="btn btn-sm btn-primary dropdown-toggle text-nowrap" data-bs-toggle="dropdown" aria-expanded="false"><i class="bi bi-box-arrow-up-right" aria-hidden="true"></i> 一键导入</button>
    <ul class="dropdown-menu">${menuItems}${noteItem}</ul>
  </div>`;
}
function initSelects(){
  const fmtBadge = url => url.endsWith('/clash') ? 'YAML' : url.endsWith('/sr/rules') ? 'CONF' : 'URI';
  document.getElementById('subLinks').innerHTML = SUBS.map((s, i)=>
    `<div class="sub-card">
      <div class="flex-grow-1" style="min-width:220px">
        <div class="d-flex align-items-center gap-2 mb-2">
          <span class="fw-bold">${esc(s.label)}</span>
          <span class="badge badge-accent">${fmtBadge(s.url)}</span>
        </div>
        <div class="sub-url-box mb-2">${esc(s.url)}</div>
        <div class="d-flex flex-wrap gap-2 align-items-center">
          <button type="button" class="btn btn-sm btn-outline-secondary text-nowrap" onclick="copySubUrl(${i})"><i class="bi bi-clipboard" aria-hidden="true"></i> 复制</button>
          <button type="button" class="btn btn-sm btn-outline-primary text-nowrap" onclick="openSubQr(${i})"><i class="bi bi-qr-code" aria-hidden="true"></i> 扫码导入</button>
          ${renderImportBtn(s, i)}
        </div>
      </div>
      <button type="button" class="sub-qr-btn" onclick="openSubQr(${i})" title="点击放大二维码" aria-label="点击放大二维码"><img src="${s.qr}" alt="订阅二维码"></button>
    </div>`
  ).join('');
  showClients('ios');
}

const CLIENTS = {
  ios: {label:'iOS', icon:'bi-apple', bg:'#e3f0ff', color:'#0b84ff', apps:[
    ['Shadowrocket','https://apps.apple.com/app/shadowrocket/id932747118','client-shadowrocket.png'],
    ['Clash','https://apps.apple.com/app/clash-rule-based-proxy/id6794257189','client-clash.png'],
    ['Clash Mi','https://apps.apple.com/app/clash-mi/id6744321968','client-clashmi.png'],
    ['Stash','https://stash.ws','client-stash.png'],
    ['Surge','https://nssurge.com','client-surge.png'],
    ['Quantumult X','https://apps.apple.com/app/quantumult-x/id1443988620','client-quantumultx.png'],
    ['Loon','https://apps.apple.com/app/loon/id1373567447','client-loon.png'],
    ['Egern','https://apps.apple.com/app/egern/id1616105820','client-egern.png'],
    ['Karing','https://apps.apple.com/app/karing/id6472431552','client-karing.png'],
    ['Streisand','https://apps.apple.com/app/streisand/id6450534064','client-streisand.png'],
    ['Happ','https://apps.apple.com/app/happ-proxy-utility/id6504287215','client-happ.png'],
    ['Hiddify','https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532','client-hiddify.png'],
    ['V2Box','https://apps.apple.com/app/v2box-v2ray-client/id6446814690','client-v2box.png'],
  ]},
  android: {label:'Android', icon:'bi-android2', bg:'#e2f6e9', color:'#1faa59', apps:[
    ['Clash Meta for Android','https://github.com/MetaCubeX/ClashMetaForAndroid','client-cmfa.png'],
    ['Clash Mi','https://github.com/KaringX/clashmi','client-clashmi.png'],
    ['FlClash','https://github.com/chen08209/FlClash','client-flclash.png'],
    ['Karing','https://github.com/KaringX/karing','client-karing.png'],
    ['v2rayNG','https://github.com/2dust/v2rayNG','client-v2rayng.png'],
    ['NekoBox','https://github.com/MatsuriDayo/NekoBoxForAndroid','client-nekobox.png'],
    ['Surfboard','https://github.com/getsurfboard/surfboard','client-surfboard.png'],
    ['Hiddify','https://github.com/hiddify/hiddify-app','client-hiddify.png'],
    ['sing-box','https://github.com/SagerNet/sing-box','client-singbox.png'],
    ['Happ','https://happ.su','client-happ.png'],
  ]},
  macos: {label:'MacOS', icon:'bi-laptop', bg:'#eeeeee', color:'#555555', apps:[
    ['Clash Verge Rev','https://github.com/clash-verge-rev/clash-verge-rev','client-clashverge.png'],
    ['Clash Party（原 Mihomo Party）','https://github.com/mihomo-party-org/clash-party','client-clashparty.png'],
    ['Clash Mi','https://github.com/KaringX/clashmi','client-clashmi.png'],
    ['FlClash','https://github.com/chen08209/FlClash','client-flclash.png'],
    ['Karing','https://github.com/KaringX/karing','client-karing.png'],
    ['Stash','https://stash.ws','client-stash.png'],
    ['Surge','https://nssurge.com','client-surge.png'],
    ['Hiddify','https://github.com/hiddify/hiddify-app','client-hiddify.png'],
    ['v2rayN','https://github.com/2dust/v2rayN','client-v2rayn.png'],
    ['sing-box','https://github.com/SagerNet/sing-box','client-singbox.png'],
  ]},
  windows: {label:'Windows', icon:'bi-windows', bg:'#e3f0ff', color:'#0b84ff', apps:[
    ['Clash Verge Rev','https://github.com/clash-verge-rev/clash-verge-rev','client-clashverge.png'],
    ['v2rayN','https://github.com/2dust/v2rayN','client-v2rayn.png'],
    ['Clash Party（原 Mihomo Party）','https://github.com/mihomo-party-org/clash-party','client-clashparty.png'],
    ['Clash Mi','https://github.com/KaringX/clashmi','client-clashmi.png'],
    ['FlClash','https://github.com/chen08209/FlClash','client-flclash.png'],
    ['Karing','https://github.com/KaringX/karing','client-karing.png'],
    ['Hiddify','https://github.com/hiddify/hiddify-app','client-hiddify.png'],
    ['sing-box','https://github.com/SagerNet/sing-box','client-singbox.png'],
    ['GUI.for.Clash','https://github.com/GUI-for-Cores/GUI.for.Clash','client-guiforclash.png'],
    ['Happ','https://happ.su','client-happ.png'],
  ]},
  linux: {label:'Linux', icon:'bi-terminal', bg:'#fdeee2', color:'#e06c00', apps:[
    ['Clash Verge Rev','https://github.com/clash-verge-rev/clash-verge-rev','client-clashverge.png'],
    ['Clash Party（原 Mihomo Party）','https://github.com/mihomo-party-org/clash-party','client-clashparty.png'],
    ['Clash Mi','https://github.com/KaringX/clashmi','client-clashmi.png'],
    ['FlClash','https://github.com/chen08209/FlClash','client-flclash.png'],
    ['Karing','https://github.com/KaringX/karing','client-karing.png'],
    ['Hiddify','https://github.com/hiddify/hiddify-app','client-hiddify.png'],
    ['v2rayN','https://github.com/2dust/v2rayN','client-v2rayn.png'],
    ['v2rayA','https://github.com/v2rayA/v2rayA','client-v2raya.png'],
    ['sing-box','https://github.com/SagerNet/sing-box','client-singbox.png'],
  ]},
  openwrt: {label:'OpenWrt', icon:'bi-router', bg:'#e3f0ff', color:'#0b84ff', apps:[
    ['OpenClash','https://github.com/vernesong/OpenClash','client-openclash.png'],
    ['Nikki','https://github.com/nikkinikki-org/OpenWrt-nikki','client-nikki.png'],
    ['PassWall','https://github.com/Openwrt-Passwall/openwrt-passwall','client-passwall.png'],
    ['PassWall2','https://github.com/Openwrt-Passwall/openwrt-passwall2','client-passwall.png'],
    ['HomeProxy','https://github.com/immortalwrt/homeproxy','client-homeproxy.png'],
    ['SSR-Plus','https://github.com/fw876/helloworld','client-ssrplus.png'],
  ]},
};
let clientPlatform = 'ios';
function renderClientPlatforms(){
  const el = document.getElementById('clientPlatforms');
  if(!el) return;
  el.innerHTML = Object.entries(CLIENTS).map(([k,v])=>
    `<div class="col-4 col-md-2"><button type="button" class="platform-tile ${k===clientPlatform?'active':''}" onclick="showClients('${k}')">
      <span class="d-inline-flex align-items-center justify-content-center rounded-circle" style="width:46px;height:46px;background:${v.bg};color:${v.color};font-size:21px"><i class="bi ${v.icon}" aria-hidden="true"></i></span>
      <span class="d-block mt-2 small fw-semibold">${v.label}</span></button></div>`).join('');
}
function showClients(k){
  clientPlatform = k;
  renderClientPlatforms();
  const title = document.getElementById('clientListTitle');
  if(title) title.textContent = CLIENTS[k].label + (PANEL_LANG === 'en' ? ' Clients' : ' 客户端');
  const el = document.getElementById('clientList');
  if(!el) return;
  el.innerHTML = '<div class="client-grid">' + CLIENTS[k].apps.map(([name, url, icon])=>
    `<a class="client-tile" href="${url}" target="_blank" rel="noopener">
      <img src="${P}/static/${icon}" width="44" height="44" class="rounded" alt="${esc(name)}" loading="lazy" onerror="this.outerHTML='<span class=&quot;d-inline-flex align-items-center justify-content-center rounded bg-body-tertiary&quot; style=&quot;width:44px;height:44px;font-size:1.25rem&quot;><i class=&quot;bi bi-box-arrow-up-right&quot; aria-hidden=&quot;true&quot;></i></span>'">
      <span class="small fw-medium">${esc(name)}</span></a>`
  ).join('') + '</div>';
}
function renderPipeline(activeTab){
  const bar = document.getElementById('pipelineBar');
  if(!bar) return;
  const opTabs = ['subs','sources','upnodes','nodes','groups','rules-builtin','rules-personal','log'];
  const cur = activeTab || ACTIVE_TAB;
  if(!opTabs.includes(cur)){ bar.style.display = 'none'; return; }
  bar.style.display = '';
  const ov = (state && state.overview) || null;
  const stepActive = id => {
    if(id === 'sources') return cur === 'sources';
    if(id === 'nodes') return cur === 'upnodes' || cur === 'nodes';
    if(id === 'groups') return cur === 'groups' || cur === 'rules-builtin' || cur === 'rules-personal';
    if(id === 'publish') return cur === 'subs' || cur === 'log';
    return false;
  };
  const errBadge = ov && ov.airports_failed > 0 ? `<span class="badge badge-err">${ov.airports_failed}</span>` : '';
  const srcCnt = ov ? `<span class="badge badge-muted">${ov.airports_enabled}/${ov.airports_total}</span>` : '';
  const nodeCnt = ov ? `<span class="badge badge-muted">${ov.nodes_available}</span>` : '';
  const grpCnt = ov ? `<span class="badge badge-muted">${ov.groups_count}</span>` : '';
  const pubBadge = ov && ov.pending_publish
    ? `<span class="badge badge-warn">${PANEL_LANG === 'en' ? 'Pending' : '待发布'}</span>`
    : (ov && ov.last_publish_time ? `<span class="badge badge-ok">${PANEL_LANG === 'en' ? 'Synced' : '已同步'}</span>` : '');
  bar.innerHTML = `<span class="pipeline-label">${PANEL_LANG === 'en' ? 'Pipeline' : '调度链路'}</span>
    <a class="pipeline-step${stepActive('sources')?' active':''}" href="${P}/sources"><i class="bi bi-cloud-arrow-down" aria-hidden="true"></i> <span>${PANEL_LANG === 'en' ? '1. Airports' : '1. 机场来源'}</span> ${srcCnt}${errBadge}</a>
    <span class="pipeline-arrow"><i class="bi bi-chevron-right" aria-hidden="true"></i></span>
    <a class="pipeline-step${stepActive('nodes')?' active':''}" href="${P}/upnodes"><i class="bi bi-hdd-network" aria-hidden="true"></i> <span>${PANEL_LANG === 'en' ? '2. Nodes' : '2. 节点资源'}</span> ${nodeCnt}</a>
    <span class="pipeline-arrow"><i class="bi bi-chevron-right" aria-hidden="true"></i></span>
    <a class="pipeline-step${stepActive('groups')?' active':''}" href="${P}/groups"><i class="bi bi-diagram-3" aria-hidden="true"></i> <span>${PANEL_LANG === 'en' ? '3. Policy Groups' : '3. 策略组'}</span> ${grpCnt}</a>
    <span class="pipeline-arrow"><i class="bi bi-chevron-right" aria-hidden="true"></i></span>
    <a class="pipeline-step${stepActive('publish')?' active':''}" href="${P}/subs"><i class="bi bi-broadcast" aria-hidden="true"></i> <span>${PANEL_LANG === 'en' ? '4. Publish' : '4. 订阅发布'}</span> ${pubBadge}</a>`;
}

function renderOverview(){
  const ov = (state && state.overview) || null;
  const az = document.getElementById('anomalyZone');
  const kpiEl = document.getElementById('healthKpis');
  if(!ov){
    if(az) az.style.display = 'none';
    if(kpiEl) kpiEl.innerHTML = '';
    return;
  }
  const failed = ov.failed_sources || [];
  if(az){
    if(failed.length){
      az.style.display = '';
      az.innerHTML = `<div class="anomaly-banner" role="alert">
        <div class="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-2">
          <strong class="text-danger"><i class="bi bi-exclamation-octagon-fill me-1" aria-hidden="true"></i> ${PANEL_LANG === 'en' ? `Source Fetch Anomalies (${failed.length})` : `机场拉取异常（${failed.length} 项待处理）`}</strong>
          <a class="small text-decoration-none fw-semibold" href="${P}/sources">${PANEL_LANG === 'en' ? 'Go to Airports →' : '前往机场来源 →'}</a>
        </div>
        ${failed.map(f=>{
          const sidEsc = esc(f.id);
          const snapTxt = f.count != null
            ? (PANEL_LANG === 'en' ? `Snapshot kept: ${f.count} nodes` : `沿用快照 ${f.count} 个节点`)
            : (PANEL_LANG === 'en' ? 'No snapshot' : '无旧快照');
          const lastOk = f.last_ok_time ? fmtFetchTime(f.last_ok_time) : '—';
          return `<div class="anomaly-item">
            <div style="min-width:220px;flex:1">
              <div class="fw-semibold text-danger">${esc(f.name)}${PANEL_LANG === 'en' ? ' fetch failed' : ' 拉取失败'}</div>
              <div class="small text-secondary text-break">${esc(f.error)} · ${snapTxt} · ${PANEL_LANG === 'en' ? 'Last OK: ' : '上次成功: '}${esc(lastOk)}</div>
            </div>
            <div class="d-flex flex-wrap gap-2">
              <button type="button" class="btn btn-sm btn-danger" onclick="retryOverviewSource('${sidEsc}', this)"><i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 重试</button>
              <button type="button" class="btn btn-sm btn-outline-secondary" onclick="showSourceError('${sidEsc}', '${esc(ME)}')"><i class="bi bi-info-circle" aria-hidden="true"></i> 查看错误</button>
            </div>
          </div>`;
        }).join('')}
      </div>`;
    } else {
      az.style.display = 'none';
      az.innerHTML = '';
    }
  }
  if(kpiEl){
    const airCls = ov.airports_failed > 0 ? 'kpi-err' : (ov.airports_enabled > 0 ? 'kpi-ok' : 'kpi-warn');
    const airSub = ov.airports_failed > 0
      ? (PANEL_LANG === 'en' ? `${ov.airports_failed} failed` : `${ov.airports_failed} 个异常`)
      : (PANEL_LANG === 'en' ? `${ov.airports_enabled} enabled` : `已启用 ${ov.airports_enabled} 个`);
    const nodeCls = ov.nodes_available > 0 ? 'kpi-ok' : 'kpi-warn';
    const nodeSub = PANEL_LANG === 'en'
      ? `Airports ${ov.up_enabled} · Personal ${ov.personal_enabled} · Disabled ${ov.up_disabled}`
      : `机场 ${ov.up_enabled} · 个人 ${ov.personal_enabled} · 停用 ${ov.up_disabled}`;
    const errCls = ov.airports_failed > 0 ? 'kpi-err' : 'kpi-ok';
    const errSub = ov.airports_failed > 0
      ? (PANEL_LANG === 'en' ? 'Needs attention' : '需要处理')
      : (PANEL_LANG === 'en' ? 'All healthy' : '全部健康');
    const customCnt = (state.builtin || []).filter(b=>b.modified).length + (state.rules || []).length;
    const grpSub = PANEL_LANG === 'en'
      ? `${customCnt} custom rules`
      : `含分流规则 ${customCnt} 条自定义`;
    const pubCls = ov.pending_publish ? 'kpi-warn' : (ov.last_publish_time ? 'kpi-ok' : 'kpi-warn');
    const pubVal = ov.last_publish_time ? ov.last_publish_time.slice(5, 16) : (PANEL_LANG === 'en' ? 'None' : '尚未发布');
    const pubSub = ov.pending_publish
      ? `<span style="color:var(--console-warn);font-weight:600">${PANEL_LANG === 'en' ? 'Pending publish' : '有变更待发布'}</span>`
      : `<span style="color:var(--console-ok)">${PANEL_LANG === 'en' ? 'Synced' : '已同步'}${ov.last_publish_summary ? ' · ' + esc(ov.last_publish_summary) : ''}</span>`;
    kpiEl.innerHTML = `
      <a class="kpi-card ${airCls}" href="${P}/sources">
        <div class="kpi-title"><span>机场数</span><span class="kpi-icon-box"><i class="bi bi-cloud-arrow-down" aria-hidden="true"></i></span></div>
        <div class="kpi-val">${ov.airports_enabled} <span class="fs-6 fw-normal text-secondary">/ ${ov.airports_total}</span></div>
        <div class="kpi-sub">${airSub}</div>
      </a>
      <a class="kpi-card ${nodeCls}" href="${P}/upnodes">
        <div class="kpi-title"><span>可用节点</span><span class="kpi-icon-box"><i class="bi bi-hdd-network" aria-hidden="true"></i></span></div>
        <div class="kpi-val">${ov.nodes_available}</div>
        <div class="kpi-sub">${nodeSub}</div>
      </a>
      <a class="kpi-card ${errCls}" href="${P}/sources">
        <div class="kpi-title"><span>异常数</span><span class="kpi-icon-box"><i class="bi bi-shield-exclamation" aria-hidden="true"></i></span></div>
        <div class="kpi-val" style="color:${ov.airports_failed > 0 ? 'var(--console-err)' : 'var(--console-ok)'}">${ov.airports_failed}</div>
        <div class="kpi-sub">${errSub}</div>
      </a>
      <a class="kpi-card" href="${P}/groups">
        <div class="kpi-title"><span>策略组</span><span class="kpi-icon-box"><i class="bi bi-diagram-3" aria-hidden="true"></i></span></div>
        <div class="kpi-val">${ov.groups_count}</div>
        <div class="kpi-sub">${grpSub}</div>
      </a>
      <a class="kpi-card ${pubCls}" href="${P}/log">
        <div class="kpi-title"><span>最近发布时间</span><span class="kpi-icon-box"><i class="bi bi-clock-history" aria-hidden="true"></i></span></div>
        <div class="kpi-val kpi-val-sm">${esc(pubVal)}</div>
        <div class="kpi-sub">${pubSub}</div>
      </a>`;
  }
  const noteEl = document.getElementById('overviewSubNote');
  if(noteEl){
    noteEl.innerHTML = ov.airports_enabled === 0
      ? `<i class="bi bi-pause-circle" aria-hidden="true"></i><span>${PANEL_LANG === 'en' ? 'No enabled subscription URLs — 6-hour auto-build is paused until an airport source is enabled.' : '当前无已启用的订阅地址，已暂停每 6 小时自动构建；添加并启用订阅地址后自动恢复'}</span>`
      : `<i class="bi bi-clock" aria-hidden="true"></i><span>${PANEL_LANG === 'en' ? 'Auto-fetches & publishes every 6 hours; manually publish after source/node/policy edits.' : '系统每 6 小时自动拉取并发布；变更机场、节点或策略后需手动发布'}</span>`;
  }
}

async function retryOverviewSource(sid, btn){
  const s = (state.sources || []).find(x=>x.id === sid);
  const name = s ? s.name : sid;
  if(btn){ btn.disabled = true; btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> ' + (PANEL_LANG === 'en' ? 'Retrying' : '重试中'); }
  const r = await api('/api/sources/fetch', {id: sid});
  if(r && r.ok){ toast(`「${name}」已拉取 ${r.count} 个节点，构建后发布到订阅`); }
  else { toast(`「${name}」拉取失败：${r?.error||'未知错误'}`, true); }
  await load();
}

function showSourceError(sid, owner){
  const fm = (state.fetch_meta || {})[(owner || ME) + ':' + sid] || {};
  const s = (state.sources || []).find(x=>x.id === sid && (!x.owner || x.owner === (owner || ME))) || {};
  const err = fm.error || '拉取失败';
  const lastTry = fm.time ? fmtFetchTime(fm.time) : '—';
  const lastOk = fm.last_ok_time ? fmtFetchTime(fm.last_ok_time) : '—';
  const snap = fm.count != null ? `${fm.count} 个节点（旧快照兜底中）` : '无旧快照';
  openModal((s.name || sid) + ' — 拉取异常详情',
    `<div class="alert alert-danger py-2 text-break mb-3" role="alert">${esc(err)}</div>
     <div class="small mb-2"><strong>订阅地址：</strong><code class="text-break">${esc(s.url || '—')}</code></div>
     <div class="small mb-2"><strong>最近尝试：</strong>${esc(lastTry)}</div>
     <div class="small mb-2"><strong>最后成功时间：</strong>${esc(lastOk)}</div>
     <div class="small text-secondary"><strong>当前兜底状态：</strong>${esc(snap)}</div>`,
    null, '关闭');
}

let isRebuilding = false, _serverBuilding = false, _buildingUiActive = false, _buildTimer = null, _buildStartTs = 0, _buildPollTimer = null;

function renderSubsExtras(){
  renderPipeline(ACTIVE_TAB);
  renderOverview();
  const el = document.getElementById('noSourceAlert');
  if(!el || !state) return;
  const own = (state.sources||[]).filter(s=>!s.owner||s.owner===ME);
  const ownNodes = (state.nodes||[]).filter(n=>!n.owner||n.owner===ME);
  const nothingToBuild = !own.length && !ownNodes.length;
  el.style.display = nothingToBuild ? '' : 'none';
  const btn = document.getElementById('btnRebuild');
  if(btn && !isRebuilding && !_serverBuilding){ btn.disabled = nothingToBuild; btn.title = nothingToBuild ? '请先添加订阅链接或个人节点' : ''; }
}

async function api(path, body=null){
  const opt = body ? {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)} : {};
  const r = await fetch(P + path, opt);
  if(r.status === 401){ location.href = P + '/'; return null; }
  return await r.json();
}

async function load(){
  const d = await api('/api/state');
  if(!d) return;
  state = d;
  render();
  renderUsers();
  renderAccount();
  renderSubsExtras();
  if(!isRebuilding && d.building !== undefined){ syncServerBuilding(!!d.building); }
}

function renderUsers(){
  const tb = document.getElementById('usersBody');
  if(!tb) return;
  const users = sortRows(state.users || [], 'users', {
    username: u=>u.username || '', created: u=>u.created || '', email: u=>u.email || '',
    disabled: u=>u.disabled ? 1 : 0,
  });
  tb.innerHTML = users.length ? users.map(u=>`<tr>
    <td><strong>${esc(u.username)}</strong>${u.is_admin ? ' <span class="badge badge-accent">管理员</span>' : ''}</td><td>${esc((u.created||'').replace('T',' ').slice(0,19))}</td>
    <td>${u.email ? esc(u.email) + ' ' + (u.email_verified ? '<span class="badge badge-ok">已验证</span>' : '<span class="badge badge-warn">未验证</span>') : '<span class="text-secondary">未绑定</span>'}</td>
    <td>${u.disabled ? '<span class="badge badge-err">已禁用</span>' : '<span class="badge badge-ok">正常</span>'}</td>
    <td style="white-space:nowrap">${u.is_admin ? '' : `<button type="button" class="btn btn-sm ${u.disabled ? 'btn-outline-success' : 'btn-outline-warning'}" onclick="toggleUserDisabled('${esc(u.username)}', ${!u.disabled})">${u.disabled ? '启用' : '禁用'}</button> <button type="button" class="btn btn-sm btn-outline-danger" onclick="delUser('${esc(u.username)}')"><i class="bi bi-trash" aria-hidden="true"></i> 删除</button>`}</td></tr>`).join('')
    : '<tr><td colspan="5" class="text-secondary text-center py-3">暂无注册账号</td></tr>';
  fillSmtp();
}

function fillSmtp(){
  const sm = state.smtp; if(!sm) return;
  const set = (id, v)=>{ const el = document.getElementById(id); if(el && document.activeElement !== el) el.value = v || ''; };
  set('smtpHost', sm.host); set('smtpPort', sm.port); set('smtpUser', sm.user);
  set('smtpFrom', sm.from); set('smtpFromName', sm.from_name);
  const tls = document.getElementById('smtpTls'); if(tls) tls.value = sm.tls || 'starttls';
  const pw = document.getElementById('smtpPass'); if(pw) pw.placeholder = sm.has_pass ? '已保存（留空不修改）' : 'SMTP 密钥';
}
async function saveSmtp(){
  const r = await api('/api/smtp/save', {
    host: document.getElementById('smtpHost').value.trim(),
    port: document.getElementById('smtpPort').value.trim(),
    tls: document.getElementById('smtpTls').value,
    user: document.getElementById('smtpUser').value.trim(),
    pass: document.getElementById('smtpPass').value,
    from: document.getElementById('smtpFrom').value.trim(),
    from_name: document.getElementById('smtpFromName').value.trim(),
  });
  if(r && r.ok){ toast('已保存'); document.getElementById('smtpPass').value=''; load(); }
  else toast(r?.error || '保存失败', true);
}
async function testSmtp(){
  const to = document.getElementById('smtpTestTo').value.trim();
  const r = await api('/api/smtp/test', {to});
  if(r && r.ok) toast('测试邮件已发送');
  else toast(r?.error || '发送失败', true);
}
async function toggleUserDisabled(name, disabled){
  const r = await api('/api/users/toggle_disabled', {username: name, disabled});
  if(r && r.ok){ toast(disabled ? '已禁用' : '已启用'); load(); } else toast(r?.error || '操作失败', true);
}

let regCodes = [];
async function loadRegCodes(){
  const tb = document.getElementById('regCodesBody');
  if(!tb) return;
  const r = await api('/api/reg_codes');
  if(!r || !r.codes){
    regCodes = [];
    tb.innerHTML = `<tr><td colspan="7" class="text-danger">${esc((r && r.error) || '加载失败')}</td></tr>`;
    return;
  }
  regCodes = r.codes;
  renderRegCodes();
}
function renderRegCodes(){
  const tb = document.getElementById('regCodesBody');
  if(!tb) return;
  tb.innerHTML = regCodes.length ? regCodes.map((c, i)=>`<tr>
    <td><code class="text-break">${esc(c.code)}</code></td>
    <td>${c.max_uses ? esc(String(c.max_uses)) : '<span class="text-secondary">不限</span>'}</td>
    <td>${esc(String(c.used))}</td>
    <td>${c.enabled ? '<span class="badge badge-ok">启用</span>' : '<span class="badge badge-muted">已停用</span>'}</td>
    <td class="text-secondary">${esc(c.note || '')}</td>
    <td>${esc((c.created || '').replace('T', ' ').slice(0, 19))}</td>
    <td style="white-space:nowrap">
      <button type="button" class="btn btn-sm btn-outline-secondary" onclick="openEditRegCodeModal(${i})"><i class="bi bi-pencil" aria-hidden="true"></i> 编辑</button>
      <button type="button" class="btn btn-sm ${c.enabled ? 'btn-outline-warning' : 'btn-outline-success'}" onclick="toggleRegCode(${i}, ${!c.enabled})">${c.enabled ? '停用' : '启用'}</button>
      <button type="button" class="btn btn-sm btn-outline-danger" onclick="delRegCode(${i})"><i class="bi bi-trash" aria-hidden="true"></i> 删除</button>
    </td></tr>`).join('')
    : '<tr><td colspan="7" class="text-secondary text-center py-3">还没有注册码，点「新增注册码」创建；没有可用注册码时注册页不提供表单</td></tr>';
}
function _regCodeMaxUses(){
  const raw = (document.getElementById('rcMax').value || '').trim();
  const n = parseInt(raw === '' ? '0' : raw, 10);
  if(isNaN(n) || n < 0 || n > 100000){ toast('可用次数必须是 0–100000 的整数', true); return null; }
  return n;
}
function openAddRegCodeModal(){
  const body = `<div class="mb-3"><label for="rcCode" class="form-label">注册码（留空自动生成）</label><input type="text" class="form-control" id="rcCode" autocomplete="off" spellcheck="false" placeholder="留空则随机生成"></div>
  <div class="mb-3"><label for="rcMax" class="form-label">可用次数（0 = 不限）</label><input type="number" class="form-control" id="rcMax" min="0" max="100000" value="1"></div>
  <div class="mb-1"><label for="rcNote" class="form-label">备注</label><input type="text" class="form-control" id="rcNote" maxlength="100" placeholder="可选，例如：给朋友"></div>`;
  openModal('新增注册码', body, async ()=>{
    const max_uses = _regCodeMaxUses(); if(max_uses === null) return false;
    const r = await api('/api/reg_codes/add', {code: document.getElementById('rcCode').value.trim(), max_uses, note: document.getElementById('rcNote').value.trim()});
    if(r && r.ok){ toast('已新增注册码：' + r.code); loadRegCodes(); return true; }
    toast(r?.error || '新增失败', true); return false;
  }, '新增');
}
function openEditRegCodeModal(i){
  const c = regCodes[i]; if(!c) return;
  const body = `<div class="mb-3"><label class="form-label">注册码</label><div><code class="text-break">${esc(c.code)}</code></div></div>
  <div class="mb-3"><label for="rcMax" class="form-label">可用次数（0 = 不限）</label><input type="number" class="form-control" id="rcMax" min="0" max="100000" value="${esc(String(c.max_uses))}"></div>
  <div class="mb-1"><label for="rcNote" class="form-label">备注</label><input type="text" class="form-control" id="rcNote" maxlength="100" value="${esc(c.note || '')}"></div>`;
  openModal('编辑注册码', body, async ()=>{
    const max_uses = _regCodeMaxUses(); if(max_uses === null) return false;
    const r = await api('/api/reg_codes/update', {code: c.code, max_uses, note: document.getElementById('rcNote').value.trim()});
    if(r && r.ok){ toast('已保存'); loadRegCodes(); return true; }
    toast(r?.error || '保存失败', true); return false;
  });
}
async function toggleRegCode(i, enabled){
  const c = regCodes[i]; if(!c) return;
  const r = await api('/api/reg_codes/toggle', {code: c.code, enabled});
  if(r && r.ok){ toast(enabled ? '已启用' : '已停用'); loadRegCodes(); } else toast(r?.error || '操作失败', true);
}
function delRegCode(i){
  const c = regCodes[i]; if(!c) return;
  confirmModal(`确定删除注册码 ${c.code}？已经用它注册的账号不受影响。`, async ()=>{
    const r = await api('/api/reg_codes/delete', {code: c.code});
    if(r && r.ok){ toast('已删除'); loadRegCodes(); } else toast(r?.error || '删除失败', true);
  });
}

function renderAccount(){
  const un = document.getElementById('accUsername');
  if(!un || !state) return;
  un.textContent = ME;
  document.getElementById('accAdminBadge').innerHTML = IS_ADMIN ? '<span class="badge badge-accent">管理员</span>' : '';
  document.getElementById('accCreated').textContent = (state.my_created || '').replace('T', ' ').slice(0, 19) || '—';
  document.getElementById('accEmail').innerHTML = state.my_email
    ? esc(state.my_email) + ' ' + (state.my_email_verified ? '<span class="badge badge-ok">已验证</span>' : '<span class="badge badge-warn">未验证</span>')
    : '<span class="text-secondary">未绑定</span>';
  document.getElementById('accDeleteZone').innerHTML = IS_ADMIN
    ? '<span class="text-secondary">管理员账号不能删除。</span>'
    : '<button type="button" class="btn btn-danger" onclick="deleteMyAccount()"><i class="bi bi-trash" aria-hidden="true"></i> 删除我的账号</button>';
}

function deleteMyAccount(){
  const phrase = '我确定要删除账号' + ME;
  openModal('删除我的账号',
    `<div class="alert alert-danger py-2" role="alert">此操作无法撤销：你的订阅链接、订阅源、节点、分组、规则和构建记录将被全部删除。</div>
     <div class="mb-3"><label for="m_del_confirm" class="form-label">请输入「${esc(phrase)}」确认删除</label><input type="text" class="form-control" id="m_del_confirm" autocomplete="off" placeholder="${esc(phrase)}"></div>`,
    async ()=>{
      const v = document.getElementById('m_del_confirm').value.trim();
      if(v !== phrase){ toast('确认文字不正确', true); return false; }
      const r = await api('/api/account/delete', {confirm: v});
      if(r && r.ok){ toast('账号已删除'); setTimeout(()=>{ location.href = P + '/'; }, 600); }
      else { toast(r?.error || '删除失败', true); return false; }
    });
}

function delUser(name){
  confirmModal('确定删除账号「' + name + '」？', async ()=>{
    const r = await api('/api/users/delete', {username: name});
    if(r && r.ok){ toast('已删除'); load(); } else toast(r?.error || '删除失败', true);
  });
}

function esc(s){ return String(s||'').replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function themeEffective(mode){
  if(mode==='auto'){ const h=new Date().getHours(); return (h>=6 && h<18) ? 'light' : 'dark'; }
  return mode;
}
function applyThemeMode(snap){
  const root = document.documentElement;
  if(snap) root.classList.add('theme-switching');
  const mode = localStorage.getItem('panelTheme') || 'auto';
  root.setAttribute('data-bs-theme', themeEffective(mode));
  [['themeAuto','auto'],['themeLight','light'],['themeDark','dark']].forEach(([id,m])=>{
    const el=document.getElementById(id); if(el) el.classList.toggle('active', m===mode);
  });
  const ti=document.getElementById('themeCycleIcon');
  if(ti) ti.innerHTML = mode==='auto' ? 'A' : mode==='light' ? '<i class="bi bi-sun" aria-hidden="true"></i>' : '<i class="bi bi-moon" aria-hidden="true"></i>';
  if(snap){
    void root.offsetHeight;
    requestAnimationFrame(()=>{ requestAnimationFrame(()=>{ root.classList.remove('theme-switching'); }); });
  }
}
function setThemeMode(mode){ localStorage.setItem('panelTheme', mode); applyThemeMode(true); }
function cycleTheme(){
  const modes=['auto','light','dark'];
  const cur=localStorage.getItem('panelTheme')||'auto';
  setThemeMode(modes[(modes.indexOf(cur)+1)%3]);
}

const _pgPopupStore = {};
let _pgPopupSeq = 0;
function renderPgSummary(list, title){
  if(!list || !list.length) return '<span class="text-secondary">—</span>';
  const shown = list.slice(0, 3);
  const rest = list.length - shown.length;
  let moreHtml = '';
  if(rest > 0){
    const pid = 'pg_' + (++_pgPopupSeq);
    _pgPopupStore[pid] = {title: title || '', list: list.slice()};
    moreHtml = `<button type="button" class="pg-more-btn" onclick="openPgPopup('${pid}')">+${rest}</button>`;
  }
  return `<span class="pg-summary">${shown.map(g=>`<span class="pg-chip">${esc(g)}</span>`).join('')}${moreHtml}</span>`;
}
function openPgPopup(pid){
  const item = _pgPopupStore[pid];
  if(!item) return;
  const chips = item.list.map(g=>`<span class="pg-chip m-1">${esc(g)}</span>`).join('');
  openModal((item.title ? item.title + ' — ' : '') + (PANEL_LANG === 'en' ? `Policy Groups (${item.list.length})` : `策略组（共 ${item.list.length} 个）`),
    `<div class="d-flex flex-wrap">${chips}</div>`, null, '关闭');
}
function renderCountrySummary(countries, name, owner, sid){
  if(!countries || !countries.length) return '<span class="text-secondary">—</span>';
  const top = countries.slice(0, 3).map(c=>esc(c.code)).join(' · ');
  const rest = countries.length > 3 ? ` +${countries.length - 3}` : '';
  const unit = PANEL_LANG === 'en' ? `${countries.length}` : `${countries.length} 国`;
  return `<button type="button" class="pg-more-btn" onclick="openSrcCountriesModal('${esc(owner)}','${esc(sid)}','${esc(name)}')" title="${esc(countries.map(c=>c.code+':'+c.count).join(', '))}">${unit} · ${top}${rest}</button>`;
}
function openSrcCountriesModal(owner, sid, name){
  const fm = (state.fetch_meta || {})[(owner || ME) + ':' + sid] || {};
  const list = fm.countries || [];
  const rows = list.map(c=>`<tr><td><strong>${esc(countryLabel(c.code))}</strong></td><td class="text-end">${c.count}</td></tr>`).join('');
  openModal((name || sid) + (PANEL_LANG === 'en' ? ' — Country Coverage' : ' — 覆盖国家分布'),
    list.length
      ? `<div class="table-responsive" style="max-height:360px;overflow:auto"><table class="table table-sm mb-0"><thead><tr><th>地区</th><th class="text-end">节点数</th></tr></thead><tbody>${rows}</tbody></table></div>`
      : '<div class="text-secondary">暂无地区分布数据</div>',
    null, '关闭');
}
function renderDeltaBadge(delta){
  if(delta === null || delta === undefined) return '<span class="text-secondary">—</span>';
  if(delta > 0) return `<span class="badge badge-ok">+${delta}</span>`;
  if(delta < 0) return `<span class="badge badge-warn">${delta}</span>`;
  return '<span class="badge badge-muted">0</span>';
}

const COUNTRY_ZH = {'JP':'日本','SG':'新加坡','US':'美国','HK':'香港','TW':'台湾','KR':'韩国','GB':'英国','IN':'印度','DE':'德国','FR':'法国','BR':'巴西','MX':'墨西哥','AE':'阿联酋','CA':'加拿大','AU':'澳大利亚','SA':'沙特','IL':'以色列','IT':'意大利','ES':'西班牙','SE':'瑞典','ZA':'南非','VN':'越南','TH':'泰国','MY':'马来西亚','RU':'俄罗斯','PH':'菲律宾','NG':'尼日利亚','TR':'土耳其','AR':'阿根廷','NL':'荷兰','CL':'智利','CH':'瑞士','CO':'哥伦比亚','ID':'印度尼西亚','GR':'希腊'};
function countryLabel(c){ return c==='NONE' ? '全量' : c + (COUNTRY_ZH[c] || ''); }

function isMine(o){ return !o || o === ME; }
function ownerBadge(o){ return (o && o !== ME) ? ` <span class="badge badge-warn" title="所属用户">${esc(o)}</span>` : ''; }

const selectedNodeIds = new Set();
function toggleNodeSelect(id, checked){
  if(checked) selectedNodeIds.add(id); else selectedNodeIds.delete(id);
  updateNodeBulkBar();
}
function toggleSelectAllNodes(checked){
  document.querySelectorAll('.node-chk').forEach(cb=>{
    cb.checked = checked;
    if(checked) selectedNodeIds.add(cb.value); else selectedNodeIds.delete(cb.value);
  });
  updateNodeBulkBar();
}
function clearNodeSelection(){
  selectedNodeIds.clear();
  document.querySelectorAll('.node-chk').forEach(cb=>{ cb.checked = false; });
  const allCb = document.getElementById('nodeCheckAll');
  if(allCb) allCb.checked = false;
  updateNodeBulkBar();
}
function updateNodeBulkBar(){
  const bar = document.getElementById('nodeBulkBar');
  const cntEl = document.getElementById('nodeBulkCount');
  if(!bar) return;
  const n = selectedNodeIds.size;
  bar.classList.toggle('active', n > 0);
  if(cntEl) cntEl.textContent = PANEL_LANG === 'en' ? `${n} selected` : `已选 ${n} 个`;
}
async function batchPersonalAction(action){
  const ids = [...selectedNodeIds];
  if(!ids.length) return;
  const r = await api('/api/nodes/batch', {ids, action});
  if(r && r.ok){ toast(`已更新 ${r.updated} 个个人节点`); load(); }
  else toast(r?.error || '操作失败', true);
}
function openBatchPersonalGroupModal(){
  const ids = [...selectedNodeIds];
  if(!ids.length) return;
  openModal(`批量调整策略组（已选 ${ids.length} 个个人节点）`,
    `<div class="mb-3"><label for="m_bnode_mode" class="form-label">调整方式</label><select class="form-select" id="m_bnode_mode">
      <option value="set_pgroups">覆盖为所选策略组</option>
      <option value="add_pgroups">追加所选策略组</option>
      <option value="remove_pgroups">从所选策略组移除</option>
    </select></div>
    <div class="mb-2"><label class="form-label">目标策略组</label>${pgCheckboxes('m-bnode-pg', PUBLIC_PGROUPS)}</div>`,
    async ()=>{
      const action = document.getElementById('m_bnode_mode').value;
      const pgroups = checkedValues('m-bnode-pg');
      if(action === 'set_pgroups' && !pgroups.length){ toast('请至少选择一个策略组', true); return false; }
      const r = await api('/api/nodes/batch', {ids, action, pgroups});
      if(r && r.ok){ toast(`已更新 ${r.updated} 个个人节点`); load(); }
      else { toast(r?.error || '更新失败', true); return false; }
    });
}

function render(){
  _pgPopupSeq = 0;
  const brows = state.builtin.map((b, i)=>({...b, _i: i}));
  if(builtinSort.key){
    const k = builtinSort.key;
    brows.sort((a, b)=>{
      const va = k === 'idx' ? a._i : String(a[k] || '');
      const vb = k === 'idx' ? b._i : String(b[k] || '');
      return (typeof va === 'number' ? va - vb : va.localeCompare(vb, 'zh')) * builtinSort.dir;
    });
  }
  document.getElementById('builtinBody').innerHTML = brows.map((b, i)=>`<tr>
    <td>${i+1}</td>
    <td><strong>${esc(b.label)}</strong></td>
    <td><code>${esc(b.match)}</code> ${b.source==='link'?'<span class="badge badge-info">链接</span>':b.source==='builtin'?'<span class="badge badge-muted">内置</span>':'<span class="badge badge-muted">内联</span>'}${b.count?` <span class="text-secondary small">${b.count} 条</span>`:''}</td>
    <td>${esc(b.default)}</td>
    <td>${esc(b.effective)}${b.modified?' <span class="badge badge-warn">自定义</span>':''}${b.live && b.live!==b.effective?' <span class="badge badge-warn">待构建</span>':''}</td>
    <td><button type="button" class="btn btn-outline-primary btn-sm" onclick="openBuiltinModal('${esc(b.key)}')">修改</button></td>
  </tr>`).join('');
  applyBuiltinFilter();

  const mineNodeIds = new Set((state.nodes||[]).filter(n=>isMine(n.owner)).map(n=>n.id));
  for(const id of [...selectedNodeIds]) if(!mineNodeIds.has(id)) selectedNodeIds.delete(id);
  document.getElementById('nodeBody').innerHTML = sortRows(state.nodes, 'node', {
    enabled: n=>n.enabled ? 1 : 0, name: n=>n.name || '', groups: n=>(n.pgroups||[]).join(','),
  }).map((n)=>{
    const pgSummary = renderPgSummary(collapseCountry(n.pgroups || []), n.name);
    const mine = isMine(n.owner);
    const chk = mine ? `<input class="form-check-input node-chk" type="checkbox" value="${esc(n.id)}" aria-label="${esc(n.name)}" ${selectedNodeIds.has(n.id)?'checked':''} onchange="toggleNodeSelect('${esc(n.id)}', this.checked)">` : '';
    return `<tr>
    <td>${chk}</td>
    <td><span class="badge ${mine?'badge-toggle ':''}${n.enabled?'badge-ok':'badge-muted'}"${mine?` onclick="toggleNode('${n.id}', ${!n.enabled})"`:''}>${n.enabled?'启用':'停用'}</span></td>
    <td><strong>${esc(n.name)}</strong>${ownerBadge(n.owner)}</td>
    <td>${pgSummary}</td>
    <td style="white-space:nowrap">${mine?`
      <button type="button" class="btn btn-outline-secondary btn-sm" onclick="openEditNodeModal('${n.id}')"><i class="bi bi-pencil" aria-hidden="true"></i> 编辑</button>
      <button type="button" class="btn btn-outline-danger btn-sm" onclick="delNode('${n.id}')"><i class="bi bi-trash" aria-hidden="true"></i> 删除</button>`:''}
    </td>
  </tr>`;
  }).join('');
  updateNodeBulkBar();

  const srcAnomalyEl = document.getElementById('srcAnomalyZone');
  const failedSrcRows = [];
  const srcRows = state.sources.map((s,i)=>{
    const fm = (state.fetch_meta || {})[(s.owner||ME)+':'+s.id];
    const isErr = s.enabled && fm && fm.ok === false;
    if(isErr) failedSrcRows.push({s, i, fm});
    return {s, i, fm, isErr};
  });
  if(srcAnomalyEl){
    if(failedSrcRows.length){
      srcAnomalyEl.style.display = '';
      srcAnomalyEl.innerHTML = `<div class="anomaly-banner" role="alert">
        ${failedSrcRows.map(({s, i, fm})=>`<div class="anomaly-item">
          <div style="flex:1;min-width:220px">
            <strong class="text-danger">${esc(s.name)}${PANEL_LANG === 'en' ? ' fetch failed' : ' 拉取失败'}</strong>
            <div class="small text-secondary text-break">${esc(fm.error || '拉取失败')}</div>
          </div>
          <div class="d-flex gap-2">
            ${isMine(s.owner)?`<button type="button" class="btn btn-sm btn-danger" onclick="fetchSource(${i}, this)"><i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 重试</button>`:''}
            <button type="button" class="btn btn-sm btn-outline-secondary" onclick="showSourceError('${esc(s.id)}','${esc(s.owner||ME)}')"><i class="bi bi-info-circle" aria-hidden="true"></i> 查看错误</button>
          </div>
        </div>`).join('')}
      </div>`;
    } else {
      srcAnomalyEl.style.display = 'none';
      srcAnomalyEl.innerHTML = '';
    }
  }

  updateBatchSrcPreview();
  document.getElementById('srcBody').innerHTML = sortRows(srcRows, 'src', {
    status: p=> !p.s.enabled ? 0 : (p.isErr ? 2 : 1),
    name: p=>p.s.name || '',
    count: p=> p.fm && p.fm.count != null ? p.fm.count : -1,
    countries: p=> (p.fm && p.fm.countries ? p.fm.countries.length : -1),
    last_ok: p=> (p.fm && p.fm.last_ok_time) || '',
    delta: p=> (p.fm && p.fm.delta !== null && p.fm.delta !== undefined) ? p.fm.delta : -999999,
    groups: p=>(Array.isArray(p.s.pgroups) ? p.s.pgroups : PUBLIC_PGROUPS).join(','),
  }).map(({s, i, fm, isErr})=>{
    const eff = Array.isArray(s.pgroups) ? s.pgroups : PUBLIC_PGROUPS;
    const ordered = [...PUBLIC_PGROUPS, ...eff.filter(g=>!PUBLIC_PGROUPS.includes(g))];
    const shown = ordered.filter(g=>eff.includes(g));
    const pgSummary = renderPgSummary(collapseCountry(shown), s.name);
    const cntCell = fm && fm.count != null ? fm.count : '—';
    const ctryCell = renderCountrySummary(fm && fm.countries, s.name, s.owner||ME, s.id);
    const lastOkCell = fm && fm.last_ok_time ? fmtFetchTime(fm.last_ok_time) : '—';
    const deltaCell = renderDeltaBadge(fm ? fm.delta : null);
    const mine = isMine(s.owner);
    const statusBadge = !s.enabled
      ? `<span class="badge ${mine?'badge-toggle ':''}badge-muted"${mine?` onclick="toggleSrc(${i})"`:''}>停用</span>`
      : isErr
        ? `<span class="badge badge-err badge-toggle" onclick="showSourceError('${esc(s.id)}','${esc(s.owner||ME)}')" title="${esc(fm.error||'')}">拉取失败</span>`
        : `<span class="badge ${mine?'badge-toggle ':''}badge-ok"${mine?` onclick="toggleSrc(${i})"`:''}>正常</span>`;
    const errInline = isErr ? `<div class="small text-danger text-break mt-1">${esc(fm.error || '')}</div>` : '';
    const fetchBtn = mine
      ? (isErr
        ? `<button type="button" class="btn btn-danger btn-sm" onclick="fetchSource(${i}, this)"><i class="bi bi-arrow-clockwise" aria-hidden="true"></i> 重试</button>`
        : `<button type="button" class="btn btn-outline-primary btn-sm" onclick="fetchSource(${i}, this)"><i class="bi bi-cloud-download" aria-hidden="true"></i> 拉取</button>`)
      : '';
    const errBtn = isErr
      ? ` <button type="button" class="btn btn-outline-secondary btn-sm" onclick="showSourceError('${esc(s.id)}','${esc(s.owner||ME)}')"><i class="bi bi-info-circle" aria-hidden="true"></i> 查看错误</button>`
      : '';
    return `<tr>
    <td>${statusBadge}</td>
    <td><strong>${esc(s.name)}</strong>${ownerBadge(s.owner)}${errInline}</td>
    <td>${cntCell}</td>
    <td>${ctryCell}</td>
    <td style="white-space:nowrap">${lastOkCell}</td>
    <td>${deltaCell}</td>
    <td>${pgSummary}</td>
    <td style="white-space:nowrap">
      ${fetchBtn}${errBtn}
      <button type="button" class="btn btn-outline-info btn-sm" onclick="window.open(P+'/airport?id='+encodeURIComponent(state.sources[${i}].id),'_blank')"><i class="bi bi-eye" aria-hidden="true"></i> 查看</button>
      ${mine?`<button type="button" class="btn btn-outline-secondary btn-sm" onclick="openEditSrcModal(${i})"><i class="bi bi-pencil" aria-hidden="true"></i> 编辑</button>
      <button type="button" class="btn btn-outline-danger btn-sm" onclick="delSrc(${i})"><i class="bi bi-trash" aria-hidden="true"></i> 删除</button>`:''}
    </td>
  </tr>`;
  }).join('');

  document.getElementById('ruleBody').innerHTML = sortRows(state.rules.map((r,i)=>({r, i})), 'rule', {
    enabled: p=>p.r.enabled ? 1 : 0, type: p=>p.r.type || '', value: p=>p.r.value || '',
    target: p=>p.r.target || '', comment: p=>p.r.comment || '',
  }).map(({r, i})=>{
    const mine = isMine(r.owner);
    return `<tr>
    <td><span class="badge ${mine?'badge-toggle ':''}${r.enabled?'badge-ok':'badge-muted'}"${mine?` onclick="toggleRule(${i})"`:''}>${r.enabled?'启用':'停用'}</span></td>
    <td><code>${esc(r.type)}</code></td>
    <td><code>${esc(r.value)}</code>${ownerBadge(r.owner)}</td>
    <td><strong>${esc(r.target)}</strong></td>
    <td class="text-secondary">${esc(r.comment)}</td>
    <td style="white-space:nowrap">${mine?`
      <button type="button" class="btn btn-outline-secondary btn-sm" title="上移" aria-label="上移" onclick="moveRule(${i},-1)"><i class="bi bi-arrow-up" aria-hidden="true"></i></button>
      <button type="button" class="btn btn-outline-secondary btn-sm" title="下移" aria-label="下移" onclick="moveRule(${i},1)"><i class="bi bi-arrow-down" aria-hidden="true"></i></button>
      <button type="button" class="btn btn-outline-secondary btn-sm" onclick="openEditRuleModal(${i})"><i class="bi bi-pencil" aria-hidden="true"></i> 编辑</button>
      <button type="button" class="btn btn-outline-danger btn-sm" onclick="delRule(${i})"><i class="bi bi-trash" aria-hidden="true"></i> 删除</button>`:''}
    </td>
  </tr>`;}).join('');
  applyPersonalFilter();
}

function fmtFetchTime(iso){
  if(!iso) return '—';
  const d = new Date(iso);
  if(isNaN(d)) return '—';
  const p = n => String(n).padStart(2,'0');
  return `${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
async function fetchSource(i, btn){
  const s = state.sources[i];
  if(!s) return;
  btn.disabled = true;
  const old = btn.innerHTML;
  btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> 拉取中';
  const r = await api('/api/sources/fetch', {id: s.id});
  btn.disabled = false;
  btn.innerHTML = old;
  if(r && r.ok){ toast(`「${s.name}」已拉取 ${r.count} 个节点，构建后发布到订阅`); load(); }
  else { toast(`「${s.name}」拉取失败：${r?.error||'未知错误'}`, true); load(); }
}
async function saveSources(){
  const r = await api('/api/sources', {sources: state.sources});
  if(r && r.ok){ toast('订阅列表已保存'); render(); } else toast(r?.error||'保存失败', true);
}
async function saveRules(){
  const r = await api('/api/rules', {rules: state.rules});
  if(r && r.ok){ toast('规则已保存'); render(); return true; }
  toast(r?.error||'保存失败', true);
  return false;
}

function srcFormHTML(s){
  s = s || {};
  const eff = Array.isArray(s.pgroups) ? s.pgroups : PUBLIC_PGROUPS;
  return `<div class="small text-secondary mb-2">影响链路：该机场来源拉取的节点将按此默认加入策略组，构建发布后写入订阅。</div>
  <div class="mb-3"><label for="m_s_name" class="form-label">订阅名称</label><input type="text" class="form-control" id="m_s_name" value="${esc(s.name||'')}" placeholder="如: 新订阅"></div>
  <div class="mb-3"><label for="m_s_url" class="form-label">订阅链接</label><input type="text" class="form-control" id="m_s_url" value="${esc(s.url||'')}" placeholder="https://..."></div>
  <div class="mb-3"><div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" id="m_s_enabled" ${s.enabled!==false?'checked':''}><label class="form-check-label" for="m_s_enabled">启用该订阅源</label></div>
  ${IS_ADMIN ? `<div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" id="m_s_ins" ${s.insecure?'checked':''}><label class="form-check-label" for="m_s_ins">跳过证书</label></div>` : ''}</div>
  <div class="mb-3"><label class="form-label">加入的策略组（该源节点默认加入）</label>${pgCheckboxes('m-s-pg', eff)}</div>`;
}
function readSrcForm(){
  return {name: document.getElementById('m_s_name').value.trim(),
          url: document.getElementById('m_s_url').value.trim(),
          enabled: document.getElementById('m_s_enabled').checked,
          insecure: document.getElementById('m_s_ins')?.checked || false,
          pgroups: checkedValues('m-s-pg')};
}
function normSrcPgroups(rec, pg){
  if(pg.length === PUBLIC_PGROUPS.length && PUBLIC_PGROUPS.every(g=>pg.includes(g))) delete rec.pgroups;
  else rec.pgroups = pg;
}
function openAddSourceModal(){
  openModal('添加订阅源', srcFormHTML(null), async ()=>{
    const f = readSrcForm();
    if(!f.name || !f.url){ toast('请填写名称和订阅地址', true); return false; }
    const rec = {id:'sub_'+Date.now(), name:f.name, url:f.url, ai:false, insecure:f.insecure, enabled:f.enabled};
    normSrcPgroups(rec, f.pgroups);
    state.sources.push(rec);
    saveSources();
  }, '添加');
}
function _cleanBatchUrl(raw){
  let u = String(raw || '').trim();
  while(u && '([{'.includes(u[0])) u = u.slice(1);
  u = u.replace(/[:;,。]+$/, '');
  for(const [op, cl] of [['(',')'],['[',']'],['{','}']]){
    while(u.endsWith(cl) && u.split(cl).length - 1 > u.split(op).length - 1) u = u.slice(0, -1);
  }
  u = u.replace(/[:;,。]+$/, '');
  if(!/^https?:\/\//i.test(u) || /\s/.test(u)) return null;
  u = u.replace(/^https?:\/\//i, m=>m.toLowerCase());
  try{
    const parsed = new URL(u);
    if((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) return null;
    return u;
  }catch(e){ return null; }
}
function parseBatchSourceLinks(raw){
  const text = String(raw || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const items = [], seen = new Set();
  let invalid = 0, dupInBatch = 0;
  for(const rawLine of text.split('\n')){
    const line = rawLine.trim();
    if(!line) continue;
    const m = line.match(/^([^,，;；|\s][^,，;；|]{0,40}?)\s*[:：]\s*(https?:\/\/\S+)$/i);
    if(m){
      const left = m[1].trim(), right = m[2].trim();
      if(!/https?:\/\//i.test(left) && !/[,，;；：、|\s]|:(?=https?:\/\/)/i.test(right)){
        const cleaned = _cleanBatchUrl(right);
        if(cleaned){
          if(seen.has(cleaned)) dupInBatch++;
          else { seen.add(cleaned); items.push({name: left.slice(0, 40), url: cleaned}); }
          continue;
        }
      }
    }
    const norm = line.replace(/:+(?=https?:\/\/)/ig, '\n');
    for(const tok of norm.split(/[\s,，;；：、|"'<>（）【】\[\]]+/)){
      const t = tok.trim();
      if(!t) continue;
      const cleaned = _cleanBatchUrl(t);
      if(!cleaned){ invalid++; continue; }
      if(seen.has(cleaned)){ dupInBatch++; continue; }
      seen.add(cleaned);
      items.push({name: '', url: cleaned});
    }
  }
  return {items, invalid, dupInBatch};
}
function updateBatchSrcPreview(){
  const inp = document.getElementById('batchSrcInput');
  const cntEl = document.getElementById('batchSrcCount');
  const prevEl = document.getElementById('batchSrcPreview');
  if(!inp || !cntEl || !prevEl) return;
  const parsed = parseBatchSourceLinks(inp.value);
  const existing = new Set((state.sources || []).filter(s=>isMine(s.owner)).map(s=>s.url));
  const dupExisting = parsed.items.filter(it=>existing.has(it.url)).length;
  const newCount = parsed.items.length - dupExisting;
  cntEl.className = 'badge ' + (parsed.items.length ? 'badge-ok' : 'badge-muted');
  cntEl.textContent = PANEL_LANG === 'en' ? `${parsed.items.length} links detected` : `已识别 ${parsed.items.length} 个链接`;
  if(!inp.value.trim()){ prevEl.textContent = ''; return; }
  const parts = [];
  parts.push(PANEL_LANG === 'en' ? `New: ${newCount}` : `可新增 ${newCount} 个`);
  if(dupExisting) parts.push(PANEL_LANG === 'en' ? `Existing dup: ${dupExisting}` : `已存在重复 ${dupExisting} 个`);
  if(parsed.dupInBatch) parts.push(PANEL_LANG === 'en' ? `Input dup: ${parsed.dupInBatch}` : `输入重复 ${parsed.dupInBatch} 个`);
  if(parsed.invalid) parts.push(PANEL_LANG === 'en' ? `Ignored invalid: ${parsed.invalid}` : `忽略非链接 ${parsed.invalid} 项`);
  prevEl.textContent = parts.join(' · ');
}
function clearBatchSrcInput(){
  const inp = document.getElementById('batchSrcInput');
  if(inp) inp.value = '';
  updateBatchSrcPreview();
}
async function batchAddSources(){
  const inp = document.getElementById('batchSrcInput');
  const btn = document.getElementById('btnBatchAddSrc');
  const text = inp ? inp.value : '';
  if(!text.trim()){ toast('请先粘贴至少一个机场订阅链接', true); return; }
  if(btn) btn.disabled = true;
  try{
    const r = await api('/api/sources/batch_add', {text});
    if(r && r.ok){
      if(inp) inp.value = '';
      updateBatchSrcPreview();
      let msg = PANEL_LANG === 'en'
        ? `Batch added ${r.added_count} airport(s) (joined all policy groups)`
        : `已批量添加 ${r.added_count} 个机场订阅（默认进入所有策略组）`;
      if(r.skipped_dup){
        msg += PANEL_LANG === 'en' ? `, skipped ${r.skipped_dup} duplicate(s)` : `，跳过 ${r.skipped_dup} 个重复`;
      }
      toast(msg);
      await load();
    } else if(r){
      toast(r.error || '批量添加失败', true);
    }
  } finally {
    if(btn) btn.disabled = false;
  }
}
function openEditSrcModal(i){
  openModal('编辑订阅源', srcFormHTML(state.sources[i]), async ()=>{
    const f = readSrcForm();
    if(!f.name || !f.url){ toast('请填写名称和订阅地址', true); return false; }
    const rec = state.sources[i];
    rec.name = f.name; rec.url = f.url; rec.insecure = f.insecure; rec.enabled = f.enabled;
    normSrcPgroups(rec, f.pgroups);
    saveSources();
  });
}
function toggleSrc(i){ state.sources[i].enabled = !state.sources[i].enabled; saveSources(); }
function delSrc(i){
  confirmModal('确定删除该订阅源？', async ()=>{ state.sources.splice(i,1); saveSources(); });
}

let groupState = {groups: []};
async function loadGroups(){
  const d = await api('/api/groups');
  if(!d) return;
  groupState = d;
  renderGroups();
}
function srcEffPgroups(s){
  return Array.isArray(s.pgroups) ? s.pgroups : PUBLIC_PGROUPS;
}
function renderGroups(){
  const raw = (groupState.groups || []).map((g,i)=>({...g, _i: i}));
  const visBadge = v => v === 'public'
    ? '<span class="badge badge-accent">公共</span>'
    : '<span class="badge badge-muted">私有</span>';
  const items = [];
  const countrySeen = new Set();
  raw.forEach(g=>{
    if(COUNTRY_GROUPS.includes(g.name)){
      const key = g.owner || ME;
      if(countrySeen.has(key)) return;
      countrySeen.add(key);
      const cgs = raw.filter(x=>COUNTRY_GROUPS.includes(x.name) && (x.owner || ME) === key);
      const _sos = cgs.map(x=>x.sort_order).filter(v=>typeof v === 'number');
      items.push({country: true, g, cgs, _i: g._i,
        sort_order: _sos.length ? Math.min(..._sos) : 0,
        sort_disp: _sos.length ? (Math.min(..._sos) === Math.max(..._sos) ? String(_sos[0]) : Math.min(..._sos) + '-' + Math.max(..._sos)) : '',
        name: '国家分组',
        type: [...new Set(cgs.map(x=>x.type))].length === 1 ? cgs[0].type : '多种',
        visibility: cgs.every(x=>x.visibility === 'public') ? 'public' : 'private'});
      return;
    }
    items.push({country: false, g, _i: g._i, sort_order: (typeof g.sort_order === 'number' ? g.sort_order : 0), sort_disp: (typeof g.sort_order === 'number' ? String(g.sort_order) : ''), name: g.name || '', type: g.type || '', visibility: g.visibility || ''});
  });
  items.forEach((it,i)=>{ it.rank = i + 1; });
  const sorted = sortRows(items, 'group', {
    idx: it=>it.rank, name: it=>it.name, type: it=>it.type, visibility: it=>it.visibility, sortorder: it=>it.sort_order,
  });
  const rows = sorted.map(it=>{
    const g = it.g;
    const mine = isMine(g.owner);
    if(it.country){
      const ops = mine
        ? `<button type="button" class="btn btn-outline-secondary btn-sm me-1" onclick="openEditCountryModal()"><i class="bi bi-pencil" aria-hidden="true"></i> 编辑</button><button type="button" class="btn btn-outline-danger btn-sm" onclick="delCountryGroups()"><i class="bi bi-trash" aria-hidden="true"></i> 删除</button>`
        : '';
      return `<tr>
        <td>${it.rank}</td>
        <td><strong>国家分组</strong>${ownerBadge(g.owner)}</td>
        <td><code>${esc(it.type)}</code></td>
        <td>${visBadge(it.visibility)}</td>
        <td>${esc(it.sort_disp)}</td>
        <td>${ops}</td>
      </tr>`;
    }
    const ops = mine
      ? `<button type="button" class="btn btn-outline-secondary btn-sm me-1" onclick="openEditGroupModal(${it._i})"><i class="bi bi-pencil" aria-hidden="true"></i> 编辑</button><button type="button" class="btn btn-outline-danger btn-sm" onclick="delGroup(${it._i})"><i class="bi bi-trash" aria-hidden="true"></i> 删除</button>`
      : '';
    return `<tr>
      <td>${it.rank}</td>
      <td><strong>${esc(g.name)}</strong>${ownerBadge(g.owner)}</td>
      <td><code>${esc(g.type)}</code></td>
      <td>${visBadge(g.visibility)}</td>
      <td>${esc(it.sort_disp)}</td>
      <td>${ops}</td>
    </tr>`;
  });
  document.getElementById('groupBody').innerHTML = rows.join('');
}
function myCountryGroups(){
  return (groupState.groups||[]).filter(g=>COUNTRY_GROUPS.includes(g.name) && isMine(g.owner));
}
function openEditCountryModal(){
  const cgs = myCountryGroups();
  if(!cgs.length){ toast('国家分组不存在', true); return; }
  const g0 = cgs[0];
  const visField = IS_ADMIN
    ? `<div class="mb-3"><label for="m_c_vis" class="form-label">属性</label><select class="form-select" id="m_c_vis">
         <option value="private" ${g0.visibility !== 'public' ? 'selected' : ''}>私有（只有自己）</option>
         <option value="public" ${g0.visibility === 'public' ? 'selected' : ''}>公共（新用户注册时自动获得）</option></select></div>`
    : '';
  openModal('编辑国家分组（共 ' + cgs.length + ' 个国家组，统一设置）',
    `<div class="mb-3"><label for="m_c_type" class="form-label">类型</label><select class="form-select" id="m_c_type">
       <option value="select" ${g0.type === 'select' ? 'selected' : ''}>select（手动选）</option>
       <option value="url-test" ${g0.type === 'url-test' ? 'selected' : ''}>url-test（自动测速）</option>
       <option value="fallback" ${g0.type === 'fallback' ? 'selected' : ''}>fallback（故障转移）</option></select></div>
     ${visField}
     <div class="mb-3"><label for="m_c_interval" class="form-label">测速间隔秒（可选，url-test/fallback）</label><input type="text" class="form-control" id="m_c_interval" value="${g0.interval ? g0.interval : ''}" placeholder="默认 180 / 300"></div>
     <div class="mb-3"><label for="m_c_tolerance" class="form-label">容差（可选，url-test）</label><input type="text" class="form-control" id="m_c_tolerance" value="${g0.tolerance ? g0.tolerance : ''}" placeholder="默认 25"></div>
     <div class="mb-3"><label for="m_c_sort" class="form-label">序号（起始号，之后依次递增）</label><input type="number" min="1" class="form-control" id="m_c_sort" value="${Math.min(...cgs.map(x=>x.sort_order || 9999))}"></div>
     <div class="small text-secondary">每个国家组的地区过滤保持不变；这里只统一修改类型、测速参数${IS_ADMIN ? '与属性' : ''}。</div>`,
    async ()=>{
      const type = document.getElementById('m_c_type').value;
      const interval = document.getElementById('m_c_interval').value.trim();
      const tolerance = document.getElementById('m_c_tolerance').value.trim();
      const visEl = document.getElementById('m_c_vis');
      const sortStart = parseInt(document.getElementById('m_c_sort').value, 10);
      let sortIdx = 0;
      for(const g of cgs){
        const body = {old_name: g.name, name: g.name, type, region: g.region || '',
          prefix: (g.prefix||[]).join(','), include_country: g.include_country || '',
          suffix: (g.suffix||[]).join(','), wide: !!g.wide};
        if(sortStart >= 1) body.sort_order = sortStart + (sortIdx++);
        if(visEl) body.visibility = visEl.value;
        else if(g.visibility) body.visibility = g.visibility;
        if(interval) body.interval = interval;
        if(tolerance) body.tolerance = tolerance;
        const r = await api('/api/groups/update', body);
        if(!r || !r.ok){ toast((r && r.error) || '保存失败', true); return false; }
      }
      toast('国家分组已保存'); load(); loadGroups();
    }, '保存');
}
function delCountryGroups(){
  const cgs = myCountryGroups();
  confirmModal('确定删除全部 ' + cgs.length + ' 个国家分组？相关订阅源与个人节点的国家组归属会一并清除。', async ()=>{
    for(const g of cgs){
      const r = await api('/api/groups/delete', {name: g.name});
      if(!r || !r.ok){ toast((r && r.error) || '删除失败', true); return; }
    }
    toast('已删除'); load(); loadGroups();
  });
}
function groupModalHtml(g){
  const visField = IS_ADMIN
    ? `<div class="mb-3"><label for="m_g_vis" class="form-label">属性</label><select class="form-select" id="m_g_vis">
         <option value="private" ${!g || g.visibility !== 'public' ? 'selected' : ''}>私有（只有自己）</option>
         <option value="public" ${g && g.visibility === 'public' ? 'selected' : ''}>公共（新用户注册时自动获得）</option></select></div>`
    : '';
  return `<div class="mb-3"><label for="m_g_name" class="form-label">组名</label><input type="text" class="form-control" id="m_g_name" value="${g ? esc(g.name) : ''}" placeholder="如: 游戏加速"></div>
     <div class="mb-3"><label for="m_g_sort" class="form-label">序号（排序，数字越小越靠前）</label><input type="number" min="1" class="form-control" id="m_g_sort" value="${g && g.sort_order ? g.sort_order : ''}" placeholder="留空自动排到最后"></div>
     <div class="mb-3"><label for="m_g_type" class="form-label">类型</label><select class="form-select" id="m_g_type">
       <option value="select" ${!g || g.type === 'select' ? 'selected' : ''}>select（手动选）</option>
       <option value="url-test" ${g && g.type === 'url-test' ? 'selected' : ''}>url-test（自动测速）</option>
       <option value="fallback" ${g && g.type === 'fallback' ? 'selected' : ''}>fallback（故障转移）</option></select></div>
     ${visField}
     <div class="mb-3 form-check"><input type="checkbox" class="form-check-input" id="m_g_inc_country" ${!g || g.include_country !== 'none' ? 'checked' : ''}><label class="form-check-label" for="m_g_inc_country">包含国家分组（成员后引用全部国家分组）</label></div>
     <div class="mb-3"><label for="m_g_prefix" class="form-label">前置引用（逗号分隔，可填组名/DIRECT/REJECT，如: 专线自动选择，故障转移）</label><input type="text" class="form-control" id="m_g_prefix" value="${g ? esc((g.prefix||[]).join(',')) : ''}"></div>
     <div class="mb-3"><label for="m_g_suffix" class="form-label">后置引用（逗号分隔，如: DIRECT）</label><input type="text" class="form-control" id="m_g_suffix" value="${g ? esc((g.suffix||[]).join(',')) : ''}"></div>
     <div class="mb-3"><label for="m_g_interval" class="form-label">测速间隔秒（可选，url-test/fallback）</label><input type="text" class="form-control" id="m_g_interval" value="${g && g.interval ? g.interval : ''}" placeholder="默认 180 / 300"></div>
     <div class="mb-3"><label for="m_g_tolerance" class="form-label">容差（可选，url-test）</label><input type="text" class="form-control" id="m_g_tolerance" value="${g && g.tolerance ? g.tolerance : ''}" placeholder="默认 25"></div>`;
}
function groupModalBody(g){
  const body = {name: document.getElementById('m_g_name').value.trim(),
    type: document.getElementById('m_g_type').value,
    region: g ? (g.region || '') : '',
    prefix: document.getElementById('m_g_prefix').value,
    include_country: document.getElementById('m_g_inc_country').checked ? '' : 'none',
    suffix: document.getElementById('m_g_suffix').value,
    wide: false};
  const vis = document.getElementById('m_g_vis');
  if(vis) body.visibility = vis.value;
  const interval = document.getElementById('m_g_interval').value.trim();
  const tolerance = document.getElementById('m_g_tolerance').value.trim();
  if(interval) body.interval = interval;
  if(tolerance) body.tolerance = tolerance;
  const sortEl = document.getElementById('m_g_sort');
  if(sortEl && sortEl.value.trim()) body.sort_order = sortEl.value.trim();
  return body;
}
function openAddGroupModal(){
  openModal('新建分组', groupModalHtml(null), async ()=>{
    const body = groupModalBody(null);
    if(!body.name){ toast('请填写组名', true); return false; }
    const r = await api('/api/groups/add', body);
    if(r && r.ok){ toast('分组已新建，刷新页面后可在各处勾选'); loadGroups(); }
    else { toast(r?.error||'新建失败', true); return false; }
  }, '新建');
}
function openEditGroupModal(idx){
  const g = (groupState.groups||[])[idx];
  if(!g || !isMine(g.owner)){ toast('分组不存在', true); return; }
  const name = g.name;
  openModal('编辑分组 — ' + name, groupModalHtml(g), async ()=>{
    const body = groupModalBody(g);
    if(!body.name){ toast('请填写组名', true); return false; }
    body.old_name = name;
    const r = await api('/api/groups/update', body);
    if(r && r.ok){ toast('分组已保存'); load(); loadGroups(); }
    else { toast(r?.error||'保存失败', true); return false; }
  }, '保存');
}
function delGroup(idx){
  const g = (groupState.groups||[])[idx];
  if(!g || !isMine(g.owner)){ toast('分组不存在', true); return; }
  const name = g.name;
  confirmModal('确定删除分组「'+name+'」？相关订阅源与个人节点的该组归属会一并清除，指向它的规则构建时会自动改走漏网之鱼。', async ()=>{
    const r = await api('/api/groups/delete', {name});
    if(r && r.ok){ toast('已删除'); load(); loadGroups(); } else toast(r?.error||'删除失败', true);
  });
}

function openAddNodeModal(){
  openModal('添加个人节点',
    `<div class="mb-3"><label for="m_n_link" class="form-label">节点链接</label><input type="text" class="form-control font-monospace" id="m_n_link" placeholder="粘贴 vless:// / vmess:// / trojan:// / ss:// / hysteria2:// 链接"></div>
     <div class="mb-3"><label for="m_n_name" class="form-label">名称（留空用链接里的名字）</label><input type="text" class="form-control" id="m_n_name"></div>
     <div class="mb-3"><label class="form-label">加入的策略组</label>${pgCheckboxes('m-n-pg', PUBLIC_PGROUPS)}</div>`,
    async ()=>{
      const link=document.getElementById('m_n_link').value.trim();
      const name=document.getElementById('m_n_name').value.trim();
      const pgroups=checkedValues('m-n-pg');
      if(!link){ toast('请粘贴一条 V2Ray 链接', true); return false; }
      if(!pgroups.length){ toast('请至少选择一个策略组', true); return false; }
      const r = await api('/api/nodes/add', {link, name, groups:['full'], pgroups});
      if(r && r.ok){
        const pv=document.getElementById('nodePreview');
        pv.style.display='block'; pv.textContent='已转换为 Clash 节点：\n' + r.yaml;
        toast('个人节点已添加：' + r.node.name);
        load();
      } else { toast(r?.error||'添加失败', true); return false; }
    }, '添加');
}
function openEditNodeModal(id){
  const n = state.nodes.find(x=>x.id===id);
  if(!n) return;
  openModal('编辑个人节点 — ' + n.name,
    `<div class="mb-3"><label class="form-label">名称</label><input type="text" class="form-control" value="${esc(n.name)}" readonly></div>
     <div class="mb-3"><label class="form-label">协议</label><input type="text" class="form-control" value="${esc(n.type)}" readonly></div>
     <div class="mb-3"><label class="form-label">服务器</label><input type="text" class="form-control" value="${esc(n.server)}" readonly></div>
     <div class="mb-3"><label class="form-label">端口</label><input type="text" class="form-control" value="${esc(n.port)}" readonly></div>
     <div class="mb-3"><label class="form-label">加入的策略组</label>${pgCheckboxes('m-node-pg', n.pgroups)}</div>`,
    async ()=>{
      const pgroups=checkedValues('m-node-pg');
      if(!pgroups.length){ toast('至少要加入一个策略组', true); return false; }
      const r = await api('/api/nodes/pgroups', {id, pgroups});
      if(r && r.ok){ toast('已更新'); load(); } else { toast(r?.error||'更新失败', true); return false; }
    });
}
function openBuiltinModal(key){
  const b = (state.builtin||[]).find(x=>x.key===key);
  if(!b){ toast('规则不存在', true); return; }
  const opts = sel => TARGETS.map(t=>`<option value="${esc(t)}" ${t===sel?'selected':''}>${esc(t)}</option>`).join('');
  const defField = IS_ADMIN
    ? `<div class="mb-3"><label for="m_b_default" class="form-label">默认分组（管理员）</label><select class="form-select" id="m_b_default">${opts(b.default)}</select><div class="form-text">改默认分组对全部用户生效。</div></div>`
    : '';
  openModal('修改内置规则 — ' + b.label,
    `<div class="mb-3"><label class="form-label">规则</label><div><strong>${esc(b.label)}</strong> <code>${esc(b.match)}</code></div></div>
     <div class="mb-3"><label for="m_b_target" class="form-label">当前分组</label><select class="form-select" id="m_b_target">${opts(b.effective)}</select></div>
     ${defField}`,
    async ()=>{
      const target = document.getElementById('m_b_target').value;
      if(target !== b.effective){
        const r = await api('/api/overrides/set', {key, target});
        if(!r || !r.ok){ toast((r && r.error) || '保存失败', true); return false; }
      }
      const defEl = document.getElementById('m_b_default');
      if(defEl && defEl.value !== b.default){
        const r2 = await api('/api/overrides/default', {key, target: defEl.value});
        if(!r2 || !r2.ok){ toast((r2 && r2.error) || '保存默认分组失败', true); return false; }
      }
      toast('已保存，构建后生效'); load();
    }, '保存');
}
async function refreshRules(){
  openModal('更新规则', '<div class="text-center py-4"><div class="spinner-border" role="status"></div><div class="mt-2 text-secondary">正在拉取规则文件并检测全部链接规则集，请稍候…</div></div>', null, '关闭');
  const r = await api('/api/rules/refresh', {});
  if(!r || r.error){ document.getElementById('modalBody').innerHTML = '<div class="alert alert-danger" role="alert">更新失败：' + esc((r && r.error) || '无响应') + '</div>'; return; }
  const fileRows = (r.files||[]).map(f=>`<tr><td>${esc(f.file)}</td><td>${f.ok ? '<span class="badge badge-ok">已更新</span>' : '<span class="badge badge-warn">沿用旧快照</span>'}</td><td class="small text-secondary">${esc(f.msg||'')}</td></tr>`).join('');
  const bad = (r.links||[]).filter(x=>!x.ok);
  const linkRows = (r.links||[]).map(x=>`<tr><td>${esc(x.name)}</td><td>${x.ok ? '<span class="badge badge-ok">正常</span>' : '<span class="badge badge-err">失效</span>'}</td><td class="small text-secondary">${esc(x.detail||'')}</td></tr>`).join('');
  document.getElementById('modalBody').innerHTML =
    `<div class="alert ${r.ok ? 'alert-success' : 'alert-warning'} py-2">规则文件已刷新并重新构建发布。链接规则集共 ${(r.links||[]).length} 个，失效 ${bad.length} 个。链接类规则由客户端每天自动拉取最新内容，这里检测的是链接本身是否可用。</div>
     <h3 class="h6 mt-3">面板拉取的规则文件</h3><div class="table-responsive"><table class="table table-sm"><tbody>${fileRows}</tbody></table></div>
     <h3 class="h6 mt-3">链接规则集检测</h3><div class="table-responsive" style="max-height:320px;overflow:auto"><table class="table table-sm"><tbody>${linkRows}</tbody></table></div>`;
  load();
}
function resetAllOverrides(){
  confirmModal('确定把全部内置规则恢复默认吗？', async ()=>{
    const r = await api('/api/overrides/reset', {all: true});
    if(r && r.ok){ toast('已全部恢复默认'); load(); } else { toast(r?.error||'操作失败', true); load(); }
  });
}
async function toggleNode(id, enabled){
  const r = await api('/api/nodes/toggle', {id, enabled});
  if(r && r.ok){ toast(enabled?'已启用':'已停用'); load(); } else toast(r?.error||'操作失败', true);
}
function delNode(id){
  confirmModal('确定删除该个人节点？', async ()=>{
    const r = await api('/api/nodes/delete', {id});
    if(r && r.ok){ toast('已删除'); load(); } else toast(r?.error||'删除失败', true);
  });
}

let upnodes = [];
const selectedUpIds = new Set();
async function loadUpnodes(){
  const d = await api('/api/upstream_nodes');
  if(!d) return;
  upnodes = d.nodes || [];
  const validIds = new Set(upnodes.filter(n=>isMine(n.owner)).map(n=>n.id));
  for(const id of [...selectedUpIds]) if(!validIds.has(id)) selectedUpIds.delete(id);
  const srcSel = document.getElementById('upSource');
  const curSrc = srcSel.value;
  const srcCounts = {};
  upnodes.forEach(n=>{ srcCounts[n.tag] = (srcCounts[n.tag]||0) + 1; });
  const srcTags = [...new Set(upnodes.map(n=>n.tag))];
  srcSel.innerHTML = '<option value="all">全部来源</option>' + srcTags.map(t=>`<option value="${esc(t)}">${esc(t)}（${srcCounts[t]}）</option>`).join('');
  srcSel.value = srcTags.includes(curSrc) ? curSrc : 'all';
  const ctrySel = document.getElementById('upCountry');
  const curCtry = ctrySel.value;
  const ctryCounts = {};
  upnodes.forEach(n=>{ const c = n.region || 'NONE'; ctryCounts[c] = (ctryCounts[c]||0) + 1; });
  const ctryCodes = Object.keys(ctryCounts).sort((a,b)=>ctryCounts[b]-ctryCounts[a]);
  ctrySel.innerHTML = '<option value="all">全部国家</option>' + ctryCodes.map(c=>`<option value="${esc(c)}">${esc(countryLabel(c))}（${ctryCounts[c]}）</option>`).join('');
  ctrySel.value = ctryCodes.includes(curCtry) ? curCtry : 'all';
  const st = d.stats || {};
  document.getElementById('upStats').textContent =
    `共 ${upnodes.length} 个节点 · 已停用 ${upnodes.filter(n=>!n.enabled).length} 个 · 已修改 ${upnodes.filter(n=>n.overridden).length} 个 · 快照 ${st.snapshots||0} 个订阅源 / ${st.raw||0} 条原始记录（其中香港 ${st.hk||0} 个、广告词 ${st.badword||0}、重复 ${st.dup||0}）`;
  renderUpnodes();
}
function upDisplayRegion(n){
  return n.region || '全量';
}
function renderUpnodes(){
  upnodes = sortRows(upnodes, 'up', {
    enabled: n=>n.enabled ? 1 : 0, name: n=>n.name || '', type: n=>n.type || '',
    region: n=>upDisplayRegion(n), groups: n=>(n.pgroups||[]).join(','),
  });
  document.getElementById('upBody').innerHTML = upnodes.map((n)=>{
    const pgSummary = renderPgSummary(collapseCountry(n.pgroups || []), n.name);
    const mine = isMine(n.owner);
    const chk = mine ? `<input class="form-check-input up-chk" type="checkbox" value="${esc(n.id)}" aria-label="${esc(n.name)}" ${selectedUpIds.has(n.id)?'checked':''} onchange="toggleUpSelect('${esc(n.id)}', this.checked)">` : '';
    return `<tr class="up-row" data-id="${esc(n.id)}">
    <td>${chk}</td>
    <td><span class="badge ${mine?'badge-toggle ':''}${n.enabled?'badge-ok':'badge-muted'}"${mine?` onclick="toggleUpnode('${n.id}', ${!n.enabled})"`:''}>${n.enabled?'启用':'停用'}</span></td>
    <td><strong>${esc(n.name)}</strong>${ownerBadge(n.owner)}${n.overridden?' <span class="badge badge-warn">已修改</span>':''}</td>
    <td><code>${esc(n.type)}</code></td>
    <td>${esc(upDisplayRegion(n))}${n.overridden && n.auto_region ? ` <span class="text-secondary small">(自动:${esc(n.auto_region)})</span>` : ''}</td>
    <td>${pgSummary}</td>
    <td style="white-space:nowrap">${mine?`<button type="button" class="btn btn-outline-secondary btn-sm" onclick="openEditUpModal('${n.id}')"><i class="bi bi-pencil" aria-hidden="true"></i> 编辑</button> <button type="button" class="btn ${n.enabled?'btn-outline-danger':'btn-outline-success'} btn-sm" onclick="toggleUpnode('${n.id}', ${!n.enabled})">${n.enabled?'禁用':'启用'}</button>`:''}</td>
  </tr>`;
  }).join('');
  applyUpFilter();
}
function applyUpFilter(){
  const kw=(document.getElementById('upFilter').value||'').trim().toLowerCase();
  const st=document.getElementById('upStatus').value;
  const src=document.getElementById('upSource').value;
  const ctry=document.getElementById('upCountry').value;
  let shown=0;
  document.querySelectorAll('#upBody tr.up-row').forEach((tr, i)=>{
    const n=upnodes[i];
    if(!n){ tr.style.display='none'; return; }
    const hitKw=!kw || [n.name, n.server, n.type, n.tag].join(' ').toLowerCase().includes(kw);
    const hitSt=st==='all' || (st==='enabled' && n.enabled) || (st==='disabled' && !n.enabled) || (st==='modified' && n.overridden);
    const hitSrc=src==='all' || n.tag===src;
    const hitCtry=ctry==='all' || (ctry==='NONE' ? !n.region : n.region===ctry);
    const hit=hitKw && hitSt && hitSrc && hitCtry;
    tr.style.display=hit?'':'none';
    if(hit) shown++;
  });
  document.getElementById('upEmpty').style.display = shown ? 'none' : 'block';
  updateUpBulkBar();
}
function toggleUpSelect(id, checked){
  if(checked) selectedUpIds.add(id); else selectedUpIds.delete(id);
  updateUpBulkBar();
}
function toggleSelectAllVisibleUp(checked){
  document.querySelectorAll('#upBody tr.up-row').forEach(tr=>{
    if(tr.style.display === 'none') return;
    const cb = tr.querySelector('.up-chk');
    if(!cb) return;
    cb.checked = checked;
    if(checked) selectedUpIds.add(cb.value); else selectedUpIds.delete(cb.value);
  });
  updateUpBulkBar();
}
function selectAllFilteredUp(){
  toggleSelectAllVisibleUp(true);
}
function clearUpSelection(){
  selectedUpIds.clear();
  document.querySelectorAll('.up-chk').forEach(cb=>{ cb.checked = false; });
  const allCb = document.getElementById('upCheckAll');
  if(allCb) allCb.checked = false;
  updateUpBulkBar();
}
function updateUpBulkBar(){
  const bar = document.getElementById('upBulkBar');
  const cntEl = document.getElementById('upBulkCount');
  const allCb = document.getElementById('upCheckAll');
  if(!bar) return;
  const n = selectedUpIds.size;
  bar.classList.toggle('active', n > 0);
  if(cntEl) cntEl.textContent = PANEL_LANG === 'en' ? `${n} selected` : `已选 ${n} 个`;
  if(allCb){
    const visCbs = [...document.querySelectorAll('#upBody tr.up-row')].filter(tr=>tr.style.display!=='none').map(tr=>tr.querySelector('.up-chk')).filter(Boolean);
    allCb.checked = visCbs.length > 0 && visCbs.every(cb=>cb.checked);
  }
}
async function batchUpAction(action){
  const ids = [...selectedUpIds];
  if(!ids.length) return;
  const doRun = async ()=>{
    const r = await api('/api/upstream_nodes/batch', {ids, action});
    if(r && r.ok){ toast(`已更新 ${r.updated} 个节点`); await loadUpnodes(); load(); }
    else toast(r?.error||'操作失败', true);
  };
  if(action === 'reset'){
    confirmModal(`确定将选中的 ${ids.length} 个节点恢复为默认状态与策略组？`, doRun);
  } else {
    await doRun();
  }
}
function openBatchUpGroupModal(){
  const ids = [...selectedUpIds];
  if(!ids.length) return;
  openModal(`批量分配策略组（已选 ${ids.length} 个机场节点）`,
    `<div class="small text-secondary mb-3">修改后保存在节点覆盖规则中，需点击「立即构建并发布订阅」写入最终订阅。</div>
     <div class="mb-3"><label for="m_bup_mode" class="form-label">操作方式</label><select class="form-select" id="m_bup_mode">
       <option value="set_pgroups">覆盖为所选策略组</option>
       <option value="add_pgroups">追加所选策略组</option>
       <option value="remove_pgroups">从所选策略组移除</option>
     </select></div>
     <div class="mb-2"><label class="form-label">目标策略组</label>${pgCheckboxes('m-bup-pg', PUBLIC_PGROUPS)}</div>`,
    async ()=>{
      const action = document.getElementById('m_bup_mode').value;
      const pgroups = checkedValues('m-bup-pg');
      const r = await api('/api/upstream_nodes/batch', {ids, action, pgroups});
      if(r && r.ok){ toast(`已更新 ${r.updated} 个节点`); await loadUpnodes(); load(); }
      else { toast(r?.error||'更新失败', true); return false; }
    });
}
async function toggleUpnode(id, enabled){
  const r = await api('/api/upstream_nodes/set', {id, enabled});
  if(r && r.ok){ toast(enabled?'已启用':'已停用'); await loadUpnodes(); load(); } else toast(r?.error||'操作失败', true);
}
function openEditUpModal(id){
  const n = upnodes.find(x=>x.id===id);
  if(!n) return;
  const info = [`名称：${n.name}`, `协议：${n.type}`, `服务器：${n.server}`, `端口：${n.port}`, `来源：${n.tag}`].join('\n');
  openModal('编辑节点 — ' + n.name,
    `<div class="small text-secondary mb-2">影响链路：机场来源（${esc(n.tag)}）→ 当前节点 → 策略组 → 订阅发布</div>
     <div class="mb-3"><label class="form-label">节点信息</label><pre class="logbox mb-0">${esc(info)}</pre></div>
     <div class="mb-3"><label class="form-label">加入的策略组（清空 = 不加入任何组）</label>${pgCheckboxes('m-up-pg', n.pgroups)}</div>`,
    async ()=>{
      const pgroups=checkedValues('m-up-pg');
      const r = await api('/api/upstream_nodes/set', {id, pgroups});
      if(r && r.ok){ toast(pgroups.length?'策略组已更新':'已移出全部策略组'); await loadUpnodes(); load(); } else { toast(r?.error||'更新失败', true); return false; }
    });
}
function ruleFormHTML(r){
  r = r || {};
  const curType = r.type || RULE_TYPES[0] || '';
  const curTgt = r.target || TARGETS[0] || '';
  return `<div class="mb-3"><label for="m_r_type" class="form-label">类型</label><select class="form-select" id="m_r_type">${RULE_TYPES.map(x=>`<option value="${esc(x)}"${x===curType?' selected':''}>${esc(x)}</option>`).join('')}</select></div>
     <div class="mb-3"><label for="m_r_val" class="form-label">匹配内容</label><input type="text" class="form-control" id="m_r_val" value="${esc(r.value||'')}" placeholder="域名/关键词/IP-CIDR (如 example.com)"></div>
     <div class="mb-3"><label for="m_r_tgt" class="form-label">目标策略</label><select class="form-select" id="m_r_tgt">${TARGETS.map(x=>`<option value="${esc(x)}"${x===curTgt?' selected':''}>${esc(x)}</option>`).join('')}</select></div>
     <div class="mb-3"><label for="m_r_cmt" class="form-label">备注（可选）</label><input type="text" class="form-control" id="m_r_cmt" value="${esc(r.comment||'')}"></div>
     <div class="mb-1"><div class="form-check"><input class="form-check-input" type="checkbox" id="m_r_enabled" ${r.enabled!==false?'checked':''}><label class="form-check-label" for="m_r_enabled">启用该规则</label></div></div>`;
}
function readRuleForm(){
  return {
    type: document.getElementById('m_r_type').value,
    value: document.getElementById('m_r_val').value.trim(),
    target: document.getElementById('m_r_tgt').value,
    comment: document.getElementById('m_r_cmt').value.trim(),
    enabled: document.getElementById('m_r_enabled').checked,
  };
}
function openAddRuleModal(){
  openModal('添加个人规则', ruleFormHTML(null), async ()=>{
    const f = readRuleForm();
    if(!f.value){ toast('请填写匹配内容', true); return false; }
    state.rules.push(f);
    const ok = await saveRules();
    if(!ok){ state.rules.pop(); return false; }
  }, '添加');
}
function openEditRuleModal(i){
  const cur = state.rules[i];
  if(!cur) return;
  openModal('编辑个人规则', ruleFormHTML(cur), async ()=>{
    const f = readRuleForm();
    if(!f.value){ toast('请填写匹配内容', true); return false; }
    const prev = {...cur};
    Object.assign(cur, f);
    const ok = await saveRules();
    if(!ok){ Object.assign(cur, prev); return false; }
  });
}
function toggleRule(i){ state.rules[i].enabled = !state.rules[i].enabled; saveRules(); }
function moveRule(i, d){
  const j=i+d; if(j<0||j>=state.rules.length) return;
  [state.rules[i], state.rules[j]] = [state.rules[j], state.rules[i]]; saveRules();
}
function delRule(i){ state.rules.splice(i,1); saveRules(); }

let buildRecords = [];
const BUILD_PAGE_SIZE = 10;
let buildPage = 1;
function updateBuildElapsed(){
  const el = document.getElementById('buildProgressElapsed');
  if(!el) return;
  const sec = Math.max(0, Math.floor((Date.now() - _buildStartTs) / 1000));
  el.textContent = PANEL_LANG === 'en' ? `Elapsed ${sec}s` : `已用时 ${sec} 秒`;
}
function setBuildingUI(active){
  const banner = document.getElementById('buildProgressBanner');
  const logLink = document.getElementById('buildProgressLogLink');
  if(logLink) logLink.style.display = (ACTIVE_TAB === 'log') ? 'none' : '';
  const btns = ['btnRebuild', 'btnLogRebuild'].map(id => document.getElementById(id)).filter(Boolean);
  if(active){
    if(banner) banner.classList.add('active');
    const lbl = '<span class="spinner-border spinner-border-sm" role="status" aria-hidden="true"></span> ' + (PANEL_LANG === 'en' ? 'Building…' : '正在构建中…');
    btns.forEach(b => { b.disabled = true; b.innerHTML = lbl; });
    if(!_buildingUiActive){
      _buildingUiActive = true;
      _buildStartTs = Date.now();
      updateBuildElapsed();
      _buildTimer = setInterval(updateBuildElapsed, 1000);
    }
    return;
  }
  if(!_buildingUiActive) return;
  _buildingUiActive = false;
  if(_buildTimer){ clearInterval(_buildTimer); _buildTimer = null; }
  if(banner) banner.classList.remove('active');
  const idleLbl = '<i class="bi bi-arrow-clockwise" aria-hidden="true"></i> ' + (PANEL_LANG === 'en' ? 'Build & Publish Now' : '立即构建并发布订阅');
  btns.forEach(b => { b.disabled = false; b.innerHTML = idleLbl; });
  if(state) renderSubsExtras();
}
function syncServerBuilding(building){
  const wasBuilding = _serverBuilding;
  _serverBuilding = !!building;
  if(_serverBuilding){
    setBuildingUI(true);
    if(!_buildPollTimer){
      _buildPollTimer = setTimeout(async ()=>{
        _buildPollTimer = null;
        if(isRebuilding) return;
        if(ACTIVE_TAB === 'log'){
          await loadBuildLog(false);
        } else {
          const r = await api('/api/build_log');
          if(r && !isRebuilding) syncServerBuilding(!!r.building);
        }
      }, 3000);
    }
  } else {
    if(_buildPollTimer){ clearTimeout(_buildPollTimer); _buildPollTimer = null; }
    if(!isRebuilding) setBuildingUI(false);
    if(wasBuilding){
      toast('构建已完成');
      load();
    }
  }
}
async function loadBuildLog(skipLog = false){
  const r = await api('/api/build_log');
  if(!r) return;
  buildRecords = r.records || [];
  buildPage = 1;
  renderBuildRecords();
  if(!skipLog && !isRebuilding) selectBuildRecord(0);
  if(!isRebuilding && r.building !== undefined) syncServerBuilding(!!r.building);
}
function gotoBuildPage(n){
  const pages = Math.max(1, Math.ceil(buildRecords.length / BUILD_PAGE_SIZE));
  buildPage = Math.min(pages, Math.max(1, n));
  renderBuildRecords();
  selectBuildRecord((buildPage - 1) * BUILD_PAGE_SIZE);
}
function renderBuildRecords(){
  const tb = document.getElementById('buildRecordsBody');
  const empty = document.getElementById('buildRecordsEmpty');
  const pager = document.getElementById('buildPager');
  if(!tb) return;
  const pages = Math.max(1, Math.ceil(buildRecords.length / BUILD_PAGE_SIZE));
  if(buildPage > pages) buildPage = pages;
  const start = (buildPage - 1) * BUILD_PAGE_SIZE;
  const pageRecs = buildRecords.slice(start, start + BUILD_PAGE_SIZE);
  tb.innerHTML = pageRecs.map((rec, j)=>{
    const i = start + j;
    const badge = rec.trigger === 'manual' ? '<span class="badge badge-accent">手动构建</span>'
      : rec.trigger === 'auto' ? '<span class="badge badge-muted">自动构建</span>'
      : '<span class="badge badge-muted">—</span>';
    return `<tr data-i="${i}" onclick="selectBuildRecord(${i})" style="cursor:pointer"><td>${i + 1}</td><td>${esc(rec.time)}</td><td>${badge}</td><td>${esc(rec.summary||'')}</td></tr>`;
  }).join('');
  if(empty) empty.style.display = buildRecords.length ? 'none' : '';
  if(pager){
    if(!buildRecords.length){ pager.innerHTML = ''; }
    else {
      const nums = [];
      for(let n = 1; n <= pages; n++){
        if(n === 1 || n === pages || Math.abs(n - buildPage) <= 1) nums.push(n);
        else if(nums[nums.length - 1] !== '…') nums.push('…');
      }
      const items = nums.map(n => n === '…'
        ? '<li class="page-item disabled"><span class="page-link">…</span></li>'
        : `<li class="page-item${n === buildPage ? ' active' : ''}"><button type="button" class="page-link" onclick="gotoBuildPage(${n})">${n}</button></li>`).join('');
      pager.innerHTML = `<span class="text-secondary small">共 ${buildRecords.length} 条 · 第 ${buildPage} / ${pages} 页</span>
        <nav aria-label="分页"><ul class="pagination pagination-sm mb-0">
          <li class="page-item${buildPage <= 1 ? ' disabled' : ''}"><button type="button" class="page-link" onclick="gotoBuildPage(${buildPage - 1})">上一页</button></li>
          ${items}
          <li class="page-item${buildPage >= pages ? ' disabled' : ''}"><button type="button" class="page-link" onclick="gotoBuildPage(${buildPage + 1})">下一页</button></li>
        </ul></nav>`;
    }
  }
}
function selectBuildRecord(i){
  const el = document.getElementById('buildLog');
  if(!el) return;
  document.querySelectorAll('#buildRecordsBody tr').forEach(tr=>tr.classList.toggle('table-active', +tr.dataset.i === i));
  const rec = buildRecords[i];
  el.textContent = rec ? rec.text : '（暂无构建记录。点击「立即构建并发布订阅」后，这里会保留你自己的构建日志）';
  el.scrollTop = 0;
}
function copyBuildLog(){
  const el = document.getElementById('buildLog');
  if(!el || !el.textContent) return;
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(el.textContent).then(()=>toast('已复制')).catch(()=>{});
  }
}
function resetSubToken(){
  confirmModal('确定重置订阅链接？旧链接将立即失效，所有客户端需要重新导入新链接。怀疑链接泄露时使用。', async ()=>{
    const r = await api('/api/sub/reset_token', {});
    if(r && r.ok){ toast('订阅链接已重置'); setTimeout(()=>location.reload(), 600); }
    else toast(r?.error || '重置失败', true);
  });
}
async function rebuild(){
  if(isRebuilding || _serverBuilding){
    toast('当前已有构建正在进行中，请稍候');
    return;
  }
  const _btn = document.getElementById('btnRebuild');
  if(_btn && _btn.disabled){ toast('请先添加订阅链接或个人节点', true); return; }
  if(ACTIVE_TAB !== 'log'){
    setBuildingUI(true);
    toast('正在拉取并构建订阅，请稍候...');
    location.href = P + '/log?rebuild=1';
    return;
  }
  isRebuilding = true;
  setBuildingUI(true);
  toast('正在拉取并构建订阅，请稍候...');
  const logEl = document.getElementById('buildLog');
  if(logEl) logEl.textContent = PANEL_LANG === 'en' ? 'Running publish.py --force ...' : '正在执行 publish.py --force ...';
  let r = null;
  try{
    r = await api('/api/rebuild', {});
  } catch(e){
    toast('构建请求失败或超时，请稍后刷新查看构建日志', true);
    if(logEl) logEl.textContent = (PANEL_LANG === 'en' ? 'Build request failed or timed out: ' : '构建请求失败或超时：') + (e && e.message ? e.message : String(e));
    return;
  } finally {
    isRebuilding = false;
    setBuildingUI(false);
  }
  if(r){
    toast(r.ok ? '构建发布成功' : (r.error || '构建出错'), !r.ok);
    if(r.ok){
      await loadBuildLog(false);
      load();
    } else {
      if(logEl) logEl.textContent = (r.output||r.error||'') + (r.code ? '\n[失败] 退出码: '+r.code : '');
      if(r.building) syncServerBuilding(true);
    }
  }
}

applyThemeMode(); setInterval(applyThemeMode, 60000);
{ const mu=document.getElementById('menuUsername'); if(mu) mu.textContent = ME; }
if(!IS_ADMIN){
  ['menuAdminUsers','menuAdminRegCodes','menuAdminSettings','btnRefreshRules'].forEach(id=>{ const el=document.getElementById(id); if(el) el.style.display='none'; });
  document.querySelectorAll('[data-admin-only="1"]').forEach(el=>{ el.style.display='none'; });
}
if(SSO_AUTH_URL){
  const li = document.getElementById('menuSsoCenter');
  const lnk = document.getElementById('menuSsoCenterLink');
  if(li && lnk){ lnk.href = SSO_AUTH_URL + '/#/'; li.style.display = ''; }
  const ua = document.querySelector('#menuAdminUsers a');
  if(ua){ ua.href = SSO_AUTH_URL + '/#/admin?tab=users'; }
  document.querySelectorAll('[data-tab="users"]').forEach(el=>{ el.href = SSO_AUTH_URL + '/#/admin?tab=users'; });
  document.querySelectorAll('[data-sso-hide="1"]').forEach(el=>{ el.style.display = 'none'; });
  ['menuAdminRegCodes','menuAccount','menuChangePw','menuBindEmail'].forEach(id=>{
    const el=document.getElementById(id); if(el) el.style.display='none';
  });
}
initSelects(); showTab(ACTIVE_TAB); load();
if(ACTIVE_TAB === 'regcodes') loadRegCodes();
if(ACTIVE_TAB === 'log'){
  if(new URLSearchParams(location.search).get('rebuild') === '1'){
    history.replaceState(null, '', P + '/log');
    rebuild();
    loadBuildLog(true);
  } else {
    loadBuildLog(false);
  }
}
</script>
</body></html>"""
)


# ---------------------------------------------------------------------------
# Airport Snapshot Inspector Page (/airport?id=...)
# ---------------------------------------------------------------------------

AIRPORT_PAGE_CSS = SHARED_BASE_CSS + r"""
.ap-header{
  position:sticky;top:0;z-index:1030;
  background:rgba(241,245,249,.86);
  backdrop-filter:blur(12px);
  border-bottom:1px solid var(--border-subtle);
  padding:.75rem 1.25rem;
}
html[data-bs-theme=dark] .ap-header{background:rgba(9,14,26,.86)}
.ap-header-inner{
  max-width:1440px;margin:0 auto;
  display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem;
}
.ap-main{max-width:1440px;margin:0 auto;padding:1.15rem 1.25rem 2.5rem}
.ap-brand{display:flex;align-items:center;gap:.65rem;flex-wrap:wrap}
.ap-crumb{font-size:.88rem;color:var(--text-secondary);display:flex;align-items:center;gap:.4rem}
.kpi-grid-4{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.8rem}
@media (max-width:991.98px){.kpi-grid-4{grid-template-columns:repeat(2,minmax(0,1fr))}}
.pill-bar{display:flex;flex-wrap:wrap;gap:.38rem}
.reg-pill{
  border:1px solid var(--border-subtle);
  background:var(--bg-surface-subtle);
  color:var(--text-primary);
  border-radius:999px;padding:.24rem .72rem;font-size:.8rem;cursor:pointer;
  display:inline-flex;align-items:center;gap:.35rem;
  transition:border-color var(--transition-fast),color var(--transition-fast),background var(--transition-fast);
}
.reg-pill:hover{border-color:var(--console-accent-border);color:var(--console-accent)}
.reg-pill.active{
  background:var(--console-accent-soft);border-color:var(--console-accent);
  color:var(--console-accent);font-weight:600;
}
.group-card{overflow:hidden}
.grp-btn{padding:.78rem 1rem;color:var(--text-primary);font-weight:600}
.grp-btn:hover{background:var(--console-accent-soft)}
.grp-chev{transition:transform var(--transition-base)}
button.collapsed .grp-chev{transform:rotate(-90deg)}
.node-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(235px,1fr));gap:.55rem}
.node-card{
  display:flex;align-items:center;justify-content:space-between;gap:.45rem;width:100%;text-align:left;
  padding:.52rem .72rem;border-radius:10px;
  border:1px solid var(--border-subtle);background:var(--bg-surface-subtle);color:var(--text-primary);
  cursor:pointer;transition:border-color var(--transition-fast),background var(--transition-fast),transform var(--transition-fast);
}
.node-card:hover{border-color:var(--console-accent);background:var(--console-accent-soft);transform:translateY(-1px)}
.node-main{display:flex;align-items:center;gap:.42rem;min-width:0;flex:1}
.node-reg{
  flex:0 0 auto;font-size:.7rem;font-weight:700;padding:.1rem .4rem;border-radius:5px;
  background:var(--console-accent-soft);color:var(--console-accent);border:1px solid var(--console-accent-border);
}
.node-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:.86rem;font-weight:500}
.node-proto{
  flex:0 0 auto;font-size:.7rem;font-family:var(--font-mono);padding:.1rem .42rem;border-radius:5px;
  background:rgba(148,163,184,.14);color:var(--text-secondary);
}
.ref-chip{
  display:inline-flex;align-items:center;gap:.35rem;padding:.45rem .7rem;border-radius:10px;
  border:1px dashed var(--border-strong);background:transparent;color:var(--text-secondary);font-size:.82rem;
}
"""


def render_airport_page(
    *,
    prefix: str,
    name: str,
    status_error: str | None = None,
    no_snapshot: bool = False,
    proxies_count: int = 0,
    groups_count: int = 0,
    ungrouped_count: int = 0,
    sorted_protos: list | None = None,
    sorted_regs: list | None = None,
    reg_only_count: int = 0,
    proto_top: str = "—",
    reg_top: str = "—",
    mtime_str: str = "—",
    fetch_ok: bool | None = None,
    cards_html: str = "",
    node_meta: dict | None = None,
    flat_nodes: list | None = None,
) -> str:
    """Render the airport snapshot inspector page using the shared Ops Console design system."""
    esc = _html.escape
    head = (
        '<!DOCTYPE html><html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{esc(str(name))} · 机场快照详情</title>'
        f'<link rel="icon" href="{esc(prefix)}/static/kitty-icon.png">'
        + THEME_PREINIT_JS
        + BOOTSTRAP_CSS_TAGS
        + f'<style>{AIRPORT_PAGE_CSS}</style></head><body>'
        '<header class="ap-header"><div class="ap-header-inner">'
        '<div class="ap-brand">'
        f'<a class="btn btn-sm btn-outline-secondary" href="{esc(prefix)}/sources"><i class="bi bi-arrow-left" aria-hidden="true"></i> 返回机场来源</a>'
        '<div class="ap-crumb">'
        f'<a class="text-decoration-none" href="{esc(prefix)}/sources">机场来源</a>'
        '<span>/</span>'
        f'<strong class="text-body">{esc(str(name))}</strong>'
        '<span>· 快照节点与自带分组</span>'
        '</div></div>'
        '<div class="d-flex align-items-center gap-2">'
        f'<a class="btn btn-sm btn-outline-primary" href="{esc(prefix)}/upnodes"><i class="bi bi-hdd-stack" aria-hidden="true"></i> 机场节点管理</a>'
        '<button type="button" class="circle-btn" onclick="toggleLang()" title="Language / 语言" aria-label="Language / 语言"><span id="langBtnLabel">EN</span></button>'
        '<button type="button" class="circle-btn" onclick="cycleTheme()" title="主题：自动 / 浅色 / 深色（点击切换）" aria-label="Theme"><span id="themeCycleIcon">A</span></button>'
        '</div></div></header><main class="ap-main">'
    )

    base_js = (
        "<script>"
        "function themeEffective(m){if(m==='auto'){var h=new Date().getHours();return(h>=6&&h<18)?'light':'dark';}return m;}"
        "function applyThemeMode(snap){var root=document.documentElement;if(snap)root.classList.add('theme-switching');var m=localStorage.getItem('panelTheme')||'auto';"
        "root.setAttribute('data-bs-theme',themeEffective(m));"
        "var ti=document.getElementById('themeCycleIcon');"
        "if(ti)ti.innerHTML=m==='auto'?'A':m==='light'?'<i class=\"bi bi-sun\" aria-hidden=\"true\"></i>':'<i class=\"bi bi-moon\" aria-hidden=\"true\"></i>';"
        "if(snap){void root.offsetHeight;requestAnimationFrame(function(){requestAnimationFrame(function(){root.classList.remove('theme-switching');});});}}"
        "function cycleTheme(){var ms=['auto','light','dark'],c=localStorage.getItem('panelTheme')||'auto';"
        "localStorage.setItem('panelTheme',ms[(ms.indexOf(c)+1)%3]);applyThemeMode(true);}"
        "applyThemeMode();"
        "let PANEL_LANG='zh';try{PANEL_LANG=localStorage.getItem('panelLang')||((navigator.language||'zh').toLowerCase().indexOf('zh')===0?'zh':'en');}catch(e){}"
        "function toggleLang(){const next=PANEL_LANG==='en'?'zh':'en';try{localStorage.setItem('panelLang',next);}catch(e){}location.reload();}"
        "</script>"
    )

    if no_snapshot:
        return (
            head
            + f'<div class="card"><div class="card-body"><h1 class="h5 mb-2">{esc(str(name))}</h1>'
            '<div class="alert alert-warning mb-3" role="alert"><i class="bi bi-exclamation-triangle me-1" aria-hidden="true"></i> 还没有这个订阅源的快照，请先在「机场来源」点击「拉取」或构建一次。</div>'
            f'<a class="btn btn-primary" href="{esc(prefix)}/sources"><i class="bi bi-arrow-left" aria-hidden="true"></i> 返回机场来源</a>'
            '</div></div></main>' + base_js + '</body></html>'
        )
    if status_error is not None:
        return (
            head
            + f'<div class="card"><div class="card-body"><h1 class="h5 mb-2">{esc(str(name))}</h1>'
            f'<div class="alert alert-danger mb-3" role="alert"><i class="bi bi-x-octagon me-1" aria-hidden="true"></i> 快照解析失败：{esc(status_error[:200])}</div>'
            f'<a class="btn btn-primary" href="{esc(prefix)}/sources"><i class="bi bi-arrow-left" aria-hidden="true"></i> 返回机场来源</a>'
            '</div></div></main>' + base_js + '</body></html>'
        )

    sorted_protos = sorted_protos or []
    sorted_regs = sorted_regs or []
    status_cls = 'kpi-err' if fetch_ok is False else 'kpi-ok'
    status_badge = (
        '<span class="badge badge-err">最近拉取失败</span>' if fetch_ok is False
        else '<span class="badge badge-ok">快照正常</span>'
    )
    proto_opts = '<option value="all">全部协议</option>' + ''.join(
        f'<option value="{esc(k)}">{esc(k)}（{v}）</option>' for k, v in sorted_protos
    )
    reg_opts = '<option value="all">全部地区</option>' + ''.join(
        f'<option value="{esc(k)}">{esc("其他/未识别" if k == "OTHER" else k)}（{v}）</option>' for k, v in sorted_regs
    )
    pill_items = [('all', f'全部 ({proxies_count})')] + [
        (k, f'{"其他" if k == "OTHER" else k} ({v})') for k, v in sorted_regs[:12]
    ]
    pills_html = ''.join(
        f'<button type="button" class="reg-pill{" active" if k == "all" else ""}" data-reg="{esc(k)}" onclick="selectRegion(\'{esc(k)}\')">{esc(lbl)}</button>'
        for k, lbl in pill_items
    )

    kpis_html = (
        '<div class="kpi-grid-4 mb-3">'
        '<div class="kpi-card kpi-ok">'
        '<div class="kpi-title"><span>快照节点数</span><span class="kpi-icon-box"><i class="bi bi-hdd-network" aria-hidden="true"></i></span></div>'
        f'<div class="kpi-val">{proxies_count}</div>'
        f'<div class="kpi-sub">{proto_top}</div></div>'
        '<div class="kpi-card">'
        '<div class="kpi-title"><span>覆盖地区</span><span class="kpi-icon-box"><i class="bi bi-globe2" aria-hidden="true"></i></span></div>'
        f'<div class="kpi-val">{reg_only_count} <span class="fs-6 fw-normal text-secondary">个地区</span></div>'
        f'<div class="kpi-sub">{reg_top}</div></div>'
        '<div class="kpi-card">'
        '<div class="kpi-title"><span>自带分组</span><span class="kpi-icon-box"><i class="bi bi-diagram-3" aria-hidden="true"></i></span></div>'
        f'<div class="kpi-val">{groups_count}</div>'
        f'<div class="kpi-sub">{"未分组 " + str(ungrouped_count) + " 个" if ungrouped_count else "全部节点均已分组"}</div></div>'
        f'<div class="kpi-card {status_cls}">'
        '<div class="kpi-title"><span>快照时间</span><span class="kpi-icon-box"><i class="bi bi-clock-history" aria-hidden="true"></i></span></div>'
        f'<div class="kpi-val kpi-val-sm">{esc(mtime_str)}</div>'
        f'<div class="kpi-sub d-flex align-items-center gap-2">{status_badge}<span>北京时间</span></div></div>'
        '</div>'
    )

    filter_bar = (
        '<div class="card mb-3"><div class="card-body p-3">'
        '<div class="d-flex flex-wrap gap-2 align-items-center mb-2">'
        '<div class="input-group flex-grow-1" style="min-width:220px">'
        '<span class="input-group-text"><i class="bi bi-search" aria-hidden="true"></i></span>'
        '<input id="apSearch" class="form-control" aria-label="筛选节点" placeholder="筛选：节点名称 / 协议 / 服务器 / 地区…" oninput="applyFilters()"></div>'
        f'<select id="apProto" class="form-select w-auto" aria-label="协议筛选" onchange="applyFilters()">{proto_opts}</select>'
        f'<select id="apRegion" class="form-select w-auto" aria-label="地区筛选" onchange="selectRegion(this.value)">{reg_opts}</select>'
        '<select id="apSort" class="form-select w-auto" aria-label="节点排序" onchange="sortAll(this.value)" title="节点排序">'
        '<option value="orig">原始顺序</option><option value="name-asc">名称 A→Z</option>'
        '<option value="name-desc">名称 Z→A</option><option value="len-asc">长度短→长</option>'
        '<option value="len-desc">长度长→短</option></select>'
        '<div class="btn-group" role="group">'
        '<button type="button" class="btn btn-primary" id="btnViewGroups" onclick="setView(\'groups\')"><i class="bi bi-diagram-3" aria-hidden="true"></i> 按自带分组</button>'
        '<button type="button" class="btn btn-outline-secondary" id="btnViewTable" onclick="setView(\'table\')"><i class="bi bi-table" aria-hidden="true"></i> 节点明细表</button>'
        '</div>'
        '<div id="grpCollapseBtns" style="display:flex;gap:.5rem">'
        '<button type="button" class="btn btn-outline-secondary text-nowrap" onclick="setAll(true)">全部展开</button>'
        '<button type="button" class="btn btn-outline-secondary text-nowrap" onclick="setAll(false)">全部收起</button>'
        '</div></div>'
        '<div class="d-flex flex-wrap justify-content-between align-items-center gap-2">'
        f'<div class="pill-bar" id="regPills">{pills_html}</div>'
        f'<div class="small text-secondary" id="filterStats">显示 {proxies_count} / {proxies_count} 个节点</div>'
        '</div></div></div>'
    )

    modal_and_toast = (
        '<div class="modal fade" id="nodeModal" tabindex="-1" aria-hidden="true">'
        '<div class="modal-dialog"><div class="modal-content">'
        '<div class="modal-header"><h5 class="modal-title" id="nmTitle">节点详情</h5>'
        '<button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button></div>'
        '<div class="modal-body" id="nmBody"></div>'
        '<div class="modal-footer">'
        '<button type="button" class="btn btn-outline-secondary" onclick="copyCurrentNode()"><i class="bi bi-clipboard" aria-hidden="true"></i> 复制节点名称</button>'
        '<button type="button" class="btn btn-primary" data-bs-dismiss="modal">关闭</button>'
        '</div></div></div></div>'
        '<div class="toast-container position-fixed bottom-0 end-0 p-3">'
        '<div id="apToast" class="toast align-items-center text-bg-success border-0" role="alert" aria-live="assertive" aria-atomic="true">'
        '<div class="d-flex"><div class="toast-body" id="apToastBody"></div>'
        '<button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button>'
        '</div></div></div>'
    )

    table_view = (
        '<div id="tableView" class="card mb-3" style="display:none"><div class="card-body p-0">'
        '<div class="table-responsive"><table class="table table-hover align-middle mb-0">'
        '<thead><tr><th style="width:52px">#</th><th>节点名称</th><th>协议</th><th>地区</th><th>服务器:端口</th><th>自带分组</th><th>操作</th></tr></thead>'
        '<tbody id="apTableBody"></tbody></table></div></div></div>'
    )

    page_js = (
        BOOTSTRAP_JS_TAG
        + base_js
        + "<script>"
        + f"const NODE_META = {_js_json(node_meta or {})};\n"
        + f"const FLAT_NODES = {_js_json(flat_nodes or [])};\n"
        + r"""
const AP_I18N_EN = {
  '返回机场来源':'Back to Airports','机场来源':'Airports','快照节点与自带分组':'Snapshot Nodes & Groups','机场节点管理':'Airport Nodes',
  '快照节点数':'Snapshot Nodes','覆盖地区':'Regions','个地区':'regions','自带分组':'Built-in Groups','全部节点均已分组':'All nodes grouped',
  '快照时间':'Snapshot Time','快照正常':'Snapshot OK','最近拉取失败':'Fetch Failed','北京时间':'Beijing Time',
  '筛选：节点名称 / 协议 / 服务器 / 地区…':'Filter: name / protocol / server / region…',
  '全部协议':'All Protocols','全部地区':'All Regions','原始顺序':'Original Order','名称 A→Z':'Name A→Z','名称 Z→A':'Name Z→A',
  '长度短→长':'Length Short→Long','长度长→短':'Length Long→Short','按自带分组':'By Group','节点明细表':'Table View',
  '全部展开':'Expand All','全部收起':'Collapse All','节点详情':'Node Detail','复制节点名称':'Copy Node Name','关闭':'Close',
  '节点名称':'Node Name','协议':'Protocol','地区':'Region','服务器:端口':'Server:Port','自带分组':'Groups','操作':'Actions','详情':'Detail'
};
(function(){
  if(PANEL_LANG !== 'en') return;
  const lbl = document.getElementById('langBtnLabel'); if(lbl) lbl.textContent = '中';
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n){ const p=n.parentElement; return (!p||p.tagName==='SCRIPT'||p.tagName==='STYLE')?NodeFilter.FILTER_REJECT:NodeFilter.FILTER_ACCEPT; }
  });
  const ns=[]; while(w.nextNode()) ns.push(w.currentNode);
  for(const n of ns){ const raw=n.nodeValue, k=raw.trim(); if(k && AP_I18N_EN[k]!==undefined) n.nodeValue=raw.replace(k, AP_I18N_EN[k]); }
  document.querySelectorAll('[placeholder]').forEach(el=>{ const v=el.getAttribute('placeholder'); if(v && AP_I18N_EN[v.trim()]) el.setAttribute('placeholder', AP_I18N_EN[v.trim()]); });
})();
let currentView = 'groups';
let currentSort = 'orig';
let _curNodeName = '';
let _nodeModal = null;

function esc(s){ return String(s||'').replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function showToast(msg){
  const el = document.getElementById('apToast');
  document.getElementById('apToastBody').textContent = msg;
  bootstrap.Toast.getOrCreateInstance(el, {delay:2000}).show();
}
function copyText(txt){
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(txt).then(()=>showToast('已复制：' + txt)).catch(()=>{});
  }
}
function copyCurrentNode(){ if(_curNodeName) copyText(_curNodeName); }
function openNodeDetail(name){
  const n = NODE_META[name];
  if(!n) return;
  _curNodeName = n.name;
  document.getElementById('nmTitle').textContent = n.name;
  const grps = (n.groups && n.groups.length)
    ? n.groups.map(g=>`<span class="pg-chip me-1 mb-1">${esc(g)}</span>`).join('')
    : '<span class="text-secondary small">未加入任何自带分组</span>';
  document.getElementById('nmBody').innerHTML = `
    <div class="row g-2 small mb-3">
      <div class="col-4 text-secondary">协议</div><div class="col-8"><code>${esc(n.type)}</code></div>
      <div class="col-4 text-secondary">地区</div><div class="col-8"><strong>${esc(n.region === 'OTHER' ? '其他/未识别' : n.region)}</strong></div>
      <div class="col-4 text-secondary">服务器</div><div class="col-8"><code>${esc(n.server)}:${esc(n.port)}</code></div>
      <div class="col-4 text-secondary">自带分组</div><div class="col-8">${grps}</div>
    </div>
    <div class="small text-secondary mb-1">配置摘要（已脱敏）</div>
    <pre class="logbox mb-0">${esc(n.yaml)}</pre>`;
  if(!_nodeModal) _nodeModal = new bootstrap.Modal(document.getElementById('nodeModal'));
  _nodeModal.show();
}
function setAll(open){
  document.querySelectorAll('.group-card .collapse').forEach(el=>{
    bootstrap.Collapse.getOrCreateInstance(el, {toggle:false})[open ? 'show' : 'hide']();
  });
}
function setView(v){
  currentView = v;
  document.getElementById('groupsView').style.display = v === 'groups' ? '' : 'none';
  document.getElementById('tableView').style.display = v === 'table' ? '' : 'none';
  document.getElementById('grpCollapseBtns').style.display = v === 'groups' ? 'flex' : 'none';
  const bg = document.getElementById('btnViewGroups'), bt = document.getElementById('btnViewTable');
  bg.className = 'btn ' + (v === 'groups' ? 'btn-primary' : 'btn-outline-secondary');
  bt.className = 'btn ' + (v === 'table' ? 'btn-primary' : 'btn-outline-secondary');
  if(v === 'table') renderTable();
}
function selectRegion(code){
  const sel = document.getElementById('apRegion');
  if(sel) sel.value = code;
  document.querySelectorAll('#regPills .reg-pill').forEach(btn=>{
    btn.classList.toggle('active', btn.dataset.reg === code);
  });
  applyFilters();
}
function nodeMatches(name, proto, reg, server, q, pf, rf){
  if(pf !== 'all' && proto !== pf) return false;
  if(rf !== 'all' && reg !== rf) return false;
  if(!q) return true;
  return (name + ' ' + proto + ' ' + reg + ' ' + server).toLowerCase().includes(q);
}
function applyFilters(){
  const q = (document.getElementById('apSearch').value || '').trim().toLowerCase();
  const pf = document.getElementById('apProto').value;
  const rf = document.getElementById('apRegion').value;
  const filtering = !!(q || pf !== 'all' || rf !== 'all');
  document.querySelectorAll('.group-card').forEach(c=>{
    let shown = 0;
    const total = +(c.dataset.total || 0);
    c.querySelectorAll('[data-kind]').forEach(el=>{
      const kind = el.dataset.kind;
      const name = el.dataset.name || '';
      const proto = el.dataset.proto || '';
      const reg = el.dataset.region || '';
      const srv = el.dataset.server || '';
      let ok = false;
      if(kind === 'node'){
        ok = nodeMatches(name, proto, reg, srv, q, pf, rf);
      } else {
        ok = (pf === 'all' && rf === 'all') && (!q || name.toLowerCase().includes(q));
      }
      el.style.display = ok ? '' : 'none';
      if(ok) shown++;
    });
    c.style.display = (!filtering || shown > 0) ? '' : 'none';
    const badge = c.querySelector('.grp-count');
    if(badge) badge.textContent = filtering ? `${shown} / ${total} 个` : `${total} 个`;
    if(filtering && shown > 0){
      const col = c.querySelector('.collapse');
      if(col) bootstrap.Collapse.getOrCreateInstance(col, {toggle:false}).show();
    }
  });
  const matchedFlat = FLAT_NODES.filter(n=>nodeMatches(n.name, n.type, n.region, n.server, q, pf, rf));
  const statsEl = document.getElementById('filterStats');
  if(statsEl) statsEl.textContent = `显示 ${matchedFlat.length} / ${FLAT_NODES.length} 个节点`;
  if(currentView === 'table') renderTable(matchedFlat);
}
function cmpNodes(a, b, mode){
  if(mode === 'name-asc') return a.name.localeCompare(b.name, 'zh-Hans-CN', {numeric:true});
  if(mode === 'name-desc') return b.name.localeCompare(a.name, 'zh-Hans-CN', {numeric:true});
  if(mode === 'len-asc') return a.name.length - b.name.length || a.name.localeCompare(b.name, 'zh-Hans-CN', {numeric:true});
  if(mode === 'len-desc') return b.name.length - a.name.length || a.name.localeCompare(b.name, 'zh-Hans-CN', {numeric:true});
  return a.idx - b.idx;
}
function sortAll(mode){
  currentSort = mode;
  document.querySelectorAll('.chips-wrap').forEach(w=>{
    const items = [...w.querySelectorAll('[data-kind]')];
    items.sort((a, b)=>cmpNodes(
      {name: a.dataset.name||'', idx: +(a.dataset.idx||0)},
      {name: b.dataset.name||'', idx: +(b.dataset.idx||0)},
      mode
    ));
    items.forEach(el=>w.appendChild(el));
  });
  if(currentView === 'table') renderTable();
}
function renderTable(filtered){
  const q = (document.getElementById('apSearch').value || '').trim().toLowerCase();
  const pf = document.getElementById('apProto').value;
  const rf = document.getElementById('apRegion').value;
  const rows = (filtered || FLAT_NODES.filter(n=>nodeMatches(n.name, n.type, n.region, n.server, q, pf, rf)))
    .slice().sort((a, b)=>cmpNodes(a, b, currentSort));
  const tb = document.getElementById('apTableBody');
  if(!tb) return;
  if(!rows.length){
    tb.innerHTML = '<tr><td colspan="7" class="text-center text-secondary py-4">没有匹配的节点</td></tr>';
    return;
  }
  tb.innerHTML = rows.map((n, i)=>{
    const gs = n.groups || [];
    const grpHtml = gs.length
      ? gs.slice(0, 2).map(g=>`<span class="pg-chip me-1">${esc(g)}</span>`).join('') + (gs.length > 2 ? `<span class="badge badge-muted">+${gs.length - 2}</span>` : '')
      : '<span class="text-secondary">—</span>';
    const regDisp = n.region === 'OTHER' ? '—' : esc(n.region);
    return `<tr>
      <td class="text-secondary">${i + 1}</td>
      <td><button type="button" class="btn btn-link p-0 text-start text-decoration-none fw-semibold" data-name="${esc(n.name)}" onclick="openNodeDetail(this.dataset.name)">${esc(n.name)}</button></td>
      <td><code>${esc(n.type)}</code></td>
      <td><span class="node-reg">${regDisp}</span></td>
      <td class="small font-monospace text-secondary">${esc(n.server)}:${esc(n.port)}</td>
      <td>${grpHtml}</td>
      <td style="white-space:nowrap">
        <button type="button" class="btn btn-sm btn-outline-primary" data-name="${esc(n.name)}" onclick="openNodeDetail(this.dataset.name)">详情</button>
        <button type="button" class="btn btn-sm btn-outline-secondary" data-name="${esc(n.name)}" onclick="copyText(this.dataset.name)" aria-label="复制节点名称"><i class="bi bi-clipboard" aria-hidden="true"></i></button>
      </td>
    </tr>`;
  }).join('');
}
</script>"""
    )

    return (
        head
        + kpis_html
        + filter_bar
        + '<div id="groupsView">' + cards_html + '</div>'
        + table_view
        + modal_and_toast
        + '</main>'
        + page_js
        + '</body></html>'
    )
