/*
 * App shell for the static mockups: wraps each page's <main id="page"> with the
 * title bar, sidebar and status bar, and wires the few interactions the
 * mockups need (views/tabs, dialogs, theme / platform / read-only toggles).
 * Mockup plumbing only — the real frontend builds these as React components.
 */
(function () {
  var T = window.TouchAD;
  var S = T.state;
  var $ = function (sel, el) {
    return (el || document).querySelector(sel);
  };
  var $$ = function (sel, el) {
    return Array.prototype.slice.call((el || document).querySelectorAll(sel));
  };

  /* ── icons ─────────────────────────────────────────────────── */
  function icon(name, cls) {
    var body = (window.TOUCHAD_ICONS || {})[name];
    if (!body) {
      console.warn("missing icon:", name);
      body = '<circle cx="12" cy="12" r="9"/>';
    }
    return (
      '<svg class="icon ' + (cls || "") + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      body +
      "</svg>"
    );
  }
  function hydrateIcons(scope) {
    $$("[data-icon]", scope).forEach(function (el) {
      var tpl = document.createElement("template");
      tpl.innerHTML = icon(el.dataset.icon, el.className);
      el.replaceWith(tpl.content.firstChild);
    });
  }
  T.icon = icon;
  T.hydrate = hydrateIcons;
  T.html = function (el, markup) {
    el.innerHTML = markup;
    hydrateIcons(el);
  };

  /* ── navigation model ──────────────────────────────────────── */
  var NAV = [
    { items: [{ id: "overview", label: "Overview", icon: "layout-dashboard", href: "overview.html" }] },
    {
      label: "Directory",
      items: [
        { id: "domains", label: "Domains", icon: "network", href: "domains.html" },
        { id: "ldap", label: "LDAP Explorer", icon: "folder-tree", href: "ldap-explorer.html" },
        { id: "users", label: "Users", icon: "user", href: "planned.html?nav=users" },
        { id: "computers", label: "Computers", icon: "monitor", href: "computers.html" },
        { id: "groups", label: "Groups", icon: "users", href: "planned.html?nav=groups" },
        { id: "ous", label: "Organizational Units", icon: "folders", href: "planned.html?nav=ous" },
        { id: "gpos", label: "Group Policies", icon: "scroll-text", href: "planned.html?nav=gpos" },
      ],
    },
    {
      label: "Operations",
      items: [
        { id: "remote", label: "Remote Management", icon: "square-terminal", href: "planned.html?nav=remote" },
        { id: "tasks", label: "Tasks", icon: "list-checks", href: "tasks.html", count: "2", countClass: "count-info", countTitle: "2 running" },
        { id: "credentials", label: "Credentials", icon: "key-round", href: "credentials.html" },
      ],
    },
    {
      label: "Governance",
      items: [
        { id: "audit", label: "Audit Logs", icon: "file-clock", href: "audit-logs.html" },
        { id: "mcp", label: "MCP Server", icon: "bot", href: "mcp-server.html", count: "1", countClass: "count-agent", countTitle: "1 AI proposal awaiting approval" },
      ],
    },
  ];
  T.NAV = NAV;

  var current = document.body.dataset.nav || "";

  function navHtml() {
    return NAV.map(function (group) {
      return (
        '<div class="px-2 ' + (group.label ? "mt-3" : "") + '">' +
        (group.label ? '<div class="overline px-2 pb-1">' + group.label + "</div>" : "") +
        group.items
          .map(function (it) {
            return (
              '<a class="nav-item" href="' + it.href + '"' + (it.id === current ? ' aria-current="page"' : "") + ">" +
              icon(it.icon) +
              '<span class="flex-1 truncate">' + it.label + "</span>" +
              (it.count ? '<span class="count ' + it.countClass + '" title="' + it.countTitle + '">' + it.count + "</span>" : "") +
              "</a>"
            );
          })
          .join("") +
        "</div>"
      );
    }).join("");
  }

  var LOGO =
    '<svg viewBox="0 0 16 16" class="size-4 flex-none" aria-hidden="true"><rect width="16" height="16" rx="4" fill="var(--primary)"/><path d="M8 4.2v3.3M4.6 11.2V9.3a1.8 1.8 0 0 1 1.8-1.8h3.2a1.8 1.8 0 0 1 1.8 1.8v1.9" fill="none" stroke="#fff" stroke-width="1.3" stroke-linecap="round"/><circle cx="8" cy="4.2" r="1.3" fill="#fff"/><circle cx="4.6" cy="11.6" r="1.3" fill="#fff"/><circle cx="11.4" cy="11.6" r="1.3" fill="#fff"/></svg>';

  /* ── frame ─────────────────────────────────────────────────── */
  function frameHtml() {
    var mod = S.platform === "mac" ? "⌘" : "Ctrl";
    return (
      '<div class="flex h-screen flex-col">' +
      /* title bar: a drag region; window controls are drawn by the OS in the real app */
      '<header class="titlebar relative flex shrink-0 items-center gap-2 border-b border-sidebar-border bg-sidebar pr-2">' +
      /* macOS traffic lights (native, TitleBarStyle: hiddenInset) */
      '<div class="hidden w-[76px] shrink-0 items-center gap-2 pl-3.5 mac:flex" aria-hidden="true">' +
      '<span class="size-3 rounded-full bg-[#ff5f57]"></span><span class="size-3 rounded-full bg-[#febc2e]"></span><span class="size-3 rounded-full bg-[#28c840]"></span>' +
      "</div>" +
      /* Windows: app identity at the left edge */
      '<div class="hidden shrink-0 items-center gap-2 pl-3 win:flex">' + LOGO + '<span class="text-xs font-semibold">TouchAD</span></div>' +
      '<button class="btn btn-ghost btn-icon" data-toggle-sidebar title="Toggle sidebar">' + icon("panel-left") + "</button>" +
      /* scope switcher: project (engagement) / domain */
      '<button class="flex h-7 items-center gap-1.5 rounded-md px-1.5 text-sm hover:bg-sidebar-accent" data-open="scope">' +
      icon("shield-check", "size-3.5! text-muted-foreground") +
      '<span class="font-medium">Q4 Red Team Exercise</span>' +
      '<span class="tag">Exercise</span>' +
      '<span class="text-subtle-foreground">/</span>' +
      '<span class="font-medium">corp.example</span>' +
      icon("chevrons-up-down", "size-3! text-subtle-foreground") +
      "</button>" +
      '<div class="flex-1"></div>' +
      /* global search — centred on the window, not on the leftover space */
      '<button class="absolute left-1/2 flex h-7 w-[380px] -translate-x-1/2 items-center gap-2 rounded-md border border-sidebar-border bg-background px-2 text-sm text-subtle-foreground hover:border-input" data-open="search">' +
      icon("search", "size-3.5!") +
      '<span class="flex-1 text-left">Search objects, hosts, tasks…</span>' +
      '<span class="kbd">' + mod + '</span><span class="kbd">K</span>' +
      "</button>" +
      /* read-only / write mode */
      '<button class="hidden h-6 items-center gap-1.5 rounded-md border border-neutral-border bg-neutral-subtle px-2 text-xs font-semibold ro:flex" data-open="mode" title="Workspace is read-only">' +
      icon("lock", "size-3!") + "Read-only</button>" +
      '<button class="flex h-6 items-center gap-1.5 rounded-md border border-warning-border bg-warning-subtle px-2 text-xs font-semibold text-warning ro:hidden" data-open="mode" title="Write mode is time-boxed">' +
      icon("lock-open", "size-3!") + 'Write enabled<span class="num font-medium opacity-80">42:10</span></button>' +
      '<span class="vsep"></span>' +
      '<a class="btn btn-ghost h-7 gap-1 px-1.5" href="tasks.html?view=approvals" title="3 tasks awaiting your approval">' + icon("inbox") + '<span class="count count-warning">3</span></a>' +
      '<a class="btn btn-ghost h-7 gap-1 px-1.5" href="tasks.html" title="2 tasks running">' + icon("activity") + '<span class="count count-info">2</span></a>' +
      '<button class="btn btn-ghost btn-icon" data-toggle-theme title="Toggle theme">' + icon("sun", "hidden! dark:block!") + icon("moon", "dark:hidden!") + "</button>" +
      '<button class="ml-0.5 flex size-6 items-center justify-center rounded-full bg-secondary text-2xs font-semibold text-secondary-foreground" title="a.morgan — Operator">AM</button>' +
      /* Windows caption buttons (native overlay, TitleBarHeight: 40) */
      '<div class="-mr-2 ml-1 hidden h-full items-stretch win:flex" aria-hidden="true">' +
      '<span class="flex w-[46px] items-center justify-center text-muted-foreground"><svg width="10" height="10" viewBox="0 0 10 10"><path d="M0 5h10" stroke="currentColor"/></svg></span>' +
      '<span class="flex w-[46px] items-center justify-center text-muted-foreground"><svg width="10" height="10" viewBox="0 0 10 10"><rect x=".5" y=".5" width="9" height="9" fill="none" stroke="currentColor"/></svg></span>' +
      '<span class="flex w-[46px] items-center justify-center text-muted-foreground"><svg width="10" height="10" viewBox="0 0 10 10"><path d="M0 0l10 10M10 0L0 10" stroke="currentColor"/></svg></span>' +
      "</div>" +
      "</header>" +
      '<div class="flex min-h-0 flex-1">' +
      '<nav class="flex w-[var(--sidebar-width)] shrink-0 flex-col border-r border-sidebar-border bg-sidebar pt-2" data-sidebar>' +
      '<div class="min-h-0 flex-1 overflow-auto">' + navHtml() + "</div>" +
      '<div class="border-t border-sidebar-border p-2">' +
      '<a class="nav-item" href="settings.html"' + (current === "settings" ? ' aria-current="page"' : "") + ">" + icon("settings") + "<span>Settings</span></a>" +
      "</div>" +
      "</nav>" +
      '<div class="flex min-w-0 flex-1 flex-col" data-page-slot></div>' +
      "</div>" +
      '<footer class="statusbar">' +
      '<span class="status-item"><span class="dot dot-success"></span><span class="mono text-2xs!">dc01.corp.example</span><span>LDAPS :636 · 12 ms</span></span>' +
      '<span class="status-item">' + icon("user-round") + '<span class="mono text-2xs!">CORP\\t0-a.morgan</span></span>' +
      '<span class="status-item">' + icon("crosshair") + "Scope: 3 domains · 1,284 computers · ends 15 Dec 2026</span>" +
      '<span class="flex-1"></span>' +
      '<span class="status-item">' + icon("list-checks") + "2 running · 1 queued</span>" +
      '<span class="status-item">' + icon("bot") + 'MCP <span class="mono text-2xs!">127.0.0.1:8765</span> · 1 client</span>' +
      '<span class="status-item"><span class="dot dot-success size-1.5!"></span>Audit recording</span>' +
      '<span class="status-item mono text-2xs!">v0.1.0-dev</span>' +
      "</footer>" +
      "</div>" +
      overlaysHtml() +
      controlsHtml()
    );
  }

  /* ── shell overlays: scope switcher, search palette, mode popover ── */
  function overlaysHtml() {
    var mod = S.platform === "mac" ? "⌘" : "Ctrl";
    function result(ic, title, sub, right, active) {
      return (
        '<div class="menu-item h-9! ' + (active ? "is-active" : "") + '">' + icon(ic) +
        '<div class="min-w-0 flex-1"><span class="font-medium">' + title + '</span> <span class="mono ml-1 text-subtle-foreground">' + sub + "</span></div>" +
        (right || "") + "</div>"
      );
    }
    return (
      /* scope switcher */
      '<div data-dialog="scope" hidden><div class="fixed inset-0 z-40" data-close></div>' +
      '<div class="menu fixed top-[38px] left-[118px] z-50 w-[500px] win:left-[128px]">' +
      '<div class="flex gap-1">' +
      '<div class="w-1/2 border-r pr-1"><div class="menu-label">Project</div>' +
      '<div class="menu-item is-active h-auto! items-start! py-1.5">' + icon("shield-check", "mt-0.5") + '<div class="min-w-0 flex-1"><div class="font-medium">Q4 Red Team Exercise</div><div class="text-xs text-muted-foreground">Exercise · ends 15 Dec 2026</div></div>' + icon("check", "mt-0.5 text-link!") + "</div>" +
      '<div class="menu-item h-auto! items-start! py-1.5">' + icon("building-2", "mt-0.5") + '<div class="min-w-0 flex-1"><div class="font-medium">Corp IT Operations</div><div class="text-xs text-muted-foreground">Operations · no end date</div></div></div>' +
      '<div class="menu-item h-auto! items-start! py-1.5">' + icon("flask-conical", "mt-0.5") + '<div class="min-w-0 flex-1"><div class="font-medium">Lab sandbox</div><div class="text-xs text-muted-foreground">Exercise · expired 02 Nov 2026</div></div><span class="badge">Expired</span></div>' +
      '<div class="menu-sep"></div><div class="menu-item">' + icon("plus") + "New project…</div></div>" +
      '<div class="w-1/2"><div class="menu-label">Domain in scope</div>' +
      '<div class="menu-item">' + icon("layers") + '<span class="flex-1">All domains</span><span class="num text-xs text-subtle-foreground">3</span></div>' +
      '<div class="menu-item is-active"><span class="dot dot-success mx-[3px]"></span><span class="mono flex-1">corp.example</span>' + icon("check", "text-link!") + "</div>" +
      '<div class="menu-item"><span class="dot dot-success mx-[3px]"></span><span class="mono flex-1">emea.corp.example</span></div>' +
      '<div class="menu-item"><span class="dot dot-danger mx-[3px]"></span><span class="mono flex-1">lab.example</span><span class="text-xs text-danger">Bind failed</span></div>' +
      '<div class="menu-sep"></div><div class="menu-item">' + icon("settings-2") + "Manage connections…</div></div>" +
      "</div>" +
      '<div class="menu-sep"></div>' +
      '<div class="flex items-start gap-2 px-2 py-1.5 text-xs text-muted-foreground">' + icon("crosshair", "mt-0.5 size-3.5!") +
      "<div>Authorised scope: 3 domains, 1,284 computers, 2 excluded OUs. Rules of engagement <span class=\"mono\">ROE-2026-041</span> signed by j.alvarez. Targets outside the scope are shown but cannot be acted on.</div></div>" +
      "</div></div>" +
      /* search palette */
      '<div data-dialog="search" hidden><div class="scrim" data-close></div>' +
      '<div class="fixed top-[72px] left-1/2 z-50 w-[640px] -translate-x-1/2 overflow-hidden rounded-xl border bg-popover shadow-dialog">' +
      '<div class="flex h-11 items-center gap-2 border-b px-3">' + icon("search", "text-muted-foreground") +
      '<span class="flex-1 text-base">fin-ws<span class="term-cursor h-4! w-px! translate-y-[3px]! bg-foreground!"></span></span>' +
      '<span class="badge badge-outline">corp.example</span><span class="kbd">Esc</span></div>' +
      '<div class="flex items-center gap-1 border-b bg-sunken px-3 py-1.5 text-xs">' +
      '<span class="badge badge-info">All</span><span class="badge badge-outline">Computers 6</span><span class="badge badge-outline">Users 1</span><span class="badge badge-outline">Groups 1</span><span class="badge badge-outline">Tasks 2</span><span class="badge badge-outline">Actions</span>' +
      '<span class="flex-1"></span><span class="text-subtle-foreground">Prefix with <span class="mono">(</span> to run an LDAP filter</span></div>' +
      '<div class="max-h-[420px] overflow-auto p-1">' +
      '<div class="menu-label">Computers</div>' +
      result("monitor", "FIN-WS-0142", "10.20.31.142 · OU=Finance", '<span class="badge badge-success"><span class="dot dot-success"></span>Online</span>', true) +
      result("monitor", "FIN-WS-0143", "10.20.31.143 · OU=Finance", '<span class="badge"><span class="dot"></span>Offline</span>') +
      result("monitor", "FIN-WS-0150", "— · OU=Finance", '<span class="badge badge-outline"><span class="dot dot-hollow"></span>Directory only</span>') +
      '<div class="menu-label">Users</div>' +
      result("user", "svc-fin-ws-deploy", "CN=svc-fin-ws-deploy,OU=Service Accounts", '<span class="badge badge-warning">Service account</span>') +
      '<div class="menu-label">Groups</div>' +
      result("users", "FIN-WS-LocalAdmins", "Security · Global · 14 members", "") +
      '<div class="menu-label">Tasks</div>' +
      result("list-checks", "Restart Spooler on FIN-WS-*", "T-2291 · 38 targets", '<span class="badge badge-info">Running 21/38</span>') +
      '<div class="menu-label">Actions</div>' +
      result("square-terminal", "Open terminal on FIN-WS-0142", "WinRM · PowerShell", '<span class="kbd">' + mod + '</span><span class="kbd">T</span>') +
      result("filter", "Filter Computers by “fin-ws”", "name=fin-ws*", "") +
      "</div>" +
      '<div class="flex items-center gap-3 border-t bg-sunken px-3 py-1.5 text-2xs text-muted-foreground"><span><span class="kbd">↑</span> <span class="kbd">↓</span> navigate</span><span><span class="kbd">↵</span> open</span><span><span class="kbd">' + mod + '</span> <span class="kbd">↵</span> open in new tab</span><span class="flex-1"></span><span>Searching cached directory · synced 2 min ago</span></div>' +
      "</div></div>" +
      /* mode popover */
      '<div data-dialog="mode" hidden><div class="fixed inset-0 z-40" data-close></div>' +
      '<div class="menu fixed top-[38px] right-[150px] z-50 w-[340px] p-3 win:right-[290px]">' +
      '<div class="hidden ro:block"><div class="flex items-center gap-2 font-semibold">' + icon("lock") + "Workspace is read-only</div>" +
      '<p class="mt-1 text-sm text-muted-foreground">Directory writes, remote commands, file changes and service control are locked. Queries, exports and diagnostics still work.</p>' +
      '<div class="mt-3 flex items-center gap-2"><div class="select flex-1"><span>Enable for 45 minutes</span>' + icon("chevron-down") + '</div><button class="btn btn-primary" data-set-mode="rw">Enable write mode</button></div>' +
      '<p class="mt-2 text-xs text-subtle-foreground">Confirmed in a system dialog. Recorded in the audit log.</p></div>' +
      '<div class="ro:hidden"><div class="flex items-center gap-2 font-semibold text-warning">' + icon("lock-open") + 'Write mode enabled<span class="num ml-auto font-medium">42:10 left</span></div>' +
      '<p class="mt-1 text-sm text-muted-foreground">Changes to the directory and to remote hosts are allowed for this project. High-risk actions still require confirmation or approval.</p>' +
      '<div class="mt-3 flex justify-end gap-2"><button class="btn btn-outline">Extend 30 min</button><button class="btn btn-outline" data-set-mode="ro">' + icon("lock") + "Return to read-only</button></div></div>" +
      "</div></div>"
    );
  }

  /* ── mockup-only controls (hidden in screenshots) ─────────── */
  function controlsHtml() {
    if (S.shot) return "";
    return (
      '<div class="fixed right-3 bottom-9 z-[60] flex items-center gap-2 rounded-lg border bg-popover px-2 py-1.5 text-xs shadow-popover" data-mock-controls>' +
      '<span class="overline">Mockup</span>' +
      '<div class="segmented h-6!"><button data-set-theme="light">Light</button><button data-set-theme="dark">Dark</button></div>' +
      '<div class="segmented h-6!"><button data-set-platform="mac">macOS</button><button data-set-platform="win">Windows</button></div>' +
      '<div class="segmented h-6!"><button data-set-mode="ro">Read-only</button><button data-set-mode="rw">Write</button></div>' +
      '<a class="btn btn-ghost btn-sm" href="index.html">All screens</a>' +
      "</div>"
    );
  }

  /* ── mount ─────────────────────────────────────────────────── */
  var page = $("#page");
  var holder = document.createElement("div");
  holder.innerHTML = frameHtml();
  var extras = $$("body > [data-dialog]");
  while (holder.firstChild) document.body.appendChild(holder.firstChild);
  if (page) $("[data-page-slot]").appendChild(page);
  extras.forEach(function (el) {
    document.body.appendChild(el);
  });
  hydrateIcons(document.body);

  /* ── views (tabs / sub-pages inside one mockup file) ───────── */
  function setView(view) {
    S.view = view;
    $$("[data-show]").forEach(function (el) {
      el.hidden = el.dataset.show.split(" ").indexOf(view) < 0;
    });
    $$("[data-set-view]").forEach(function (el) {
      el.setAttribute("aria-selected", String(el.dataset.setView === view));
      el.classList.toggle("is-active", el.dataset.setView === view);
    });
    document.dispatchEvent(new CustomEvent("touchad:view", { detail: view }));
  }
  T.setView = setView;
  var defaultView = document.body.dataset.defaultView;
  if (defaultView) setView(S.view || defaultView);

  /* ── dialogs ───────────────────────────────────────────────── */
  function openDialog(id) {
    $$("[data-dialog]").forEach(function (el) {
      el.hidden = el.dataset.dialog !== id;
    });
  }
  T.openDialog = openDialog;
  if (S.dialog) openDialog(S.dialog);

  function syncControls() {
    $$("[data-set-theme]").forEach(function (b) {
      b.classList.toggle("is-active", b.dataset.setTheme === S.theme);
    });
    $$("[data-set-platform]").forEach(function (b) {
      b.classList.toggle("is-active", b.dataset.setPlatform === S.platform);
    });
    $$("[data-mock-controls] [data-set-mode]").forEach(function (b) {
      b.classList.toggle("is-active", b.dataset.setMode === S.mode);
    });
  }
  syncControls();

  document.addEventListener("click", function (e) {
    var t = e.target.closest(
      "[data-open],[data-close],[data-set-view],[data-set-theme],[data-set-platform],[data-set-mode],[data-toggle-theme],[data-toggle-sidebar],a[href]"
    );
    if (!t) return;
    if (t.dataset.setView) return setView(t.dataset.setView);
    if (t.dataset.open) return openDialog(t.dataset.open);
    if ("close" in t.dataset) return openDialog(null);
    if (t.dataset.setTheme) T.set("theme", t.dataset.setTheme);
    else if (t.dataset.setPlatform) {
      T.set("platform", t.dataset.setPlatform);
      location.reload();
    } else if (t.dataset.setMode) {
      T.set("mode", t.dataset.setMode);
      openDialog(null);
    } else if ("toggleTheme" in t.dataset) T.set("theme", S.theme === "dark" ? "light" : "dark");
    else if ("toggleSidebar" in t.dataset) $("[data-sidebar]").classList.toggle("hidden");
    else if (t.tagName === "A") {
      /* carry the current theme/platform/mode across pages (file:// has no shared storage in some browsers) */
      var href = t.getAttribute("href");
      if (/^[a-z-]+\.html/.test(href) && !e.metaKey && !e.ctrlKey) {
        e.preventDefault();
        var u = new URL(href, location.href);
        u.searchParams.set("theme", S.theme);
        u.searchParams.set("platform", S.platform);
        u.searchParams.set("mode", S.mode);
        location.href = u.href;
      }
      return;
    }
    syncControls();
  });

  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") openDialog(null);
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openDialog("search");
    }
  });
})();
