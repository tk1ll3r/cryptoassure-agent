/* ==========================================================================
   CryptoAssure Studio — client runtime (vanilla JS, one classic script, no build)
   Composer with targets named in the prompt, DeepSeek-Harness-style menus,
   live trajectory over SSE (resumable), findings inspector and settings.
   ========================================================================== */
(() => {
  "use strict";

  const $ = (sel, root = document) => (root && root.querySelector ? root.querySelector(sel) : null);
  const $$ = (sel, root = document) => (root && root.querySelectorAll ? Array.from(root.querySelectorAll(sel)) : []);

  const EFFORT_LABELS = { off: "Off", low: "Low", medium: "Medium", high: "High", xhigh: "Xhigh", max: "Max" };
  const DEFAULT_EFFORTS = ["low", "medium", "high"];
  const PROCESS_TITLE_MINIMUM_MS = 150;
  const COLLAPSED_SUMMARY_ROWS = 4;
  const nowMs = () => (typeof performance !== "undefined" && performance.now ? performance.now() : Date.now());

  /* ---- i18n ---- */
  let I18N = {};
  function loadI18n() {
    const el = $("#studio-i18n");
    if (!el) return;
    try { I18N = JSON.parse(el.textContent || "{}") || {}; } catch (_) { I18N = {}; }
  }
  function T(key, vars) {
    let s = I18N[key] || key;
    if (vars) Object.keys(vars).forEach((k) => { s = s.split(`{${k}}`).join(String(vars[k])); });
    return s;
  }

  function esc(str) {
    return String(str ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function capWord(str) {
    const s = String(str ?? "").trim();
    return s ? s.charAt(0).toUpperCase() + s.slice(1) : "";
  }
  function cssEscape(str) {
    return typeof CSS !== "undefined" && typeof CSS.escape === "function" ? CSS.escape(String(str)) : String(str).replace(/["\\]/g, "\\$&");
  }
  function fmtNum(n) {
    if (n === null || n === undefined || Number.isNaN(Number(n))) return "0";
    const v = Number(n);
    if (v >= 1_000_000) return (v / 1_000_000).toFixed(2) + "M";
    if (v >= 10_000) return (v / 1_000).toFixed(1) + "K";
    return v.toLocaleString("en-US");
  }
  function fmtDuration(ms) {
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
    return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
  }
  function tailId(s) {
    const parts = String(s || "").split(":");
    return parts[parts.length - 1];
  }
  function latestParagraphFirstLine(text) {
    const clean = String(text || "").replace(/\*\*/g, "").trim();
    if (!clean) return T("run.thinking");
    const parts = clean.split(/\n+/).map((x) => x.trim()).filter(Boolean);
    return (parts[parts.length - 1] || clean).slice(0, 140);
  }
  function isTyping(e) {
    const tg = e && e.target;
    const tag = tg && tg.tagName ? String(tg.tagName).toLowerCase() : "";
    return tag === "input" || tag === "textarea" || tag === "select" || Boolean(tg && tg.isContentEditable);
  }
  function setCookie(name, value) {
    try { document.cookie = `${name}=${encodeURIComponent(value)}; path=/; max-age=31536000; samesite=lax`; } catch (_) {}
  }
  const isMac = (() => {
    try { return /Mac|iPhone|iPad/.test((typeof navigator !== "undefined" && (navigator.platform || navigator.userAgent)) || ""); } catch (_) { return false; }
  })();
  async function readJson(r) {
    try { return await r.json(); } catch (_) { return {}; }
  }
  function errText(d, status) {
    const det = d && d.detail;
    if (typeof det === "string") return det;
    if (det && typeof det === "object") return det.message || JSON.stringify(det);
    return (d && d.error) || `HTTP ${status}`;
  }

  /* ---- Toasts (the stack is the single live region) ---- */
  function toast(message, kind = "info") {
    const stack = $("#toast-stack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.innerHTML = `<span class="dot ${kind === "ok" ? "on" : kind === "err" ? "danger" : "pulse"}"></span><span>${esc(message)}</span>`;
    stack.appendChild(el);
    setTimeout(() => {
      if (el.style) el.style.opacity = "0";
      setTimeout(() => el.remove && el.remove(), 220);
    }, 3400);
  }

  /* ---- Theme (light default; light | dark | system) ---- */
  function themePref() {
    try { return localStorage.getItem("t3_theme") || document.documentElement.dataset.themePref || "light"; } catch (_) { return "light"; }
  }
  function applyTheme(pref) {
    const root = document.documentElement;
    let dark = pref === "dark";
    if (pref === "system") {
      try { dark = Boolean(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches); } catch (_) { dark = false; }
    }
    root.classList.add("theme-switching");
    root.dataset.theme = dark ? "dark" : "light";
    root.dataset.themePref = pref;
    void root.offsetHeight;
    if (typeof requestAnimationFrame === "function") requestAnimationFrame(() => root.classList.remove("theme-switching"));
    else root.classList.remove("theme-switching");
    try { localStorage.setItem("t3_theme", pref); } catch (_) {}
    setCookie("ca_theme", pref);
    $$("[data-theme-choice]").forEach((b) => {
      const on = b.dataset.themeChoice === pref;
      b.classList.toggle("active", on);
      if (b.setAttribute) b.setAttribute("aria-checked", String(on));
    });
  }
  function initTheme() {
    const btn = $("#theme-toggle");
    if (btn) {
      btn.addEventListener("click", () => {
        const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
        applyTheme(next);
      });
    }
    $$("[data-theme-choice]").forEach((b) => b.addEventListener("click", () => applyTheme(b.dataset.themeChoice)));
    const pref = themePref();
    $$("[data-theme-choice]").forEach((b) => b.classList.toggle("active", b.dataset.themeChoice === pref));
  }

  /* ---- Sidebar ---- */
  function initSidebar() {
    const collapseBtn = $("#sidebar-collapse-btn");
    const mobileBtn = $("#mobile-menu-btn");
    const backdrop = $("#sidebar-backdrop");
    const filterInput = $("#sessions-filter-input");
    const filterBox = $("#sessions-filter");
    const searchBtn = $("#sessions-search-btn");
    const toggleAllBtn = $("#folders-toggle-all-btn");
    const ctxMenu = $("#ws-context-menu");
    const resizer = $("#sidebar-resizer");

    // Restore persisted custom sidebar width on desktop
    try {
      const savedW = Number(localStorage.getItem("t3_sidebar_w") || 0);
      if (savedW >= 220 && savedW <= 420) document.documentElement.style.setProperty("--sidebar-w", `${savedW}px`);
    } catch (_) {}

    if (resizer) {
      resizer.addEventListener("mousedown", (e) => {
        e.preventDefault();
        resizer.classList.add("dragging");
        const onMove = (ev) => {
          const w = Math.max(220, Math.min(420, ev.clientX));
          document.documentElement.style.setProperty("--sidebar-w", `${w}px`);
        };
        const onUp = () => {
          resizer.classList.remove("dragging");
          document.removeEventListener("mousemove", onMove);
          document.removeEventListener("mouseup", onUp);
          const cur = parseInt(getComputedStyle(document.documentElement).getPropertyValue("--sidebar-w"), 10);
          if (cur >= 220 && cur <= 420) {
            try { localStorage.setItem("t3_sidebar_w", String(cur)); } catch (_) {}
          }
        };
        document.addEventListener("mousemove", onMove);
        document.addEventListener("mouseup", onUp);
      });
    }

    if (collapseBtn) {
      collapseBtn.addEventListener("click", () => {
        const collapsed = document.documentElement.dataset.sidebar === "collapsed";
        document.documentElement.dataset.sidebar = collapsed ? "expanded" : "collapsed";
        try { localStorage.setItem("t3_sidebar", collapsed ? "expanded" : "collapsed"); } catch (_) {}
      });
    }
    if (mobileBtn) {
      mobileBtn.addEventListener("click", () => {
        const open = document.documentElement.dataset.sidebarMobile === "open";
        document.documentElement.dataset.sidebarMobile = open ? "closed" : "open";
      });
    }
    if (backdrop) backdrop.addEventListener("click", () => { document.documentElement.dataset.sidebarMobile = "closed"; });

    // Collapsible folder state persisted in localStorage
    const loadCollapsed = () => {
      try { return new Set(JSON.parse(localStorage.getItem("t3_collapsed_folders") || "[]")); } catch (_) { return new Set(); }
    };
    const saveCollapsed = (set) => {
      try { localStorage.setItem("t3_collapsed_folders", JSON.stringify(Array.from(set))); } catch (_) {}
    };
    const collapsedSet = loadCollapsed();
    const setGroupCollapsed = (grp, isCollapsed, persist = true) => {
      if (!grp) return;
      const key = grp.dataset.folderKey;
      grp.classList.toggle("collapsed", isCollapsed);
      const btn = grp.querySelector(":scope > .ws-row > .ws-toggle");
      if (btn) btn.setAttribute("aria-expanded", String(!isCollapsed));
      if (persist && key) {
        if (isCollapsed) collapsedSet.add(key);
        else collapsedSet.delete(key);
        saveCollapsed(collapsedSet);
      }
    };
    $$(".ws-group[data-folder-key]").forEach((grp) => {
      const key = grp.dataset.folderKey;
      const hasActive = grp.dataset.hasActive === "1" || Boolean(grp.querySelector(".session-item.active"));
      if (hasActive) {
        collapsedSet.delete(key);
        setGroupCollapsed(grp, false, false);
      } else if (collapsedSet.has(key)) {
        setGroupCollapsed(grp, true, false);
      }
    });
    const syncToggleAllBtn = () => {
      if (!toggleAllBtn) return;
      const groups = $$(".ws-group[data-folder-key]");
      const allClosed = groups.length > 0 && groups.every((g) => g.classList.contains("collapsed"));
      toggleAllBtn.dataset.allCollapsed = allClosed ? "1" : "0";
      const lbl = allClosed ? T("nav.expand_all") : T("nav.collapse_all");
      toggleAllBtn.title = lbl;
      toggleAllBtn.setAttribute("aria-label", lbl);
    };
    syncToggleAllBtn();

    $$("[data-toggle-folder]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const grp = btn.closest(".ws-group");
        setGroupCollapsed(grp, !grp.classList.contains("collapsed"), true);
        syncToggleAllBtn();
      });
    });
    $$(".vf-title-wrap").forEach((el) => {
      el.addEventListener("click", () => {
        const grp = el.closest(".ws-group");
        setGroupCollapsed(grp, !grp.classList.contains("collapsed"), true);
        syncToggleAllBtn();
      });
    });
    if (toggleAllBtn) {
      toggleAllBtn.addEventListener("click", () => {
        const shouldExpand = toggleAllBtn.dataset.allCollapsed === "1";
        $$(".ws-group[data-folder-key]").forEach((grp) => setGroupCollapsed(grp, !shouldExpand, true));
        syncToggleAllBtn();
      });
    }

    // Expand "+N more" sessions in a folder
    $$("[data-expand-more]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const grp = btn.closest(".ws-group");
        if (!grp) return;
        const expanded = grp.classList.toggle("show-all");
        btn.textContent = expanded ? T("sidebar.show_less") : T("sidebar.show_more", { n: btn.dataset.moreCount || "" });
      });
    });

    // Delete individual session
    $$("[data-delete-run]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.preventDefault();
        e.stopPropagation();
        const rid = btn.dataset.deleteRun;
        if (!rid || !window.confirm(T("sidebar.delete_run_confirm"))) return;
        btn.disabled = true;
        try {
          const r = await fetch(`/api/runs/${encodeURIComponent(rid)}`, { method: "DELETE" });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(T("sidebar.run_deleted"), "ok");
          const row = btn.closest(".session-row");
          if (row) row.remove();
          if (window.location.pathname === `/runs/${rid}`) window.location.href = "/";
        } catch (err) {
          toast(err.message, "err");
          btn.disabled = false;
        }
      });
    });

    // Search sessions + auto-expand matching folders
    if (searchBtn && filterBox) {
      searchBtn.addEventListener("click", () => {
        filterBox.hidden = !filterBox.hidden;
        if (searchBtn.setAttribute) searchBtn.setAttribute("aria-expanded", String(!filterBox.hidden));
        if (!filterBox.hidden && filterInput && filterInput.focus) filterInput.focus();
      });
    }
    if (filterInput) {
      filterInput.addEventListener("input", () => {
        const q = filterInput.value.trim().toLowerCase();
        $$(".session-row").forEach((row) => {
          const hay = (row.dataset.search || row.textContent || "").toLowerCase();
          const show = !q || hay.includes(q);
          row.style.display = show ? "" : "none";
          if (q && show) {
            row.classList.remove("session-extra");
            const parentGrp = row.closest(".ws-group");
            if (parentGrp) setGroupCollapsed(parentGrp, false, false);
            const outerVf = parentGrp?.parentElement?.closest(".vf-group");
            if (outerVf) setGroupCollapsed(outerVf, false, false);
          }
        });
      });
    }

    // Virtual folder create / rename / delete
    const vfModalTitle = $("#vfolder-modal-title");
    const vfIdInput = $("#vfolder-id-input");
    const vfNameInput = $("#vfolder-name-input");
    const vfForm = $("#vfolder-form");
    const vfErr = $("#vfolder-modal-err");
    const openNewVfBtn = $("#open-new-vfolder-btn");
    const openVfModal = (id = "", name = "") => {
      closeMenus();
      if (vfIdInput) vfIdInput.value = id;
      if (vfNameInput) vfNameInput.value = name;
      if (vfModalTitle) vfModalTitle.textContent = id ? T("sidebar.rename_folder") : T("sidebar.group_modal_title");
      if (vfErr) { vfErr.textContent = ""; vfErr.classList.remove("show"); }
      openModal("vfolder-modal");
    };
    if (openNewVfBtn) openNewVfBtn.addEventListener("click", () => openVfModal("", ""));
    $$("[data-rename-vfolder]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        openVfModal(btn.dataset.renameVfolder, btn.dataset.vfolderName || "");
      });
    });
    $$("[data-delete-vfolder]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const fid = btn.dataset.deleteVfolder;
        const fname = btn.dataset.vfolderName || fid;
        if (!window.confirm(T("sidebar.delete_folder_confirm", { name: fname }))) return;
        try {
          const r = await fetch(`/api/sidebar/folders/${encodeURIComponent(fid)}`, { method: "DELETE" });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(T("sidebar.folder_deleted"), "ok");
          window.location.reload();
        } catch (err) {
          toast(err.message, "err");
        }
      });
    });
    if (vfForm) {
      vfForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fid = (vfIdInput?.value || "").trim();
        const name = (vfNameInput?.value || "").trim();
        if (!name) return;
        try {
          const url = fid ? `/api/sidebar/folders/${encodeURIComponent(fid)}` : "/api/sidebar/folders";
          const method = fid ? "PATCH" : "POST";
          const r = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(T("sidebar.folder_saved", { name }), "ok");
          closeModal("vfolder-modal");
          window.location.reload();
        } catch (err) {
          if (vfErr) { vfErr.textContent = err.message; vfErr.classList.add("show"); }
        }
      });
    }

    // Add GitHub repo / URL modal
    const openRepoBtn = $("#open-add-repo-btn");
    const repoForm = $("#add-repo-form");
    const repoInput = $("#add-repo-spec-input");
    const repoErr = $("#add-repo-err");
    if (openRepoBtn) {
      openRepoBtn.addEventListener("click", () => {
        closeMenus();
        if (repoErr) { repoErr.textContent = ""; repoErr.classList.remove("show"); }
        openModal("add-repo-modal");
      });
    }
    if (repoForm) {
      repoForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const spec = (repoInput?.value || "").trim();
        if (!spec) return;
        const submitBtn = $("#add-repo-save-btn");
        if (submitBtn) submitBtn.disabled = true;
        const postRepo = async (ack = []) => {
          const r = await fetch("/api/workspaces/add-repo", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ spec, scope_ack: ack }),
          });
          const d = await readJson(r);
          if (r.status === 409 && d.detail && d.detail.needs_scope_ack) {
            const hosts = d.detail.needs_scope_ack.map((x) => String(x.url || x.spec).replace(/^https?:\/\//, "").split("/")[0].split(":")[0]);
            if (window.confirm(`${T("scope.title")}: ${hosts.join(", ")}`)) return postRepo(hosts);
            return;
          }
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(T("sidebar.repo_added", { name: d.name || d.target_id }), "ok");
          closeModal("add-repo-modal");
          window.location.href = `/?target=${encodeURIComponent(d.target_id)}`;
        };
        try {
          await postRepo([]);
        } catch (err) {
          if (repoErr) { repoErr.textContent = err.message; repoErr.classList.add("show"); }
        } finally {
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    }

    // Workspace context menu (...)
    let vfolders = [];
    const vfDataEl = $("#studio-sidebar-folders");
    if (vfDataEl) {
      try { vfolders = JSON.parse(vfDataEl.textContent || "[]") || []; } catch (_) {}
    }
    $$("[data-ws-menu-btn]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!ctxMenu) return;
        const tid = btn.dataset.wsMenuBtn;
        const tname = btn.dataset.wsName || tid;
        const attached = btn.dataset.wsAttached === "1";
        const pinned = btn.dataset.wsPinned === "1";
        const moveItems = vfolders.map((vf) =>
          `<button type="button" class="menu-item" role="menuitem" data-ctx-move="${esc(vf.id)}"><span class="mi-text"><span class="mi-title">${esc(T("sidebar.move_to_folder"))}: ${esc(vf.name)}</span></span></button>`
        ).join("") + (vfolders.length ? `<button type="button" class="menu-item" role="menuitem" data-ctx-move=""><span class="mi-text"><span class="mi-title">${esc(T("sidebar.move_ungroup"))}</span></span></button>` : "");
        ctxMenu.innerHTML = `
          <a class="menu-item" role="menuitem" href="/?target=${encodeURIComponent(tid)}"><span class="mi-text"><span class="mi-title">${esc(T("sidebar.new_in_folder"))}</span></span></a>
          <button type="button" class="menu-item" role="menuitem" data-ctx-pin="${esc(tid)}"><span class="mi-text"><span class="mi-title">${esc(pinned ? T("sidebar.unpin") : T("sidebar.pin"))}</span></span></button>
          <a class="menu-item" role="menuitem" href="/targets/${encodeURIComponent(tid)}"><span class="mi-text"><span class="mi-title">${esc(T("run.target_profile"))}</span></span></a>
          ${moveItems ? `<div class="menu-sep"></div>${moveItems}` : ""}
          ${attached ? `<div class="menu-sep"></div>
            <button type="button" class="menu-item" role="menuitem" data-ctx-resync="${esc(tid)}"><span class="mi-text"><span class="mi-title">${esc(T("nav.resync", { name: tname }))}</span></span></button>
            <button type="button" class="menu-item" role="menuitem" data-ctx-unlink="${esc(tid)}"><span class="mi-text"><span class="mi-title st-FAIL">${esc(T("sidebar.unlink"))}</span></span></button>` : ""}`;
        closeMenus(ctxMenu);
        const rect = btn.getBoundingClientRect();
        ctxMenu.style.top = `${Math.min(window.innerHeight - 220, rect.bottom + 4)}px`;
        ctxMenu.style.left = `${Math.max(8, Math.min(window.innerWidth - 230, rect.left))}px`;
        ctxMenu.hidden = false;

        $("[data-ctx-pin]", ctxMenu)?.addEventListener("click", async () => {
          closeMenus();
          const r = await fetch("/api/sidebar/pin", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ target_id: tid }) });
          if (r.ok) window.location.reload();
        });
        $$("[data-ctx-move]", ctxMenu).forEach((mb) => {
          mb.addEventListener("click", async () => {
            closeMenus();
            const r = await fetch("/api/sidebar/folders/assign", {
              method: "POST", headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ target_id: tid, folder_id: mb.dataset.ctxMove || null }),
            });
            if (r.ok) { toast(T("sidebar.moved", { name: tname }), "ok"); window.location.reload(); }
          });
        });
        $("[data-ctx-resync]", ctxMenu)?.addEventListener("click", async () => {
          closeMenus();
          const r = await fetch("/api/workspaces/sync", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ target_id: tid }) });
          const d = await readJson(r);
          if (r.ok) toast(T("folder.resynced", { name: tname, langs: Object.keys(d.languages || {}).join(", ") || "-" }), "ok");
          else toast(errText(d, r.status), "err");
        });
        $("[data-ctx-unlink]", ctxMenu)?.addEventListener("click", async () => {
          closeMenus();
          if (!window.confirm(T("sidebar.unlink_confirm", { name: tname }))) return;
          const r = await fetch(`/api/workspaces/${encodeURIComponent(tid)}`, { method: "DELETE" });
          const d = await readJson(r);
          if (r.ok) { toast(T("sidebar.unlinked", { name: tname }), "ok"); window.location.reload(); }
          else toast(errText(d, r.status), "err");
        });
      });
    });

    $$("[data-shortcut]").forEach((el) => {
      if (el.dataset.shortcut === "k") el.textContent = isMac ? "⌘K" : "Ctrl+K";
    });
  }

  /* ---- Modals: focus trap, focus return ---- */
  let lastFocus = null;
  const FOCUSABLE = "input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled]), a[href]";
  function openModal(id) {
    const el = $(`#${cssEscape(id)}`);
    if (!el) return;
    lastFocus = typeof document !== "undefined" ? document.activeElement : null;
    el.classList.add("open");
    el.setAttribute("aria-hidden", "false");
    const first = $("input:not([type=hidden]), select, textarea", el) || $("button", el);
    if (first && typeof first.focus === "function") setTimeout(() => first.focus(), 20);
  }
  function closeModal(id) {
    const el = $(`#${cssEscape(id)}`);
    if (!el) return;
    el.classList.remove("open");
    el.setAttribute("aria-hidden", "true");
    if (lastFocus && typeof lastFocus.focus === "function") {
      try { lastFocus.focus(); } catch (_) {}
    }
    lastFocus = null;
  }
  function closeAllOverlays() {
    $$(".modal-backdrop.open, .drawer-backdrop.open").forEach((el) => {
      el.classList.remove("open");
      el.setAttribute("aria-hidden", "true");
    });
    closeMenus();
    document.documentElement.dataset.sidebarMobile = "closed";
  }
  function trapFocus(e) {
    if (e.key !== "Tab") return;
    const open = $(".modal-backdrop.open, .drawer-backdrop.open");
    if (!open) return;
    const items = $$(FOCUSABLE, open).filter((x) => !x.hidden && x.offsetParent !== null);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }

  /* ---- Popover menus ---- */
  function closeMenus(except) {
    $$(".menu").forEach((m) => {
      if (m === except || m.id === "composer-popup") return;
      m.hidden = true;
    });
    $$("[data-menu]").forEach((b) => {
      if (!except || b.dataset.menu !== except.id) b.setAttribute("aria-expanded", "false");
    });
  }
  function initMenus() {
    $$("[data-menu]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        if (e && e.stopPropagation) e.stopPropagation();
        const menu = $(`#${cssEscape(btn.dataset.menu)}`);
        if (!menu) return;
        const willOpen = menu.hidden;
        closeMenus(willOpen ? menu : null);
        menu.hidden = !willOpen;
        btn.setAttribute("aria-expanded", String(willOpen));
        if (willOpen) {
          const first = $(".menu-item, select", menu);
          if (first && first.focus) setTimeout(() => first.focus(), 10);
        }
      });
    });
    $$("[data-set-select]").forEach((item) => {
      item.addEventListener("click", () => {
        const sel = $(`#${cssEscape(item.dataset.setSelect)}`);
        if (sel) {
          sel.value = item.dataset.value;
          if (sel.dispatchEvent && typeof Event === "function") sel.dispatchEvent(new Event("change"));
        }
        const lbl = item.dataset.labelTarget ? $(`#${cssEscape(item.dataset.labelTarget)}`) : null;
        if (lbl) lbl.textContent = item.dataset.label || item.dataset.value;
        const menu = item.closest ? item.closest(".menu") : null;
        $$("[data-set-select]", menu).forEach((x) => {
          const on = x === item;
          x.classList.toggle("checked", on);
          x.setAttribute("aria-checked", String(on));
        });
        closeMenus();
      });
    });
    if (typeof document.addEventListener === "function") {
      document.addEventListener("click", (e) => {
        const inside = e.target && e.target.closest ? e.target.closest(".menu, [data-menu]") : null;
        if (!inside) closeMenus();
      });
    }
    $$("select[data-nav-on-change]").forEach((sel) => {
      sel.addEventListener("change", () => { window.location.href = sel.dataset.navOnChange + encodeURIComponent(sel.value); });
    });
  }

  /* ---- Active model + effort ---- */
  const StudioState = {
    llm: null,
    selection: { connection: "", model: "", effort: "high", efforts: ["low", "medium", "high"], thinking: "adaptive", ok: true, transport: "" },
  };

  function resolveModelMeta(connectionName, modelId) {
    if (!StudioState.llm || !Array.isArray(StudioState.llm.connections)) return null;
    const conn = StudioState.llm.connections.find((c) => c.name === connectionName);
    if (!conn) return null;
    const model = (conn.models || []).find((m) => m.id === modelId) || (conn.models || [])[0] || null;
    return { conn, model };
  }

  function clampEffortForList(efforts, desired, thinking = "unknown") {
    const list = Array.isArray(efforts) ? efforts : [];
    const want = String(desired || "").trim().toLowerCase();
    if (!list.length) return thinking === "none" ? "" : want === "off" ? "off" : "";
    if (want === "off") return "off";
    if (want && list.includes(want)) return want;
    const order = ["low", "medium", "high", "xhigh", "max"];
    const numeric = list.filter((lv) => order.includes(lv));
    if (!numeric.length) return list[0] || "";
    const wantIdx = order.includes(want) ? order.indexOf(want) : order.indexOf("high");
    return numeric.reduce((best, cur) => (Math.abs(order.indexOf(cur) - wantIdx) < Math.abs(order.indexOf(best) - wantIdx) ? cur : best));
  }

  function populateEffortSelect(selectEl, efforts, selectedEffort, thinking = "unknown", allowOff = true) {
    if (!selectEl) return;
    const list = Array.isArray(efforts) ? efforts : [];
    if (!list.length) {
      selectEl.innerHTML = `<option value="off">Auto</option>`;
      selectEl.value = "off";
      selectEl.disabled = true;
      return;
    }
    selectEl.disabled = false;
    const ordered = [];
    if (allowOff && thinking !== "none") ordered.push("off");
    list.forEach((lv) => { if (!ordered.includes(lv)) ordered.push(lv); });
    selectEl.innerHTML = ordered.map((lv) => `<option value="${esc(lv)}">${esc(EFFORT_LABELS[lv] || capWord(lv))}</option>`).join("");
    selectEl.value = clampEffortForList(list, selectedEffort, thinking) || ordered[0] || "high";
  }

  function initActiveSelectionFromDOM() {
    const el = $("#studio-initial-llm");
    if (el) {
      try {
        const d = JSON.parse(el.textContent || "{}");
        StudioState.selection = {
          connection: d.connection || "", model: d.model || "", effort: d.effort || "high",
          efforts: Array.isArray(d.efforts) ? d.efforts : DEFAULT_EFFORTS, thinking: d.thinking || "unknown", ok: Boolean(d.ok), transport: d.transport || "",
        };
      } catch (_) {}
    }
    try {
      const saved = sessionStorage.getItem("t3_active_selection");
      if (saved) {
        const parsed = JSON.parse(saved);
        if (parsed && parsed.connection) StudioState.selection = { ...StudioState.selection, ...parsed };
      }
    } catch (_) {}
    syncModelBadges();
  }

  function setImmediateSelection(sel, silent = false) {
    const merged = { ...StudioState.selection, ...sel };
    const meta = resolveModelMeta(merged.connection, merged.model);
    if (meta && meta.model) {
      merged.efforts = Array.isArray(meta.model.efforts) ? meta.model.efforts : DEFAULT_EFFORTS;
      merged.thinking = meta.model.thinking || merged.thinking || "unknown";
      merged.ok = Boolean(meta.conn.ok);
      merged.transport = meta.conn.transport || "";
      merged.effort = clampEffortForList(merged.efforts, merged.effort, merged.thinking);
    }
    StudioState.selection = merged;
    try { sessionStorage.setItem("t3_active_selection", JSON.stringify(StudioState.selection)); } catch (_) {}
    syncModelBadges();
    if (!silent) {
      const effText = StudioState.selection.effort ? ` (${capWord(StudioState.selection.effort)})` : "";
      toast(T("model.selected", { name: `${StudioState.selection.connection} · ${StudioState.selection.model}${effText}` }), "ok");
    }
  }

  function syncModelBadges() {
    const s = StudioState.selection;
    const shortLabel = s.connection ? `${s.connection} · ${s.model || "auto"}` : T("model.none");
    $$("[data-active-model-label]").forEach((el) => { el.textContent = shortLabel; });
    $$("[data-active-model-conn]").forEach((el) => { el.textContent = s.connection || "none"; });
    $$("[data-active-model-name]").forEach((el) => { el.textContent = `${s.model || "auto"} (${s.effort ? capWord(s.effort) : "Auto"})`; });
    $$("[data-active-model-dot]").forEach((el) => { el.className = `dot ${s.ok ? "on" : "warn"}`; });
    const composerEffort = $("#composer-effort");
    if (composerEffort) populateEffortSelect(composerEffort, s.efforts, s.effort, s.thinking, true);
    const modalEffort = $("#model-picker-effort");
    if (modalEffort && s.efforts && s.efforts.length) populateEffortSelect(modalEffort, s.efforts, s.effort, s.thinking, true);
    else if (modalEffort && s.effort) modalEffort.value = s.effort;
  }

  async function loadLLMState(force = false) {
    if (StudioState.llm && !force) return StudioState.llm;
    const res = await fetch("/api/llm/state");
    if (!res.ok) throw new Error(T("model.load_failed"));
    StudioState.llm = await res.json();
    const meta = resolveModelMeta(StudioState.selection.connection, StudioState.selection.model);
    if (meta && meta.conn) {
      StudioState.selection.ok = meta.conn.ok;
      StudioState.selection.transport = meta.conn.transport;
      if (!StudioState.selection.model) StudioState.selection.model = meta.conn.model;
      if (meta.model) {
        StudioState.selection.efforts = Array.isArray(meta.model.efforts) ? meta.model.efforts : DEFAULT_EFFORTS;
        StudioState.selection.thinking = meta.model.thinking || "unknown";
        StudioState.selection.effort = clampEffortForList(StudioState.selection.efforts, StudioState.selection.effort, StudioState.selection.thinking);
      }
      syncModelBadges();
    }
    return StudioState.llm;
  }

  function renderModelPicker(query = "") {
    const body = $("#model-modal-body");
    const effortSel = $("#model-picker-effort");
    if (!body || !StudioState.llm) return;
    populateEffortSelect(effortSel, StudioState.selection.efforts, StudioState.selection.effort, StudioState.selection.thinking, true);
    const q = query.trim().toLowerCase();
    const conns = StudioState.llm.connections || [];
    const defConn = (StudioState.llm.default || {}).connection;
    const defModel = (StudioState.llm.default || {}).model;
    const matchConn = (c) => {
      if (!q) return true;
      const hay = `${c.name} ${c.provider} ${c.label} ${c.model} ${(c.models || []).map((m) => m.id + " " + (m.name || "")).join(" ")}`.toLowerCase();
      return hay.includes(q);
    };
    const filtered = conns.filter(matchConn);
    const renderGroup = (title, items) => {
      if (!items.length) return "";
      return `
        <div>
          <div class="conn-group-title">${esc(title)}</div>
          <div class="stack">
            ${items.map((c) => {
              const isSelectedConn = StudioState.selection.connection === c.name;
              const rawModels = Array.isArray(c.models) ? [...c.models] : [];
              if (c.model && !rawModels.some((m) => m.id === c.model)) rawModels.unshift({ id: c.model, name: c.model, efforts: DEFAULT_EFFORTS, note: "configured" });
              return `
                <div class="conn-card ${isSelectedConn ? "active" : ""}" data-conn="${esc(c.name)}">
                  <div class="conn-card-top">
                    <div class="conn-card-id">
                      <span class="dot ${c.ok ? "on" : "warn"}"></span><span>${esc(c.name)}</span><span class="pill">${esc(c.provider)}</span>
                      ${defConn === c.name ? `<span class="pill pill-accent">${esc(T("model.default"))} · ${esc(defModel || c.model)}</span>` : ""}
                    </div>
                    <div class="row-gap">
                      <button type="button" class="btn btn-sm" data-ping-conn="${esc(c.name)}">${esc(T("model.ping"))}</button>
                      <button type="button" class="btn btn-sm" data-default-conn="${esc(c.name)}">${esc(T("model.set_default"))}</button>
                      <button type="button" class="btn btn-sm btn-ghost" data-edit-conn="${esc(c.name)}">${esc(T("model.edit"))}</button>
                      ${conns.length > 1 ? `<button type="button" class="btn btn-sm btn-ghost btn-danger" data-del-conn="${esc(c.name)}">${esc(T("model.remove"))}</button>` : ""}
                    </div>
                  </div>
                  <div class="small muted">${esc(c.detail || "")}${!c.ok && c.login ? ` · <code>${esc(c.login)}</code>` : ""}</div>
                  <div class="conn-models">
                    ${rawModels.slice(0, 10).map((m) => {
                      const activeChip = isSelectedConn && (StudioState.selection.model === m.id || (!StudioState.selection.model && m.id === c.model));
                      return `<button type="button" class="model-chip ${activeChip ? "selected" : ""}" data-pick-conn="${esc(c.name)}" data-pick-model="${esc(m.id)}"
                        data-pick-efforts="${esc(JSON.stringify(Array.isArray(m.efforts) ? m.efforts : []))}" data-pick-thinking="${esc(m.thinking || "unknown")}"
                        data-pick-ok="${c.ok ? "1" : "0"}" data-pick-transport="${esc(c.transport)}" title="${esc(m.note || m.name || m.id)}">${esc(m.id)}</button>`;
                    }).join("")}
                  </div>
                  <div class="small mono muted" data-ping-out="${esc(c.name)}" hidden></div>
                </div>`;
            }).join("")}
          </div>
        </div>`;
    };
    const html = renderGroup(T("model.group_cli"), filtered.filter((c) => c.transport === "cli_account")) +
      renderGroup(T("model.group_api"), filtered.filter((c) => c.transport !== "cli_account"));
    body.innerHTML = html || `<div class="empty-state">${esc(T("model.no_match", { q: query }))}</div>`;

    $$("[data-pick-conn]", body).forEach((btn) => {
      btn.addEventListener("click", () => {
        let mEfforts = DEFAULT_EFFORTS;
        try { mEfforts = JSON.parse(btn.dataset.pickEfforts || "[]"); } catch (_) {}
        const desiredEffort = effortSel && !effortSel.disabled ? effortSel.value : StudioState.selection.effort;
        const thinking = btn.dataset.pickThinking || "unknown";
        setImmediateSelection({
          connection: btn.dataset.pickConn, model: btn.dataset.pickModel, efforts: mEfforts, thinking,
          effort: clampEffortForList(mEfforts, desiredEffort, thinking), ok: btn.dataset.pickOk === "1", transport: btn.dataset.pickTransport,
        });
        closeModal("model-modal");
      });
    });
    $$("[data-default-conn]", body).forEach((btn) => {
      btn.addEventListener("click", async () => {
        const connName = btn.dataset.defaultConn;
        const connObj = conns.find((x) => x.name === connName);
        const model = StudioState.selection.connection === connName && StudioState.selection.model ? StudioState.selection.model : connObj?.model || "";
        const effort = effortSel && !effortSel.disabled ? effortSel.value : StudioState.selection.effort || "high";
        btn.disabled = true;
        try {
          const r = await fetch("/api/llm/use", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ connection: connName, model, effort }) });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          setImmediateSelection({ connection: d.default.connection, model: d.default.model, effort: d.default.effort, ok: Boolean(connObj?.ok), transport: connObj?.transport || "" }, true);
          toast(T("model.default_saved", { name: `${d.default.connection} · ${d.default.model}` }), "ok");
          await loadLLMState(true);
          renderModelPicker($("#model-search-input")?.value || "");
        } catch (err) {
          toast(err.message, "err");
        } finally {
          btn.disabled = false;
        }
      });
    });
    $$("[data-ping-conn]", body).forEach((btn) => {
      btn.addEventListener("click", async () => {
        const connName = btn.dataset.pingConn;
        const connObj = conns.find((x) => x.name === connName);
        const model = StudioState.selection.connection === connName && StudioState.selection.model ? StudioState.selection.model : connObj?.model || "";
        const out = body.querySelector(`[data-ping-out="${cssEscape(connName)}"]`);
        btn.disabled = true;
        if (out) { out.hidden = false; out.textContent = T("model.pinging", { name: `${connName}/${model}` }); }
        try {
          const t0 = nowMs();
          const r = await fetch("/api/llm/test", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ connection: connName, model }) });
          const d = await readJson(r);
          const dt = ((nowMs() - t0) / 1000).toFixed(2);
          if (!r.ok || !d.ok) throw new Error(d.error || errText(d, r.status));
          if (out) { out.className = "small mono st-PASS"; out.textContent = `OK (${dt}s) · ${d.reply || "OK"}`; }
        } catch (err) {
          if (out) { out.className = "small mono st-FAIL"; out.textContent = err.message; }
        } finally {
          btn.disabled = false;
        }
      });
    });
    $$("[data-edit-conn]", body).forEach((btn) => {
      btn.addEventListener("click", () => {
        const connObj = conns.find((x) => x.name === btn.dataset.editConn);
        if (connObj && typeof window.__openProviderStudio === "function") window.__openProviderStudio(connObj);
      });
    });
    $$("[data-del-conn]", body).forEach((btn) => {
      btn.addEventListener("click", async () => {
        const connName = btn.dataset.delConn;
        if (!connName || !window.confirm(T("model.delete_confirm", { name: connName }))) return;
        btn.disabled = true;
        try {
          const r = await fetch(`/api/llm/connections/${encodeURIComponent(connName)}`, { method: "DELETE" });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(T("model.deleted", { name: connName }), "ok");
          await loadLLMState(true);
          renderModelPicker($("#model-search-input")?.value || "");
        } catch (err) {
          toast(err.message, "err");
          btn.disabled = false;
        }
      });
    });
  }

  function initModelModals() {
    $$("[data-open-model-picker]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        closeModal("settings-modal");
        openModal("model-modal");
        const body = $("#model-modal-body");
        if (body && !StudioState.llm) body.innerHTML = `<div class="small muted">${esc(T("common.loading"))}</div>`;
        try {
          await loadLLMState(true);
          renderModelPicker($("#model-search-input")?.value || "");
        } catch (err) {
          if (body) body.innerHTML = `<div class="st-FAIL small">${esc(err.message)}</div>`;
        }
      });
    });
    const searchInput = $("#model-search-input");
    if (searchInput) searchInput.addEventListener("input", () => renderModelPicker(searchInput.value));
    const modalEffortSel = $("#model-picker-effort");
    if (modalEffortSel) modalEffortSel.addEventListener("change", () => setImmediateSelection({ effort: modalEffortSel.value }, true));
    const composerEffortSel = $("#composer-effort");
    if (composerEffortSel) composerEffortSel.addEventListener("change", () => setImmediateSelection({ effort: composerEffortSel.value }, true));
    loadLLMState(false).catch(() => {});

    const openAddBtn = $("#open-add-provider-btn");
    const refreshModelsBtn = $("#model-refresh-btn");
    const detectBtn = $("#provider-detect-btn");
    const catSearch = $("#provider-catalog-search");
    const catList = $("#provider-catalog-list");
    const providerSel = $("#add-provider-kind");
    const nameInput = $("#add-provider-name");
    const fieldsWrap = $("#add-provider-fields");
    const modelWrap = $("#add-provider-model-wrap");
    const modelChips = $("#add-provider-model-chips");
    const addForm = $("#add-provider-form");
    const addTitle = $("#add-provider-title");
    const testBtn = $("#test-draft-provider-btn");
    const testOut = $("#add-provider-test-out");
    const copyLoginBtn = $("#copy-provider-login-btn");
    let activeCat = "all";
    let editingConn = null;
    let userEditedName = false;
    let detectedMap = {};

    const stateMeta = (st) => {
      const s = st || "configurable";
      const cls = s === "ready" ? "pill-ok" : s === "installed" || s === "needs_login" ? "pill-warn" : "";
      const dot = s === "ready" ? "on" : s === "installed" || s === "needs_login" ? "warn" : "off";
      return { cls, dot, label: T(`provider.state_${s}`) };
    };
    const readinessOf = (p) => detectedMap[p.id] || p.readiness || { state: "configurable", ok: false, detail: p.login || "" };

    function renderCatalog() {
      if (!catList || !StudioState.llm) return;
      const q = (catSearch?.value || "").trim().toLowerCase();
      const providers = StudioState.llm.providers || [];
      const curId = providerSel ? providerSel.value : "";
      const items = providers.filter((p) => {
        if (activeCat !== "all" && (p.category || "direct_api") !== activeCat) return false;
        if (!q) return true;
        return `${p.id} ${p.label} ${p.badge || ""} ${p.description || ""} ${p.cli_binary || ""}`.toLowerCase().includes(q);
      });
      catList.innerHTML = items.map((p) => {
        const rd = readinessOf(p);
        const sm = stateMeta(rd.state);
        return `<button type="button" class="prov-card ${p.id === curId ? "selected" : ""}" data-select-prov="${esc(p.id)}">
          <div class="prov-card-top">
            <span class="prov-card-name"><span class="dot ${sm.dot}"></span><span class="ellipsis">${esc(p.label)}</span></span>
            <span class="pill ${sm.cls}">${esc(sm.label)}</span>
          </div>
          <div class="prov-card-desc">${esc(p.description || p.login || "")}</div>
        </button>`;
      }).join("") || `<div class="empty-state">${esc(T("model.no_match", { q }))}</div>`;
      $$("[data-select-prov]", catList).forEach((btn) => {
        btn.addEventListener("click", () => {
          if (providerSel) providerSel.value = btn.dataset.selectProv;
          renderCatalog();
          renderAddProviderFields(null);
        });
      });
    }

    function renderAddProviderFields(prefillConn) {
      if (!providerSel || !fieldsWrap || !StudioState.llm) return;
      const p = (StudioState.llm.providers || []).find((x) => x.id === providerSel.value) || (StudioState.llm.providers || [])[0];
      if (!p) return;
      providerSel.value = p.id;
      const rd = readinessOf(p);
      const sm = stateMeta(rd.state);
      const hDot = $("#add-provider-hero-dot");
      const hTitle = $("#add-provider-hero-title");
      const hBadge = $("#add-provider-hero-badge");
      const hStatus = $("#add-provider-hero-status");
      const hDesc = $("#add-provider-hero-desc");
      const hDet = $("#add-provider-hero-detail");
      if (hDot) hDot.className = `dot ${sm.dot}`;
      if (hTitle) hTitle.textContent = p.label || p.id;
      if (hBadge) hBadge.textContent = p.badge || p.transport;
      if (hStatus) { hStatus.textContent = sm.label; hStatus.className = `pill ${sm.cls}`; }
      if (hDesc) hDesc.textContent = p.description || "";
      if (hDet) hDet.textContent = rd.detail || "";

      if (nameInput) {
        if (prefillConn) {
          nameInput.value = prefillConn.name || "";
          userEditedName = true;
        } else if (!userEditedName) {
          const existing = new Set((StudioState.llm.connections || []).map((c) => c.name));
          let sug = p.id;
          let idx = 2;
          while (existing.has(sug)) { sug = `${p.id}-${idx++}`; }
          nameInput.value = sug;
        }
      }
      const hint = $("#add-provider-login-hint");
      if (hint) hint.textContent = p.login_cmd || p.login || "";
      if (testOut) { testOut.hidden = true; testOut.textContent = ""; }

      const existingSettings = (prefillConn && prefillConn.settings) || {};
      fieldsWrap.innerHTML = (p.fields || []).map((f) => {
        const k = "provider.field." + f;
        let val = existingSettings[f] || "";
        if (!val) {
          if (f === "model") val = (prefillConn && prefillConn.model) || p.default_model || "";
          else if (f === "api_key_env") val = p.default_env || "";
          else if (f === "base_url") val = p.default_base_url || "";
        }
        const ph = f === "binary" ? (p.cli_binary || "binary") : f === "api_key_env" ? (p.default_env || "API_KEY_ENV") : f === "base_url" ? (p.default_base_url || "https://...") : f;
        if (f === "thinking_mode") {
          return `<label class="field"><span>${esc(T(k) === k ? f : T(k))}</span>
            <select class="select" name="${esc(f)}">
              <option value="" ${!val ? "selected" : ""}>auto</option>
              <option value="enabled" ${val === "enabled" ? "selected" : ""}>enabled</option>
              <option value="disabled" ${val === "disabled" ? "selected" : ""}>disabled</option>
            </select></label>`;
        }
        return `<label class="field"><span>${esc(T(k) === k ? f : T(k))}</span>
          <input class="input mono" name="${esc(f)}" value="${esc(val)}" placeholder="${esc(ph)}"></label>`;
      }).join("");

      const models = Array.isArray(p.models) ? p.models : [];
      if (modelWrap && modelChips) {
        if (models.length) {
          modelWrap.hidden = false;
          const curM = $('input[name="model"]', fieldsWrap)?.value || p.default_model || "";
          modelChips.innerHTML = models.map((mid) =>
            `<button type="button" class="model-chip ${mid === curM ? "selected" : ""}" data-fill-model="${esc(mid)}">${esc(mid)}</button>`
          ).join("");
          $$("[data-fill-model]", modelChips).forEach((mb) => {
            mb.addEventListener("click", () => {
              const mi = $('input[name="model"]', fieldsWrap);
              if (mi) mi.value = mb.dataset.fillModel;
              $$("[data-fill-model]", modelChips).forEach((x) => x.classList.toggle("selected", x === mb));
            });
          });
        } else {
          modelWrap.hidden = true;
        }
      }
    }

    async function runDetect(refresh = true) {
      try {
        const r = await fetch(`/api/llm/providers/detect?refresh=${refresh ? "1" : "0"}`);
        const d = await readJson(r);
        if (r.ok && d.providers) {
          detectedMap = d.providers;
          renderCatalog();
          renderAddProviderFields(editingConn);
          if (refresh) toast(T("provider.redetected"), "ok");
        }
      } catch (_) {}
    }

    async function openProviderStudio(connToEdit = null) {
      editingConn = connToEdit;
      userEditedName = Boolean(connToEdit);
      closeModal("model-modal");
      await loadLLMState();
      if (providerSel && StudioState.llm) {
        providerSel.innerHTML = (StudioState.llm.providers || []).map((p) => `<option value="${esc(p.id)}">${esc(p.id)} — ${esc(p.label)}</option>`).join("");
        providerSel.value = connToEdit ? connToEdit.provider : "antigravity-account";
        if (!providerSel.value && StudioState.llm.providers?.length) providerSel.value = StudioState.llm.providers[0].id;
      }
      if (addTitle) addTitle.textContent = connToEdit ? T("provider.edit_title", { name: connToEdit.name }) : T("provider.title");
      const defChk = $("#add-provider-default");
      if (defChk) defChk.checked = Boolean(connToEdit && (StudioState.llm?.default || {}).connection === connToEdit.name);
      activeCat = "all";
      $$("[data-prov-cat]").forEach((b) => {
        const on = b.dataset.provCat === "all";
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", String(on));
      });
      if (catSearch) catSearch.value = "";
      renderCatalog();
      renderAddProviderFields(connToEdit);
      openModal("add-provider-modal");
      runDetect(false);
    }
    window.__openProviderStudio = openProviderStudio;

    if (openAddBtn) openAddBtn.addEventListener("click", () => openProviderStudio(null));
    if (nameInput) nameInput.addEventListener("input", () => { userEditedName = true; });
    if (catSearch) catSearch.addEventListener("input", renderCatalog);
    $$("[data-prov-cat]").forEach((tab) => {
      tab.addEventListener("click", () => {
        activeCat = tab.dataset.provCat || "all";
        $$("[data-prov-cat]").forEach((x) => {
          const on = x === tab;
          x.classList.toggle("active", on);
          x.setAttribute("aria-selected", String(on));
        });
        renderCatalog();
      });
    });
    if (detectBtn) {
      detectBtn.addEventListener("click", async () => {
        detectBtn.disabled = true;
        await runDetect(true);
        detectBtn.disabled = false;
      });
    }
    if (refreshModelsBtn) {
      refreshModelsBtn.addEventListener("click", async () => {
        refreshModelsBtn.disabled = true;
        try {
          await fetch("/api/llm/providers/detect?refresh=1");
          await loadLLMState(true);
          renderModelPicker($("#model-search-input")?.value || "");
          toast(T("provider.redetected"), "ok");
        } finally {
          refreshModelsBtn.disabled = false;
        }
      });
    }
    if (copyLoginBtn) {
      copyLoginBtn.addEventListener("click", async () => {
        const txt = $("#add-provider-login-hint")?.textContent || "";
        if (!txt) return;
        try { await navigator.clipboard.writeText(txt); toast(T("provider.cmd_copied"), "ok"); } catch (_) { toast(T("evidence.copy_blocked"), "err"); }
      });
    }
    if (testBtn && addForm) {
      testBtn.addEventListener("click", async () => {
        const fd = new FormData(addForm);
        const payload = { ping: false };
        for (const [k, v] of fd.entries()) {
          if (k !== "default" && String(v).trim()) payload[k] = String(v).trim();
        }
        testBtn.disabled = true;
        if (testOut) { testOut.hidden = false; testOut.className = "prov-test-out small mono muted"; testOut.textContent = T("provider.checking"); }
        try {
          const r = await fetch("/api/llm/test-draft", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
          const d = await readJson(r);
          if (testOut) {
            testOut.className = `prov-test-out small mono ${d.ok ? "st-PASS" : "st-FAIL"}`;
            testOut.textContent = d.ok ? `OK · ${d.detail || "ready"}` : `${d.detail || d.error || "not ready"}`;
          }
          await runDetect(false);
        } catch (err) {
          if (testOut) { testOut.className = "prov-test-out small mono st-FAIL"; testOut.textContent = err.message; }
        } finally {
          testBtn.disabled = false;
        }
      });
    }
    if (providerSel) providerSel.addEventListener("change", () => { renderCatalog(); renderAddProviderFields(null); });
    if (addForm) {
      addForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(addForm);
        const payload = {};
        for (const [k, v] of fd.entries()) {
          if (k === "default") payload.default = true;
          else if (String(v).trim()) payload[k] = String(v).trim();
        }
        const submitBtn = $('button[type="submit"]', addForm);
        if (submitBtn) submitBtn.disabled = true;
        try {
          const r = await fetch("/api/llm/connect", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(T("provider.saved", { name: `${d.name} (${d.provider})` }), "ok");
          closeModal("add-provider-modal");
          await loadLLMState(true);
          openModal("model-modal");
          renderModelPicker("");
        } catch (err) {
          toast(err.message, "err");
        } finally {
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    }
  }

  /* ---- Settings modal ---- */
  function getSendKey() {
    try { return localStorage.getItem("t3_send_key") || "enter"; } catch (_) { return "enter"; }
  }
  function initSettings() {
    const btn = $("#settings-btn");
    if (btn) btn.addEventListener("click", () => openModal("settings-modal"));
    $$("[data-settings-tab]").forEach((tab) => {
      tab.addEventListener("click", () => {
        const name = tab.dataset.settingsTab;
        $$("[data-settings-tab]").forEach((x) => x.classList.toggle("active", x === tab));
        $$("[data-settings-section]").forEach((s) => s.classList.toggle("active", s.dataset.settingsSection === name));
        if (name === "models") renderSettingsModels();
      });
    });
    $$("[data-lang-choice]").forEach((b) => {
      b.addEventListener("click", () => {
        setCookie("ca_lang", b.dataset.langChoice);
        window.location.reload();
      });
    });
    const sendPref = getSendKey();
    $$("[data-send-choice]").forEach((b) => {
      b.classList.toggle("active", b.dataset.sendChoice === sendPref);
      b.addEventListener("click", () => {
        try { localStorage.setItem("t3_send_key", b.dataset.sendChoice); } catch (_) {}
        $$("[data-send-choice]").forEach((x) => x.classList.toggle("active", x === b));
      });
    });
  }
  async function renderSettingsModels() {
    const box = $("#settings-models-list");
    if (!box) return;
    try {
      const st = await loadLLMState(true);
      box.innerHTML = (st.connections || []).map((c) => `
        <div class="settings-row">
          <div class="row-gap"><span class="dot ${c.ok ? "on" : "warn"}"></span><div><div class="settings-label">${esc(c.name)} <span class="pill">${esc(c.provider)}</span></div>
          <div class="small muted" data-check-out="${esc(c.name)}">${esc(c.detail || "")}</div></div></div>
          <button type="button" class="btn btn-sm" data-check-conn="${esc(c.name)}">${esc(T("settings.check"))}</button>
        </div>`).join("") || `<div class="small muted">-</div>`;
      $$("[data-check-conn]", box).forEach((b) => {
        b.addEventListener("click", async () => {
          b.disabled = true;
          const out = box.querySelector(`[data-check-out="${cssEscape(b.dataset.checkConn)}"]`);
          try {
            const r = await fetch("/api/llm/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ connection: b.dataset.checkConn }) });
            const d = await readJson(r);
            if (out) { out.textContent = `${d.ok ? "OK" : T("settings.not_ready")} · ${d.detail || ""}`; out.className = `small ${d.ok ? "st-PASS" : "st-FAIL"}`; }
          } catch (err) {
            if (out) out.textContent = err.message;
          } finally {
            b.disabled = false;
          }
        });
      });
    } catch (err) {
      box.innerHTML = `<div class="st-FAIL small">${esc(err.message)}</div>`;
    }
  }

  /* ---- /scan page ---- */
  function initScanForm() {
    const stateEl = $("#scan-llm-state");
    const connSel = $("#scan-conn-select");
    const modelSel = $("#scan-model-select");
    const effortSel = $("#scan-effort-select");
    if (!stateEl || !connSel || !modelSel || !effortSel) return;
    let llmState = null;
    try { llmState = JSON.parse(stateEl.textContent || "{}"); } catch (_) { return; }
    const conns = llmState.connections || [];
    const syncEffortsForModel = () => {
      const c = conns.find((x) => x.name === connSel.value);
      const m = c ? (c.models || []).find((x) => x.id === modelSel.value) : null;
      populateEffortSelect(effortSel, m && Array.isArray(m.efforts) ? m.efforts : DEFAULT_EFFORTS, effortSel.value || (llmState.default || {}).effort || "high", m?.thinking || "unknown", true);
    };
    const syncModelsForConn = () => {
      const c = conns.find((x) => x.name === connSel.value);
      const models = (c && c.models) || [];
      if (models.length) {
        modelSel.innerHTML = models.map((m) => `<option value="${esc(m.id)}">${esc(m.id)}</option>`).join("");
        const defModel = (llmState.default || {}).connection === connSel.value ? (llmState.default || {}).model : c.model;
        if (defModel && models.some((m) => m.id === defModel)) modelSel.value = defModel;
      }
      syncEffortsForModel();
    };
    connSel.addEventListener("change", syncModelsForConn);
    modelSel.addEventListener("change", syncEffortsForModel);
    syncEffortsForModel();
  }

  /* ---- Dry-run plan ---- */
  async function openPlanPreview(targetId, level = "", allowStateChange = false) {
    if (!targetId) {
      toast(T("composer.need_target"), "err");
      return;
    }
    openModal("plan-modal");
    const body = $("#plan-modal-body");
    const title = $("#plan-modal-title");
    if (title) title.textContent = `${T("plan.title")} · ${targetId}`;
    if (body) body.innerHTML = `<div class="muted small">${esc(T("common.loading"))}</div>`;
    try {
      let qs = "";
      if (level) qs += `level=${encodeURIComponent(level)}&`;
      if (allowStateChange) qs += "allow_state_change=true";
      const r = await fetch(`/api/targets/${encodeURIComponent(targetId)}/plan?${qs}`);
      const d = await readJson(r);
      if (!r.ok) throw new Error(errText(d, r.status));
      const dyn = d.dynamic;
      body.innerHTML = `
        <div class="meter-grid">
          <div class="meter-stat"><div class="meter-stat-k">${esc(T("plan.env"))}</div><div class="meter-stat-v">${esc(d.environment)} · ${esc(d.kind)}</div></div>
          <div class="meter-stat"><div class="meter-stat-k">${esc(T("plan.policy"))}</div><div class="meter-stat-v">${esc(d.effective_policy)}</div></div>
          <div class="meter-stat"><div class="meter-stat-k">SBOM / Telemetry</div><div class="meter-stat-v">${esc((d.sbom || []).join(", ") || "-")} / ${esc((d.telemetry || []).join(", ") || "-")}</div></div>
          <div class="meter-stat"><div class="meter-stat-k">${esc(T("plan.requests"))}</div><div class="meter-stat-v">${dyn ? `~${fmtNum(dyn.est_requests)} req (${esc(dyn.level)})` : esc(T("plan.static_only"))}</div></div>
        </div>
        ${dyn ? `
          <div class="small muted">Endpoint: <span class="mono">${esc(dyn.base_url)}</span></div>
          <div class="table-wrap"><table>
            <thead><tr><th>Test ID</th><th>${esc(T("scan.col_level"))}</th><th>${esc(T("scan.col_action"))}</th><th>~Req</th><th>${esc(T("scan.col_reason"))}</th></tr></thead>
            <tbody>${(dyn.tests || []).map((t) => `<tr><td class="mono small">${esc(t.test_id)}</td><td class="small">${esc(t.level)}${t.state_changing ? " (State)" : ""}</td>
              <td class="small ${t.action === "RUN" ? "st-PASS" : "st-SKIP"}">${esc(t.action)}</td><td class="mono small">${esc(t.est_requests)}</td><td class="small muted">${esc(t.reason || "")}</td></tr>`).join("")}</tbody>
          </table></div>` : `<div class="empty-state">${esc(T("plan.no_service"))}</div>`}`;
    } catch (err) {
      if (body) body.innerHTML = `<div class="st-FAIL small">${esc(err.message)}</div>`;
    }
  }

  /* ---- Evidence drawer ---- */
  async function openEvidenceDrawer(runId, seq) {
    openModal("evidence-drawer");
    const title = $("#evidence-drawer-title");
    const body = $("#evidence-drawer-body");
    const fullLink = $("#evidence-drawer-full-link");
    const cleanSeq = tailId(seq);
    if (title) title.textContent = `${runId}:${cleanSeq}`;
    if (fullLink) fullLink.href = `/runs/${encodeURIComponent(runId)}/evidence/${encodeURIComponent(cleanSeq)}`;
    if (body) body.innerHTML = `<div class="muted small">${esc(T("common.loading"))}</div>`;
    try {
      const r = await fetch(`/api/runs/${encodeURIComponent(runId)}/evidence/${encodeURIComponent(cleanSeq)}/json`);
      const d = await readJson(r);
      if (!r.ok) throw new Error(errText(d, r.status));
      const rec = d.record || {};
      const prettyResult = JSON.stringify(d.result, null, 2);
      body.innerHTML = `
        <div class="meter-grid">
          <div class="meter-stat"><div class="meter-stat-k">Tool</div><div class="meter-stat-v">${esc(rec.tool || rec.kind || "-")}</div></div>
          <div class="meter-stat"><div class="meter-stat-k">${esc(T("evidence.time"))}</div><div class="meter-stat-v small">${esc((rec.ts || "").replace("T", " ").slice(0, 19))}</div></div>
        </div>
        <div class="card small">
          <div><b>${esc(T("evidence.summary"))}:</b> ${esc(rec.summary || "-")}</div>
          <div class="muted mono break mt">SHA-256: ${esc(rec.result_sha256 || "-")}</div>
          <div class="muted mono break">Chain: ${esc((rec.prev_hash || "").slice(0, 16))}… → ${esc((rec.hash || "").slice(0, 16))}…</div>
        </div>
        <div class="row-between"><span class="conn-group-title">${esc(T("evidence.raw"))}</span><button type="button" class="btn btn-sm" id="copy-evidence-json-btn">${esc(T("evidence.copy"))}</button></div>
        <pre>${esc(prettyResult)}</pre>`;
      const copyBtn = $("#copy-evidence-json-btn", body);
      if (copyBtn) {
        copyBtn.addEventListener("click", async () => {
          try { await navigator.clipboard.writeText(prettyResult); toast(T("evidence.copied"), "ok"); } catch (_) { toast(T("evidence.copy_blocked"), "err"); }
        });
      }
    } catch (err) {
      if (body) body.innerHTML = `<div class="st-FAIL small">${esc(err.message)}</div>`;
    }
  }

  /* ---- Composer ---- */
  const SLASH_PROMPTS = {
    "/full-audit": { mode: "agent", context_profile: "balanced", key: "slash.full_audit" },
    "/static-secrets": { mode: "agent", context_profile: "aggressive", no_dynamic: true, key: "slash.static_secrets" },
    "/nonce-rng": { mode: "agent", context_profile: "balanced", key: "slash.nonce_rng" },
    "/jwt-tls": { mode: "agent", context_profile: "balanced", key: "slash.jwt_tls" },
    "/threat-hunt": { mode: "agent", context_profile: "aggressive", key: "slash.threat_hunt" },
    "/compact": { force_compact: true, context_profile: "aggressive", key: "slash.compact" },
  };
  // task texts sent to the agent stay in Vietnamese (report language of the course project)
  const SLASH_TASKS = {
    "/full-audit": "Thực hiện kiểm toán bảo mật mật mã toàn diện: quét tĩnh mã nguồn, quét bí mật, kiểm tra SBOM, chạy kiểm thử động (nonce/RNG/JWT/TLS), đối chiếu yêu cầu SR/CR và nộp báo cáo kết luận kèm khuyến nghị khắc phục.",
    "/static-secrets": "Chạy quét tĩnh mã nguồn (run_static_scan) và quét bí mật (scan_secrets), ưu tiên các lỗi khóa/nonce/PRNG yếu và bí mật rò rỉ, sau đó nộp báo cáo ngắn gọn (không chạy test động).",
    "/nonce-rng": "Tập trung phân tích sinh số ngẫu nhiên (PRNG/CSPRNG) và tái sử dụng nonce AEAD: kiểm tra mã nguồn, chạy kiểm thử động lấy mẫu nonce, xác minh CWE-323/CWE-337/CWE-338 và nộp báo cáo.",
    "/jwt-tls": "Kiểm tra cấu hình JWT (xác minh chữ ký, thuật toán, hạn dùng) và cấu hình TLS/cipher trên dịch vụ mục tiêu, tổng hợp rủi ro thực tế và nộp báo cáo.",
    "/threat-hunt": "Thực hiện threat hunting trên telemetry/log và đối chiếu phát hiện tĩnh/động để tìm dấu hiệu lạm dụng khóa, lặp nonce hoặc xác thực bất thường.",
    "/compact": "Tối ưu ngữ cảnh phiên trước, rà soát các bước kiểm tra còn thiếu hoặc lỗ hổng ưu tiên cao, bổ sung bằng chứng nếu cần và cập nhật báo cáo cuối cùng.",
  };
  const KIND_LABEL = { repo: "composer.kind_repo", web: "composer.kind_web", path: "composer.kind_path", known: "composer.kind_known", invalid: "composer.kind_invalid" };

  function expandSlash(raw) {
    const m = /^\s*(\/[a-z-]+)(?=\s|$)/.exec(raw || "");
    if (!m || !SLASH_PROMPTS[m[1]]) return { task: raw, preset: null };
    const rest = raw.slice(m[0].length).trim();
    return { task: SLASH_TASKS[m[1]] + (rest ? `\n${rest}` : ""), preset: SLASH_PROMPTS[m[1]], cmd: m[1] };
  }

  function initComposer() {
    const form = $("#studio-composer-form");
    if (!form) return;
    const textarea = $("#composer-textarea");
    const mirror = $("#composer-mirror");
    const field = $(".composer-field", form);
    const refsBox = $("#composer-refs");
    const popup = $("#composer-popup");
    const targetSel = $("#composer-target");
    const modeSel = $("#composer-mode");
    const policySel = $("#composer-policy");
    const contextSel = $("#composer-context");
    const effortSel = $("#composer-effort");
    const noDynCheck = $("#composer-no-dynamic");
    const planBtn = $("#composer-plan-btn");
    const submitBtn = $("#composer-submit-btn");
    const stopBtn = $("#composer-stop-btn");
    const compactBtn = $("#composer-compact-btn");
    const errBox = $("#composer-error");
    const runId = form.dataset.runId || "";
    const sessionTarget = form.dataset.targetId || "";
    let refs = [];
    let resolveTimer = null;
    let resolveSeq = 0;
    let popupItems = [];
    let popupIndex = 0;
    let popupRange = null;

    const syncMirrorScroll = () => { if (mirror && textarea) mirror.scrollTop = textarea.scrollTop; };
    const autoGrow = () => {
      if (!textarea || !textarea.style) return;
      textarea.style.height = "auto";
      textarea.style.height = Math.min(textarea.scrollHeight || 48, 240) + "px";
      syncMirrorScroll();
    };

    function renderMirror() {
      if (!mirror || !textarea || !field) return;
      const text = textarea.value || "";
      const marks = refs.filter((r) => typeof r.start === "number" && r.end > r.start && r.end <= text.length && text.slice(r.start, r.end) === r.raw);
      if (!marks.length) {
        field.classList.remove("has-refs");
        mirror.innerHTML = "";
        return;
      }
      let html = "";
      let pos = 0;
      marks.forEach((r) => {
        if (r.start < pos) return;
        html += esc(text.slice(pos, r.start));
        const cls = r.kind === "invalid" ? "invalid" : r.needs_scope_ack ? "ack" : "";
        html += `<span class="ref-mark ${cls}">${esc(text.slice(r.start, r.end))}</span>`;
        pos = r.end;
      });
      html += esc(text.slice(pos)) + "\n";
      mirror.innerHTML = html;
      field.classList.add("has-refs");
      syncMirrorScroll();
    }

    function renderRefChips() {
      if (!refsBox) return;
      const chips = [];
      const override = targetSel && targetSel.value;
      if (override) chips.push(`<span class="ref-chip"><span class="ref-kind">${esc(T("composer.kind_known"))}</span><span class="ref-label mono">${esc(override)}</span></span>`);
      else if (runId && !refs.some((r) => r.kind !== "invalid")) chips.push(`<span class="ref-chip session"><span class="ref-kind">${esc(T("composer.session_target"))}</span><span class="ref-label mono">${esc(sessionTarget)}</span></span>`);
      refs.forEach((r) => {
        const cls = r.kind === "invalid" ? "invalid" : r.needs_scope_ack ? "ack" : "";
        const note = r.kind === "invalid" ? ` · ${esc(r.error || "")}` : r.needs_scope_ack ? ` · ${esc(T("composer.needs_ack"))}` : "";
        chips.push(`<span class="ref-chip ${cls}" title="${esc(r.spec)}"><span class="ref-kind">${esc(T(KIND_LABEL[r.kind] || r.kind))}</span><span class="ref-label mono">${esc(r.label)}</span>${note}</span>`);
      });
      refsBox.innerHTML = chips.join("");
    }

    async function resolveRefs() {
      if (!textarea) return;
      const text = textarea.value || "";
      const seq = ++resolveSeq;
      if (!text.trim()) {
        refs = [];
        renderMirror();
        renderRefChips();
        return;
      }
      try {
        const r = await fetch("/api/targets/resolve", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) });
        const d = await readJson(r);
        if (seq !== resolveSeq) return;
        refs = Array.isArray(d.refs) ? d.refs : [];
      } catch (_) {
        refs = [];
      }
      renderMirror();
      renderRefChips();
    }
    const scheduleResolve = () => {
      if (resolveTimer) clearTimeout(resolveTimer);
      resolveTimer = setTimeout(resolveRefs, 260);
    };

    /* @ and / popup */
    function knownTargets() {
      return targetSel ? $$("option", targetSel).map((o) => o.value).filter(Boolean) : [];
    }
    function closePopup() {
      if (popup) popup.hidden = true;
      popupItems = [];
      popupRange = null;
    }
    function renderPopup() {
      if (!popup) return;
      if (!popupItems.length) {
        popup.innerHTML = `<div class="popup-empty">${esc(T("composer.popup_empty"))}</div>`;
      } else {
        popup.innerHTML = popupItems.map((it, i) => `
          <button type="button" class="menu-item ${i === popupIndex ? "focus" : ""}" role="option" aria-selected="${i === popupIndex}" data-popup-index="${i}">
            <span class="mi-text"><span class="mi-title mono">${esc(it.label)}</span>${it.desc ? `<span class="mi-desc">${esc(it.desc)}</span>` : ""}</span>
          </button>`).join("");
        $$("[data-popup-index]", popup).forEach((b) => {
          b.addEventListener("mousedown", (e) => { e.preventDefault(); pickPopup(Number(b.dataset.popupIndex)); });
        });
      }
      popup.hidden = false;
    }
    function updatePopup() {
      if (!textarea || !popup) return;
      const caret = textarea.selectionStart || 0;
      const before = (textarea.value || "").slice(0, caret);
      const at = /(^|\s)@([\w.-]*)$/.exec(before);
      const slash = /^\s*(\/[a-z-]*)$/.exec(before);
      if (at) {
        const q = at[2].toLowerCase();
        popupRange = { start: caret - at[2].length - 1, end: caret };
        popupItems = knownTargets().filter((id) => id.toLowerCase().includes(q)).slice(0, 12).map((id) => ({ label: `@${id}`, insert: `@${id} `, desc: "" }));
        popupIndex = 0;
        renderPopup();
      } else if (slash) {
        const q = slash[1];
        popupRange = { start: caret - q.length, end: caret };
        popupItems = Object.keys(SLASH_PROMPTS).filter((c) => c.startsWith(q)).filter((c) => runId || c !== "/compact")
          .map((c) => ({ label: c, insert: `${c} `, desc: T(SLASH_PROMPTS[c].key) }));
        popupIndex = 0;
        renderPopup();
      } else {
        closePopup();
      }
    }
    function pickPopup(i) {
      const it = popupItems[i];
      if (!it || !popupRange || !textarea) return;
      const v = textarea.value || "";
      textarea.value = v.slice(0, popupRange.start) + it.insert + v.slice(popupRange.end);
      const pos = popupRange.start + it.insert.length;
      if (textarea.setSelectionRange) textarea.setSelectionRange(pos, pos);
      closePopup();
      autoGrow();
      scheduleResolve();
      if (textarea.focus) textarea.focus();
    }

    if (textarea) {
      textarea.addEventListener("input", () => {
        autoGrow();
        renderMirror();
        scheduleResolve();
        updatePopup();
      });
      textarea.addEventListener("scroll", syncMirrorScroll);
      textarea.addEventListener("blur", () => setTimeout(closePopup, 120));
      textarea.addEventListener("keydown", (e) => {
        if (e.isComposing || e.keyCode === 229) return;
        if (popup && !popup.hidden && popupItems.length) {
          if (e.key === "ArrowDown") { e.preventDefault(); popupIndex = (popupIndex + 1) % popupItems.length; renderPopup(); return; }
          if (e.key === "ArrowUp") { e.preventDefault(); popupIndex = (popupIndex - 1 + popupItems.length) % popupItems.length; renderPopup(); return; }
          if (e.key === "Enter" || e.key === "Tab") { e.preventDefault(); pickPopup(popupIndex); return; }
          if (e.key === "Escape") { e.preventDefault(); closePopup(); return; }
        }
        if (e.key !== "Enter") return;
        const mod = e.ctrlKey || e.metaKey;
        if (mod || (getSendKey() === "enter" && !e.shiftKey)) {
          e.preventDefault();
          submitComposer(false);
        }
      });
    }
    if (targetSel) targetSel.addEventListener("change", renderRefChips);

    $$("[data-insert-text]").forEach((b) => {
      b.addEventListener("click", () => {
        if (!textarea) return;
        const v = textarea.value || "";
        textarea.value = v + (v && !/\s$/.test(v) ? " " : "") + b.dataset.insertText;
        closeMenus();
        if (textarea.focus) textarea.focus();
        updatePopup();
      });
    });
    $$("[data-example]").forEach((b) => {
      b.addEventListener("click", () => {
        if (!textarea) return;
        textarea.value = b.dataset.example;
        autoGrow();
        scheduleResolve();
        if (textarea.focus) textarea.focus();
      });
    });
    $$("[data-slash-cmd]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!textarea) return;
        const p = SLASH_PROMPTS[btn.dataset.slashCmd];
        textarea.value = `${btn.dataset.slashCmd} `;
        if (p && modeSel && p.mode) modeSel.value = p.mode;
        if (p && contextSel && p.context_profile) contextSel.value = p.context_profile;
        autoGrow();
        if (textarea.focus) textarea.focus();
      });
    });

    if (planBtn) {
      planBtn.addEventListener("click", () => {
        closeMenus();
        const known = refs.find((r) => r.kind === "known");
        openPlanPreview((targetSel && targetSel.value) || (known && known.known_id) || sessionTarget);
      });
    }

    if (stopBtn && runId) {
      stopBtn.addEventListener("click", async () => {
        stopBtn.disabled = true;
        try {
          const r = await fetch(`/api/runs/${encodeURIComponent(runId)}/cancel`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(d.cancelled ? T("composer.stop_sent") : T("composer.already_done"), "info");
        } catch (err) {
          toast(err.message, "err");
          stopBtn.disabled = false;
        }
      });
    }

    const showErr = (msg) => {
      if (!errBox) return;
      errBox.textContent = msg || "";
      errBox.classList.toggle("show", Boolean(msg));
    };

    function askScope(hosts) {
      return new Promise((resolve) => {
        const list = $("#scope-hosts");
        const check = $("#scope-ack-check");
        const ok = $("#scope-confirm-btn");
        if (!list || !check || !ok) { resolve(false); return; }
        list.innerHTML = hosts.map((h) => `<li>${esc(h)}</li>`).join("");
        check.checked = false;
        ok.disabled = true;
        check.onchange = () => { ok.disabled = !check.checked; };
        ok.onclick = () => { closeModal("scope-modal"); resolve(true); };
        $$("[data-close-modal='scope-modal']").forEach((b) => { b.onclick = () => resolve(false); });
        openModal("scope-modal");
      });
    }

    async function submitComposer(forceCompact = false, scopeAck = []) {
      showErr("");
      closePopup();
      const rawTask = (textarea?.value || "").trim();
      const ex = expandSlash(rawTask);
      const task = ex.task;
      if (ex.preset && ex.preset.force_compact) forceCompact = true;
      if (ex.preset) {
        if (modeSel && ex.preset.mode) modeSel.value = ex.preset.mode;
        if (contextSel && ex.preset.context_profile) contextSel.value = ex.preset.context_profile;
        if (noDynCheck && ex.preset.no_dynamic) noDynCheck.checked = true;
      }
      if (!task && !forceCompact) {
        showErr(T("composer.empty"));
        return;
      }
      const sel = StudioState.selection;
      const override = targetSel ? targetSel.value : "";
      const newTargets = refs.filter((r) => r.kind !== "invalid" && !(r.kind === "known" && r.known_id === sessionTarget));
      const newSession = !runId || (override && override !== sessionTarget) || newTargets.length > 0;
      const effortVal = effortSel && !effortSel.disabled && effortSel.value ? effortSel.value : sel.effort || "high";
      const mode = modeSel ? modeSel.value : "agent";
      const policy = policySel ? policySel.value : "auto";
      const context_profile = contextSel ? contextSel.value : forceCompact ? "aggressive" : "balanced";
      const no_dynamic = Boolean(noDynCheck && noDynCheck.checked);
      if (submitBtn) submitBtn.disabled = true;
      if (compactBtn) compactBtn.disabled = true;
      try {
        let endpoint = "/api/runs/start";
        let payload = { mode, connection: sel.connection, model: sel.model, effort: effortVal, policy, task, no_dynamic, context_profile, scope_ack: scopeAck };
        if (override) payload.target = override;
        if (!newSession) {
          endpoint = `/api/runs/${encodeURIComponent(runId)}/continue`;
          payload = {
            mode: mode === "pipeline" ? "agent" : mode, connection: sel.connection, model: sel.model, effort: effortVal, policy, task, no_dynamic, context_profile,
            force_compact: forceCompact, in_place_resume: Boolean(forceCompact && form.dataset.hasCheckpoint === "1" && sel.transport !== "cli_account"),
          };
        }
        const r = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
        const d = await readJson(r);
        if (r.status === 409 && d.detail && d.detail.needs_scope_ack) {
          const hosts = d.detail.needs_scope_ack.map((x) => String(x.url || x.spec).replace(/^https?:\/\//, "").split("/")[0].split(":")[0]);
          if (submitBtn) submitBtn.disabled = false;
          if (compactBtn) compactBtn.disabled = false;
          if (await askScope(hosts)) await submitComposer(forceCompact, hosts);
          return;
        }
        if (!r.ok) throw new Error(errText(d, r.status));
        if ((d.more_runs || []).length) toast(T("composer.more_runs", { n: d.more_runs.length }), "info");
        if (d.url) window.location.href = d.url;
      } catch (err) {
        showErr(err.message);
        if (submitBtn) submitBtn.disabled = false;
        if (compactBtn) compactBtn.disabled = false;
      }
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      submitComposer(false);
    });
    if (compactBtn) compactBtn.addEventListener("click", () => submitComposer(true));
    renderRefChips();
  }

  /* ---- Run studio ---- */
  function initRunStudio() {
    const root = $("#run-studio-root");
    if (!root) return;
    const runId = root.dataset.runId || "";
    const initialStatus = root.dataset.status || "done";
    const splitEl = $("#run-split");
    const toggleInspBtn = $("#toggle-inspector-btn");
    const verifyBtn = $("#verify-chain-btn");
    const feed = $("#trajectory-feed");
    const runningEl = $("#running-status");
    const runningTxt = $("#running-status-text");
    const stopBtn = $("#composer-stop-btn");
    const findingsPanel = $('[data-panel="findings"]', root);

    const switchTab = (targetTab) => {
      $$(".tab-btn", root).forEach((b) => {
        const on = b.dataset.tab === targetTab;
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", String(on));
        b.setAttribute("tabindex", on ? "0" : "-1");
      });
      $$(".tab-panel", root).forEach((p) => p.classList.toggle("active", p.dataset.panel === targetTab));
    };

    const narrow = () => { try { return Boolean(window.matchMedia && window.matchMedia("(max-width: 1200px)").matches); } catch (_) { return false; } };
    const toggleInspector = () => {
      if (!splitEl) return;
      let visible;
      if (narrow()) {
        splitEl.classList.toggle("inspector-open");
        visible = splitEl.classList.contains("inspector-open");
      } else {
        splitEl.classList.toggle("inspector-hidden");
        visible = !splitEl.classList.contains("inspector-hidden");
        try { localStorage.setItem("t3_inspector", visible ? "1" : "0"); } catch (_) {}
      }
      if (toggleInspBtn) toggleInspBtn.setAttribute("aria-pressed", String(visible));
    };
    const showInspector = () => {
      if (!splitEl) return;
      if (narrow()) { if (!splitEl.classList.contains("inspector-open")) toggleInspector(); }
      else if (splitEl.classList.contains("inspector-hidden")) toggleInspector();
    };
    try {
      if (localStorage.getItem("t3_inspector") === "0" && splitEl && !narrow()) {
        splitEl.classList.add("inspector-hidden");
        if (toggleInspBtn) toggleInspBtn.setAttribute("aria-pressed", "false");
      }
    } catch (_) {}
    if (toggleInspBtn) toggleInspBtn.addEventListener("click", toggleInspector);
    const dockCtxBtn = $("#dock-ctx-btn");
    if (dockCtxBtn) dockCtxBtn.addEventListener("click", () => { showInspector(); switchTab("evidence"); });
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && String(e.key || "").toLowerCase() === "i" && !isTyping(e)) {
        e.preventDefault();
        toggleInspector();
      }
    });

    const tabs = $$(".tab-btn", root);
    tabs.forEach((btn, i) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
      btn.addEventListener("keydown", (e) => {
        if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
        e.preventDefault();
        const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
        switchTab(next.dataset.tab);
        if (next.focus) next.focus();
      });
    });

    /* findings filters (scoped to the findings panel only) */
    let activeSev = "all";
    const applyFindingsFilters = () => {
      if (!findingsPanel) return;
      const q = ($("#findings-search-input", findingsPanel)?.value || "").trim().toLowerCase();
      const orig = $("#findings-origin-filter", findingsPanel)?.value || "all";
      const ground = $("#findings-grounding-filter", findingsPanel)?.value || "all";
      $$(".finding-card", findingsPanel).forEach((card) => {
        const ok = (activeSev === "all" || card.dataset.sev === activeSev) && (orig === "all" || card.dataset.origin === orig) &&
          (ground === "all" || card.dataset.grounding === ground) && (!q || (card.dataset.search || card.textContent || "").toLowerCase().includes(q));
        card.style.display = ok ? "" : "none";
      });
    };
    if (findingsPanel) {
      $$("[data-sev-filter]", findingsPanel).forEach((chip) => {
        chip.addEventListener("click", () => {
          activeSev = chip.dataset.sevFilter || "all";
          $$("[data-sev-filter]", findingsPanel).forEach((c) => {
            const on = c === chip;
            c.classList.toggle("active", on);
            if (typeof c.setAttribute === "function") c.setAttribute("aria-pressed", String(on));
          });
          applyFindingsFilters();
        });
      });
      const searchIn = $("#findings-search-input", findingsPanel);
      if (searchIn) searchIn.addEventListener("input", applyFindingsFilters);
      const origSel = $("#findings-origin-filter", findingsPanel);
      if (origSel) origSel.addEventListener("change", applyFindingsFilters);
      const groundSel = $("#findings-grounding-filter", findingsPanel);
      if (groundSel) groundSel.addEventListener("change", applyFindingsFilters);
    }

    const bindSummaryInteractions = () => {
      const toggleAllBtn = $("#toggle-summary-all-btn", root);
      if (toggleAllBtn) {
        toggleAllBtn.onclick = () => {
          const exp = toggleAllBtn.dataset.expanded === "1";
          toggleAllBtn.dataset.expanded = exp ? "0" : "1";
          const rows = $$(".summary-finding-row", $("#findings-summary-list", root));
          rows.forEach((row, idx) => row.classList.toggle("summary-hidden", !exp ? false : idx >= COLLAPSED_SUMMARY_ROWS));
          toggleAllBtn.textContent = exp ? `Show all (${rows.length})` : "Show less";
        };
      }
      $$("[data-jump-finding]", root).forEach((row) => {
        row.onclick = () => {
          showInspector();
          switchTab("findings");
          const card = $(`#finding-card-${cssEscape(row.dataset.jumpFinding)}`, findingsPanel);
          if (card) {
            $$(".finding-card.highlighted", findingsPanel).forEach((c) => c.classList.remove("highlighted"));
            card.classList.add("highlighted");
            if (typeof card.scrollIntoView === "function") card.scrollIntoView({ block: "nearest", behavior: "smooth" });
          }
        };
      });
    };
    bindSummaryInteractions();

    root.addEventListener("click", async (e) => {
      const evBtn = e.target && e.target.closest ? e.target.closest("[data-evidence-seq]") : null;
      if (evBtn) {
        e.preventDefault();
        e.stopPropagation();
        openEvidenceDrawer(runId, evBtn.dataset.evidenceSeq);
        return;
      }
      const pocBtn = e.target && e.target.closest ? e.target.closest("[data-rerun-poc]") : null;
      if (pocBtn) {
        e.preventDefault();
        e.stopPropagation();
        const evId = pocBtn.dataset.rerunPoc || "";
        const targetRun = pocBtn.dataset.runId || runId;
        if (!evId || !targetRun) return;
        pocBtn.disabled = true;
        const outEl = $(`[data-poc-rerun-out="${cssEscape(evId)}"]`, root);
        if (outEl) { outEl.hidden = false; outEl.textContent = T("run.rerunning_poc"); }
        toast(T("run.rerunning_poc"), "info");
        try {
          const r = await fetch(`/api/runs/${encodeURIComponent(targetRun)}/rerun-poc`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ evidence_id: evId }),
          });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          const summary = d.demonstrated
            ? T("run.poc_passed", { sec: d.duration_s ?? "-" })
            : T("run.poc_failed", { code: d.exit_code ?? "?" });
          if (outEl) {
            outEl.hidden = false;
            outEl.textContent = `${summary}${d.stdout ? "\n" + String(d.stdout).slice(0, 600) : ""}`;
          }
          toast(summary, d.demonstrated ? "ok" : "err");
        } catch (err) {
          if (outEl) { outEl.hidden = false; outEl.textContent = err.message; }
          toast(err.message, "err");
        } finally {
          pocBtn.disabled = false;
        }
      }
    });

    const openCvBtn = $("#open-cross-verify-btn");
    const cvForm = $("#cross-verify-form");
    if (openCvBtn) {
      openCvBtn.addEventListener("click", () => {
        closeMenus();
        const errBox = $("#cross-verify-err");
        if (errBox) { errBox.textContent = ""; errBox.classList.remove("show"); }
        openModal("cross-verify-modal");
      });
    }
    if (cvForm) {
      cvForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const errBox = $("#cross-verify-err");
        const submitBtn = $("#cv-submit-btn");
        if (errBox) { errBox.textContent = ""; errBox.classList.remove("show"); }
        if (submitBtn) submitBtn.disabled = true;
        try {
          const fd = new FormData(cvForm);
          const payload = {
            connection: String(fd.get("connection") || ""),
            model: String(fd.get("model") || "").trim() || undefined,
            effort: String(fd.get("effort") || "high"),
          };
          const targetRun = cvForm.dataset.runId || runId;
          const r = await fetch(`/api/runs/${encodeURIComponent(targetRun)}/cross-verify`, {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
          });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          closeModal("cross-verify-modal");
          if (d.url) window.location.href = d.url;
        } catch (err) {
          if (errBox) { errBox.textContent = err.message; errBox.classList.add("show"); }
        } finally {
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    }

    if (verifyBtn) {
      verifyBtn.addEventListener("click", async () => {
        verifyBtn.disabled = true;
        try {
          const r = await fetch(`/runs/${encodeURIComponent(runId)}/verify`);
          const d = await readJson(r);
          const labelEl = $("#verify-chain-label", verifyBtn);
          verifyBtn.classList.toggle("btn-ok", Boolean(d.ok));
          verifyBtn.classList.toggle("btn-danger", !d.ok);
          if (labelEl) labelEl.textContent = d.ok ? `SHA-256 OK (${d.records})` : T("run.chain_broken");
          toast(d.ok ? T("run.chain_ok", { n: d.records }) : `${T("run.chain_broken")}: ${(d.errors || []).join("; ")}`, d.ok ? "ok" : "err");
        } catch (_) {
          toast(T("run.chain_unchecked"), "err");
        } finally {
          verifyBtn.disabled = false;
        }
      });
    }

    let elapsedTimerId = null;
    const stopRunningFooter = (finalText = "") => {
      if (elapsedTimerId) { clearInterval(elapsedTimerId); elapsedTimerId = null; }
      if (runningEl) runningEl.hidden = true;
      if (stopBtn) stopBtn.hidden = true;
      if (runningTxt && finalText) runningTxt.textContent = finalText;
    };
    if (initialStatus === "running" && runningEl) {
      runningEl.hidden = false;
      const startMs = Date.parse(runningEl.dataset.startTs || "") || Date.now();
      const tick = () => { if (runningTxt) runningTxt.textContent = `${T("status.running")} · ${fmtDuration(Date.now() - startMs)}`; };
      tick();
      elapsedTimerId = setInterval(tick, 1000);
    }

    const updatePhaseStepper = (stepsMap) => {
      const stepper = $("#scan-phase-stepper", root);
      if (!stepper || !stepsMap) return;
      $$("[data-step-key]", stepper).forEach((pill) => {
        const st = stepsMap[pill.dataset.stepKey] || "pending";
        pill.setAttribute("data-phase-state", st);
        const dot = $(".dot", pill);
        if (dot) dot.className = st === "PASS" ? "dot on" : st === "running" ? "dot pulse" : st === "ERROR" || st === "FAIL" ? "dot danger" : st === "PARTIAL" || st === "CANCELLED" ? "dot warn" : "dot off";
      });
    };

    const findingRowHtml = (f, idx, expanded) => {
      const fid = tailId(f.finding_id);
      const loc = f.location ? `${String(f.location.file || "").split("/").pop()}${f.location.line ? ":" + f.location.line : ""}` : "";
      return `<button type="button" class="summary-finding-row ${!expanded && idx >= COLLAPSED_SUMMARY_ROWS ? "summary-hidden" : ""}" data-jump-finding="${esc(fid)}" title="${esc(f.title)}">
        <span class="summary-finding-main"><span class="badge sev-${esc(f.severity)}">${esc(capWord(f.severity))}</span><span class="summary-finding-title">${esc(f.title)}</span></span>
        <span class="summary-finding-meta mono">${f.cwe ? `<span>${esc(f.cwe.id)}</span>` : ""}${loc ? `<span>${esc(loc)}</span>` : ""}</span></button>`;
    };
    const renderFindingsSummary = (findings) => {
      const card = $("#findings-summary-card", root);
      const listEl = $("#findings-summary-list", root);
      const countEl = $("#summary-findings-count", root);
      if (!card || !listEl) return;
      if (!findings || !findings.length) { card.hidden = true; return; }
      card.hidden = false;
      if (countEl) countEl.textContent = String(findings.length);
      const expanded = $("#toggle-summary-all-btn", card)?.dataset.expanded === "1";
      listEl.innerHTML = findings.map((f, idx) => findingRowHtml(f, idx, expanded)).join("");
      const headActions = card.querySelector(".findings-summary-head > div");
      if (headActions) {
        headActions.innerHTML = findings.length > COLLAPSED_SUMMARY_ROWS
          ? `<button type="button" class="btn btn-sm btn-ghost" id="toggle-summary-all-btn" data-expanded="${expanded ? "1" : "0"}">${expanded ? "Show less" : `Show all (${findings.length})`}</button>` : "";
      }
      bindSummaryInteractions();
    };

    const renderInspectorFindings = (findings) => {
      const listEl = $("#findings-list", findingsPanel);
      const tabCount = $("#tab-count-findings", root);
      const allCount = $("#sev-count-all", findingsPanel);
      if (tabCount) tabCount.textContent = String((findings || []).length);
      if (allCount) allCount.textContent = String((findings || []).length);
      if (!listEl) return;
      if (!findings || !findings.length) { listEl.innerHTML = `<div class="empty-state">${esc(T("run.no_findings"))}</div>`; return; }
      listEl.innerHTML = findings.map((f) => {
        const fid = tailId(f.finding_id);
        const detStr = (f.detectors || []).join(",").toLowerCase();
        const origin = f.extra && f.extra.confirmed_by && f.extra.confirmed_by.length ? "hybrid" : detStr.includes("agent") && !f.location ? "llm" : "deterministic";
        const grounding = f.evidence_ids && f.evidence_ids.length ? "supported" : "unverified";
        const locBase = f.location ? `${String(f.location.file || "").split("/").pop()}${f.location.line ? ":" + f.location.line : ""}` : "";
        const loc = locBase && f.location && f.location.symbol ? `${locBase} (${f.location.symbol})` : locBase;
        const poc = f.extra && f.extra.poc ? f.extra.poc : null;
        const isHardening = f.extra && f.extra.finding_kind === "hardening";
        const remDetail = f.remediation_detail || null;
        const remTitle = remDetail ? remDetail.title : f.remediation ? f.remediation.title : "";
        const remId = f.remediation ? f.remediation.remediation_id : remDetail ? remDetail.id : "";
        return `
          <article class="finding-card" id="finding-card-${esc(fid)}" data-sev="${esc(f.severity)}" data-origin="${origin}" data-grounding="${grounding}" data-search="${esc(`${f.finding_id} ${f.title} ${f.weakness} ${f.cwe ? f.cwe.id : ""} ${loc}`)}">
            <div class="finding-card-top">
              <div class="row-wrap"><span class="badge sev-${esc(f.severity)}">${esc(capWord(f.severity))}</span>${f.verification === "candidate" ? `<span class="pill pill-warn">candidate</span>` : ""}${poc ? `<span class="pill pill-ok">PoC Verified</span>` : ""}${isHardening ? `<span class="pill">Hardening</span>` : ""}${f.cwe ? `<span class="pill mono">${esc(f.cwe.id)}</span>` : ""}<span class="mono small muted">${esc(fid)}</span></div>
              <span class="small subtle">${esc(f.confidence || "")}${f.context ? ` · ${esc(f.context)}` : ""}</span>
            </div>
            <div class="finding-title">${esc(f.title)}</div>
            ${loc ? `<div class="mono small muted ellipsis" title="${esc(f.location.file || "")}">${esc(loc)}</div>` : ""}
            ${(f.evidence_ids || []).length ? `<div class="row-wrap">${f.evidence_ids.map((e) => `<button type="button" class="pill mono clickable" data-evidence-seq="${esc(tailId(e))}">${esc(tailId(e))}</button>`).join("")}</div>` : ""}
            <details class="finding-details">
              <summary>${esc(T("run.details"))}</summary>
              <div class="finding-desc">${esc(f.description)}</div>
              ${f.cwe && f.cwe.rationale ? `<div class="muted small">${esc(f.cwe.rationale)}</div>` : ""}
              ${((f.extra && f.extra.confirmed_by) || []).map((c) => `<div class="st-PASS small">${esc(T("run.confirmed"))} (${esc(c.test_id)}): ${esc(c.summary)}</div>`).join("")}
              ${poc ? `<div class="poc-proof-box">
                <div class="row-between">
                  <span class="small"><b>Sandbox PoC</b> · <span class="mono">${esc(poc.language || "python")}</span></span>
                  ${poc.evidence_id ? `<button type="button" class="btn btn-sm" data-rerun-poc="${esc(poc.evidence_id)}" data-run-id="${esc(runId)}">${esc(T("run.rerun_poc"))}</button>` : ""}
                </div>
                ${poc.stdout ? `<pre>${esc(poc.stdout)}</pre>` : ""}
                <div class="small mono muted" data-poc-rerun-out="${esc(poc.evidence_id || "")}" hidden></div>
              </div>` : ""}
              ${f.location && f.location.snippet ? `<pre>${esc(f.location.snippet)}</pre>` : ""}
              ${remDetail || f.remediation ? `<div class="remediation-box"><div class="small"><b>${esc(T("run.fix"))} (${esc(remId || "-")}):</b> ${esc(remTitle)}</div>
                ${remDetail && remDetail.fix ? `<pre>${esc(remDetail.fix)}</pre>` : ""}
                ${remDetail && remDetail.retest && remDetail.retest.length ? `<div class="small muted">${esc(T("run.retest"))} <span class="mono">${esc(remDetail.retest.join(", "))}</span></div>` : ""}</div>` : ""}
            </details>
          </article>`;
      }).join("");
      applyFindingsFilters();
    };

    const statusPill = (s) => `pill ${s === "PASS" ? "pill-ok" : s === "FAIL" ? "pill-danger" : "pill-warn"}`;
    const renderDynamicAndCoverage = (dyn, cov, evidence) => {
      const dynPanel = $("#dynamic-panel", root);
      const dynCount = $("#tab-count-dynamic", root);
      if (dynCount) dynCount.textContent = String((dyn || []).length);
      if (dynPanel && Array.isArray(dyn)) {
        dynPanel.innerHTML = dyn.length ? dyn.map((t) => `
          <div class="finding-card"><div class="finding-card-top"><span class="mono small"><b>${esc(t.test_id)}</b></span><span class="${statusPill(t.status)}">${esc(capWord(String(t.status || "").toLowerCase()))}</span></div>
          <div class="small muted">${esc(t.summary)}</div><div class="row-between"><span class="mono small muted">${esc(t.duration_s)}s</span>
          ${t.evidence_id ? `<button type="button" class="pill mono clickable" data-evidence-seq="${esc(tailId(t.evidence_id))}">${esc(tailId(t.evidence_id))}</button>` : ""}</div></div>`).join("")
          : `<div class="empty-state">${esc(T("run.no_dynamic"))}</div>`;
      }
      const covPanel = $("#coverage-panel", root);
      const covCount = $("#tab-count-coverage", root);
      const covKeys = Object.keys(cov || {});
      if (covCount) covCount.textContent = String(covKeys.length);
      if (covPanel && cov) {
        covPanel.innerHTML = covKeys.length ? covKeys.map((rid) => {
          const v = cov[rid];
          return `<div class="finding-card"><div class="finding-card-top"><b>${esc(rid)}</b><span class="${statusPill(v.status)}">${esc(capWord(String(v.status || "").toLowerCase()))}</span></div>
            <div class="small muted">${esc(v.text)}</div><div class="small mono">${(v.checks || []).map((c) => `<span class="st-${esc(c.status)}">${esc(c.check)}=${esc(c.status)}</span>`).join(" · ")}</div></div>`;
        }).join("") : `<div class="empty-state">${esc(T("run.no_coverage"))}</div>`;
      }
      const evList = $("#evidence-ledger-list", root);
      const evCount = $("#tab-count-evidence", root);
      const ledgerCount = $("#ledger-count", root);
      if (evCount) evCount.textContent = String((evidence || []).length);
      if (ledgerCount) ledgerCount.textContent = String((evidence || []).length);
      if (evList && Array.isArray(evidence)) {
        evList.innerHTML = evidence.length ? evidence.map((e) => `
          <div class="finding-card"><div class="finding-card-top"><button type="button" class="pill mono clickable" data-evidence-seq="${esc(tailId(e.evidence_id))}">${esc(tailId(e.evidence_id))}</button>
          <span class="mono small muted">${esc(String(e.hash || "").slice(0, 12))}…</span></div><div class="mono small"><b>${esc(e.tool || e.kind)}</b></div><div class="small muted">${esc(e.summary)}</div></div>`).join("")
          : `<div class="empty-state">${esc(T("run.no_evidence"))}</div>`;
      }
    };

    /* trajectory: process groups ("Completed in 2m 10s"), reasoning rows, tool rows */
    let currentTextEl = null;
    let currentThinkingRow = null;
    let currentProcessGroup = null;
    let activeProcessCount = 0;
    let groupStartTs = 0;
    let groupLastTs = 0;
    let lastKind = "";
    const pendingTools = [];
    let lastTitleUpdateAt = 0;
    const evTs = (ev) => (ev && ev.ts ? Date.parse(ev.ts) || 0 : 0);

    function ensureProcessGroup(ts) {
      if (currentProcessGroup && lastKind === "text") foldProcessGroup(false); // keep chronological order after prose
      if (!currentProcessGroup && feed) {
        const grp = document.createElement("details");
        grp.className = "turn-process-group";
        grp.open = true;
        grp.innerHTML = `<summary><span class="dot pulse"></span><span class="grp-title">${esc(T("run.working"))}</span></summary>`;
        feed.appendChild(grp);
        currentProcessGroup = grp;
        activeProcessCount = 0;
        groupStartTs = ts || 0;
        groupLastTs = groupStartTs;
      }
      if (ts) {
        if (!groupStartTs) groupStartTs = ts;
        groupLastTs = Math.max(groupLastTs, ts);
      }
      return currentProcessGroup || feed;
    }
    function foldProcessGroup(hasError = false) {
      if (!currentProcessGroup) return;
      const summary = $(".grp-title", currentProcessGroup);
      const steps = T("run.steps", { n: activeProcessCount });
      const dur = groupStartTs && groupLastTs > groupStartTs ? ` <span class="mono">${esc(fmtDuration(groupLastTs - groupStartTs))}</span>` : "";
      if (hasError) {
        currentProcessGroup.open = true;
        if (summary) summary.innerHTML = `${esc(T("run.stopped_after"))}${dur} · ${esc(steps)}`;
      } else {
        currentProcessGroup.open = false;
        if (summary) summary.innerHTML = dur ? `${esc(T("run.completed_in"))}${dur} · ${esc(steps)}` : `${esc(T("run.completed"))} · ${esc(steps)}`;
      }
      currentProcessGroup = null;
      activeProcessCount = 0;
      groupStartTs = 0;
      groupLastTs = 0;
    }
    function appendEl(el) {
      if (!feed) return;
      feed.appendChild(el);
      const scroller = $("#trajectory-scroller");
      if (scroller) scroller.scrollTop = scroller.scrollHeight;
    }
    function addUserPrompt(text) {
      currentTextEl = null;
      currentThinkingRow = null;
      foldProcessGroup(false);
      const div = document.createElement("div");
      div.className = "msg-user";
      div.textContent = text;
      appendEl(div);
      lastKind = "user";
    }
    function appendThinking(chunk, ts) {
      currentTextEl = null;
      const container = ensureProcessGroup(ts);
      if (!currentThinkingRow) {
        const det = document.createElement("details");
        det.className = "disclosure-row reasoning-row";
        det.innerHTML = `
          <summary class="disclosure-summary">
            <span class="disclosure-leading">
              <svg class="ico-glyph" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v4l2.5 2.5"/></svg>
              <svg class="ico-chevron" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>
            </span>
            <span class="disclosure-title">${esc(T("run.reasoning"))}</span><span class="disclosure-sep"></span>
            <span class="disclosure-meta reasoning-preview">${esc(T("run.thinking"))}</span>
          </summary>
          <div class="thinking-body"></div>`;
        container.appendChild(det);
        activeProcessCount += 1;
        currentThinkingRow = { det, body: $(".thinking-body", det), preview: $(".reasoning-preview", det), raw: "" };
      }
      currentThinkingRow.raw += chunk;
      if (currentThinkingRow.body) currentThinkingRow.body.textContent = currentThinkingRow.raw;
      if (currentThinkingRow.preview) {
        const now = nowMs();
        if (now - lastTitleUpdateAt >= PROCESS_TITLE_MINIMUM_MS || chunk.includes("\n")) {
          currentThinkingRow.preview.textContent = latestParagraphFirstLine(currentThinkingRow.raw);
          lastTitleUpdateAt = now;
        }
      }
      lastKind = "thinking";
    }
    function appendAssistantText(chunk, modelLabel = "", ts) {
      currentThinkingRow = null;
      if (ts && currentProcessGroup) groupLastTs = Math.max(groupLastTs, ts);
      if (!currentTextEl) {
        const card = document.createElement("div");
        card.className = "msg-assistant";
        card.innerHTML = `<div class="msg-assistant-head">CryptoAssure Agent${modelLabel ? ` · ${esc(modelLabel)}` : ""}</div><div class="msg-assistant-body"></div>`;
        appendEl(card);
        currentTextEl = $(".msg-assistant-body", card);
      }
      currentTextEl.textContent += chunk;
      lastKind = "text";
    }
    function addToolRow({ call_id = null, name, args = null, status = "running", seconds = null, evidence_id = null, error = null, summary = "", ts = 0 }) {
      currentTextEl = null;
      currentThinkingRow = null;
      const container = ensureProcessGroup(ts);
      activeProcessCount += 1;
      lastKind = "tool";
      const det = document.createElement("details");
      det.className = `disclosure-row tool-row${status === "error" ? " is-error" : ""}`;
      if (status === "error") det.open = true;
      const buildInner = (st, sec, eid, err, sumText) => {
        const glyph = st === "running" ? `<span class="spinner" aria-hidden="true"></span>` : `<span class="dot ${st === "ok" ? "on" : "danger"}"></span>`;
        const eSeq = eid ? tailId(eid) : "";
        const inJson = args && Object.keys(args).length ? JSON.stringify(args, null, 2) : "";
        const outText = err ? `ERROR: ${err}` : sumText || (eSeq ? T("run.evidence_saved", { id: eSeq }) : T("run.done"));
        return `
          <summary class="disclosure-summary">
            <span class="disclosure-leading"><span class="ico-glyph">${glyph}</span>
              <svg class="ico-chevron" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg></span>
            <span class="disclosure-title mono">${esc(name)}</span><span class="disclosure-sep"></span>
            <span class="disclosure-meta">${esc(err || sumText || (st === "running" ? T("run.running_tool") : T("run.done")))}</span>
            <span class="disclosure-suffix">${sec !== null && sec !== undefined ? `<span class="mono">${esc(sec)}s</span>` : ""}
              ${eSeq ? `<button type="button" class="pill mono clickable" data-evidence-seq="${esc(eSeq)}">${esc(eSeq)}</button>` : ""}</span>
          </summary>
          <div class="disclosure-body">
            ${inJson ? `<div class="io-card"><span class="io-gutter">IN</span><div class="io-scroll"><pre>${esc(inJson)}</pre></div></div>` : ""}
            <div class="io-card ${err ? "is-error" : ""}"><span class="io-gutter">OUT</span><div class="io-scroll"><pre>${esc(outText)}</pre></div></div>
          </div>`;
      };
      det.innerHTML = buildInner(status, seconds, evidence_id, error, summary);
      det._update = (next) => {
        if (next.status === "error") { det.classList.add("is-error"); det.open = true; }
        const apply = () => { det.innerHTML = buildInner(next.status, next.seconds, next.evidence_id, next.error, next.summary || summary); lastTitleUpdateAt = nowMs(); };
        const elapsed = nowMs() - lastTitleUpdateAt;
        if (elapsed >= PROCESS_TITLE_MINIMUM_MS) apply();
        else setTimeout(apply, Math.max(0, PROCESS_TITLE_MINIMUM_MS - elapsed));
      };
      container.appendChild(det);
      if (status === "running") pendingTools.push({ call_id, name, row: det });
      return det;
    }
    function addHarnessChip(label) {
      currentTextEl = null;
      currentThinkingRow = null;
      const div = document.createElement("div");
      div.className = "harness-chip";
      div.textContent = label;
      appendEl(div);
    }

    function updateTelemetryUI(usage, harnessMetrics, llmInfo) {
      if (!usage) return;
      const ctxWin = Number((llmInfo && llmInfo.context_window) || usage.context_window || 200000);
      const totalIn = Number(usage.input_tokens || 0) + Number(usage.cache_read_input_tokens || 0) + Number(usage.cache_write_tokens || 0);
      const outTok = Number(usage.output_tokens || 0);
      const pct = Math.min(100, Math.round(((totalIn + outTok) / Math.max(ctxWin, 1)) * 100));
      const cacheRatio = usage.cache_hit_ratio !== undefined ? Math.round(Number(usage.cache_hit_ratio) * 100) : null;
      const arc = $("#composer-ctx-arc");
      if (arc && typeof arc.setAttribute === "function") arc.setAttribute("stroke-dashoffset", (37.7 * (1 - pct / 100)).toFixed(2));
      const setTxt = (id, val) => { const el = $(`#${cssEscape(id)}`); if (el) el.textContent = val; };
      setTxt("dock-ctx-pct", `${T("run.context")} ${pct}% (${fmtNum(totalIn + outTok)})`);
      setTxt("dock-cache-pill", `Cache ${cacheRatio !== null ? cacheRatio + "%" : "–"}`);
      if (usage.cost_usd !== undefined && Number(usage.cost_usd) > 0) setTxt("dock-cost-pill", `$${Number(usage.cost_usd).toFixed(4)}`);
      const fill = $("#inspector-ctx-fill");
      if (fill && fill.style) { fill.style.width = `${pct}%`; fill.className = `meter-fill ${pct > 80 ? "danger" : pct > 60 ? "warn" : ""}`; }
      setTxt("stat-ctx-pct", `${pct}% (${fmtNum(totalIn + outTok)} / ${fmtNum(ctxWin)})`);
      setTxt("stat-cache-hit", cacheRatio !== null ? `${cacheRatio}%` : "–");
      setTxt("stat-out-tok", fmtNum(outTok));
      setTxt("stat-cost-usd", usage.cost_usd !== undefined ? `$${Number(usage.cost_usd).toFixed(4)}` : "–");
      if (harnessMetrics) {
        setTxt("stat-pruned", `${harnessMetrics.pruned_blocks || 0} blk / ${fmtNum(harnessMetrics.pruned_chars || 0)} ch`);
        setTxt("stat-compactions", String(harnessMetrics.compactions || 0));
        setTxt("stat-tool-calls", String(harnessMetrics.tool_calls || 0));
      }
    }

    let refreshTimer = null;
    let lastRefreshAt = 0;
    const REFRESH_MS = 1500;
    const scheduleIncrementalRefresh = () => {
      const now = Date.now();
      if (now - lastRefreshAt >= REFRESH_MS) {
        lastRefreshAt = now;
        hydrateRunState({ incremental: true });
      } else if (!refreshTimer) {
        refreshTimer = setTimeout(() => { refreshTimer = null; lastRefreshAt = Date.now(); hydrateRunState({ incremental: true }); }, REFRESH_MS);
      }
    };

    function renderEvent(ev) {
      const st = ev.stage || "";
      const ts = evTs(ev);
      if (st === "user_prompt") addUserPrompt(ev.message || "");
      else if (st === "thinking") appendThinking(ev.message || "", ts);
      else if (st === "text") appendAssistantText(ev.message || "", "", ts);
      else if (st === "tool_call") addToolRow({ call_id: ev.call_id || null, name: ev.name || ev.message, args: ev.args || {}, status: "running", ts });
      else if (st === "tool") addToolRow({ name: ev.tool || ev.message, status: "running", ts });
      else if (st === "tool_done") {
        if (currentProcessGroup && ts) groupLastTs = Math.max(groupLastTs, ts);
        const idx = ev.call_id ? pendingTools.findIndex((p) => p.call_id === ev.call_id) : pendingTools.findIndex((p) => p.name === ev.name);
        if (idx >= 0) {
          pendingTools.splice(idx, 1)[0].row._update({ status: ev.ok ? "ok" : "error", seconds: ev.seconds, evidence_id: ev.evidence_id, error: ev.ok ? null : ev.error || "failed" });
        } else {
          addToolRow({ name: ev.name || ev.message, status: ev.ok ? "ok" : "error", seconds: ev.seconds, evidence_id: ev.evidence_id, error: ev.ok ? null : ev.error, ts });
        }
        scheduleIncrementalRefresh();
      } else if (st === "finding") {
        addHarnessChip(`${T("run.new_finding")}: ${ev.message || ev.weakness || "finding"}`);
        scheduleIncrementalRefresh();
      } else if (st === "step") {
        addToolRow({ name: ev.step || "step", status: ev.status === "ERROR" || ev.status === "FAIL" ? "error" : ev.status === "running" ? "running" : "ok", summary: ev.message || "", ts });
        scheduleIncrementalRefresh();
      } else if (st === "dynamic") {
        addToolRow({ name: ev.test_id || "dynamic", status: ev.status === "FAIL" || ev.status === "ERROR" ? "error" : "ok", evidence_id: ev.evidence_id, summary: ev.message || "", ts });
        scheduleIncrementalRefresh();
      } else if (st === "usage" && ev.usage) updateTelemetryUI(ev.usage);
      else if (st === "harness" || st === "fallback" || st === "turn") addHarnessChip(ev.message || st);
      else if (st === "cancelled") {
        addHarnessChip(ev.message || T("run.cancelled"));
        foldProcessGroup(true);
        stopRunningFooter(T("status.cancelled"));
      } else if (st === "error") {
        addHarnessChip(`${T("status.error")}: ${ev.message}`);
        foldProcessGroup(true);
        stopRunningFooter(T("status.error"));
      } else if (st && st !== "done" && ev.message) {
        addToolRow({ name: st, status: ev.status === "FAIL" ? "error" : "ok", summary: ev.message, ts });
      }
    }

    function renderReport(rep, manifest) {
      if (!rep || !rep.summary) return;
      const card = document.createElement("div");
      card.className = "report-summary-card";
      const gateVerdict = (manifest.gate || {}).verdict;
      card.innerHTML = `
        <h3><span>${esc(T("run.report_title"))}</span>
          ${rep.verdict_recommendation ? `<span class="gate-badge gate-${esc(rep.verdict_recommendation)}">Agent · ${esc(capWord(String(rep.verdict_recommendation).toLowerCase()))}</span>` : ""}
          ${gateVerdict ? `<span class="gate-badge gate-${esc(gateVerdict)}">Gate · ${esc(capWord(String(gateVerdict).toLowerCase()))}</span>` : ""}</h3>
        <div class="msg-assistant-body">${esc(rep.summary)}</div>
        ${(rep.key_risks || []).length ? `<div><div class="conn-group-title">${esc(T("run.key_risks"))}</div><ul class="report-list">${rep.key_risks.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}
        ${rep.coverage_notes ? `<div class="small muted"><b>${esc(T("run.coverage"))}:</b> ${esc(rep.coverage_notes)}</div>` : ""}
        ${(rep.next_steps || []).length ? `<div><div class="conn-group-title">${esc(T("run.next_steps"))}</div><ul class="report-list">${rep.next_steps.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}`;
      appendEl(card);
    }

    async function hydrateRunState(opts = {}) {
      try {
        const r = await fetch(`/api/runs/${encodeURIComponent(runId)}/state`);
        if (!r || !r.ok) return;
        const d = await r.json();
        const agent = d.agent || {};
        const manifest = d.manifest || {};
        const usage = agent.usage || manifest.usage;
        if (usage) updateTelemetryUI(usage, agent.harness_metrics, agent.llm);
        if (d.steps) updatePhaseStepper(d.steps);
        if (Array.isArray(d.findings)) {
          renderFindingsSummary(d.findings);
          renderInspectorFindings(d.findings);
        }
        renderDynamicAndCoverage(d.dynamic || [], d.coverage || {}, d.evidence || []);
        if (opts.incremental) return;
        if (feed && feed.children.length === 0) {
          const prompt = root.dataset.prompt || ((manifest.options || {}).llm || {}).task;
          if (prompt) addUserPrompt(prompt);
          const msgs = (d.transcript || {}).messages || [];
          if (msgs.length) {
            msgs.forEach((m) => {
              if (m.role === "assistant" && Array.isArray(m.content)) {
                m.content.forEach((b) => {
                  if (b.type === "thinking" && b.thinking) appendThinking(b.thinking);
                  else if (b.type === "text" && b.text) appendAssistantText(b.text, (agent.llm || {}).model || "");
                  else if (b.type === "tool_use") addToolRow({ call_id: b.id || null, name: b.name, args: b.input || {}, status: "ok" });
                });
              }
            });
          } else {
            const evByTool = {};
            (d.evidence || []).forEach((e) => { if (e.tool) (evByTool[e.tool] = evByTool[e.tool] || []).push(e); });
            const progress = d.progress || [];
            if (progress.length) {
              progress.forEach((ev) => {
                if (ev.stage === "tool" && ev.tool) {
                  const matched = (evByTool[ev.tool] || []).shift();
                  addToolRow({ name: ev.tool, status: "ok", evidence_id: matched ? matched.evidence_id : null, summary: matched ? matched.summary : ev.message, ts: evTs(ev) });
                } else if (ev.stage !== "user_prompt" && ev.stage !== "done") {
                  renderEvent(ev);
                }
              });
            } else {
              (d.evidence || []).forEach((e) => addToolRow({ name: e.tool || e.kind || "step", status: "ok", evidence_id: e.evidence_id, summary: e.summary, ts: evTs(e) }));
            }
          }
          foldProcessGroup(manifest.status === "error" || manifest.status === "cancelled");
          renderReport(agent.report, manifest);
        }
      } catch (_) {}
    }

    if (initialStatus === "running" && typeof EventSource === "function") {
      const es = new EventSource(`/runs/${encodeURIComponent(runId)}/events`);
      let lost = false;
      es.onmessage = (e) => {
        lost = false;
        try { renderEvent(JSON.parse(e.data)); } catch (_) {}
      };
      es.addEventListener("done", () => {
        es.close();
        stopRunningFooter(T("run.done"));
        foldProcessGroup(false);
        hydrateRunState({ incremental: true });
        toast(T("run.finished"), "ok");
        setTimeout(() => window.location.reload(), 650);
      });
      es.onerror = () => {
        // the browser reconnects on its own and resumes after the last event id; say so once
        if (!lost && es.readyState !== 2) {
          lost = true;
          toast(T("run.reconnecting"), "info");
        }
        if (es.readyState === 2) hydrateRunState({ incremental: true });
      };
    } else {
      hydrateRunState();
    }
  }

  /* ---- Folder picker ---- */
  function initFolderSync() {
    const pathInput = $("#folder-path-input");
    const listEl = $("#folder-browser-list");
    const rootsEl = $("#folder-quick-roots");
    const upBtn = $("#folder-up-btn");
    const goBtn = $("#folder-go-btn");
    const attachBtn = $("#folder-attach-btn");
    const nameInput = $("#folder-name-input");
    const urlInput = $("#folder-url-input");
    const hintEl = $("#folder-selected-hint");
    const errEl = $("#folder-modal-err");
    let currentDir = "";
    let parentDir = "";
    const setErr = (msg) => {
      if (!errEl) return;
      errEl.textContent = msg || "";
      errEl.classList.toggle("show", Boolean(msg));
    };
    async function browse(dirPath = "") {
      setErr("");
      if (listEl) listEl.innerHTML = `<div class="small muted pad">${esc(T("common.loading"))}</div>`;
      try {
        const r = await fetch(`/api/fs/browse${dirPath ? `?path=${encodeURIComponent(dirPath)}` : ""}`);
        const d = await readJson(r);
        if (!r.ok) throw new Error(errText(d, r.status));
        currentDir = d.current || "";
        parentDir = d.parent || "";
        if (pathInput) pathInput.value = currentDir;
        if (upBtn) upBtn.disabled = !parentDir;
        if (hintEl) hintEl.textContent = `${currentDir}${d.git_branch ? ` (${d.git_branch})` : ""}`;
        if (rootsEl && Array.isArray(d.quick_roots)) {
          rootsEl.innerHTML = d.quick_roots.map((q) => `<button type="button" class="chip" data-root-path="${esc(q.path)}">${esc(q.label)}</button>`).join("");
          $$("[data-root-path]", rootsEl).forEach((btn) => btn.addEventListener("click", () => browse(btn.dataset.rootPath)));
        }
        if (listEl) {
          const entries = d.entries || [];
          listEl.innerHTML = entries.length ? entries.map((e) => `
            <button type="button" class="folder-row" data-dir-path="${esc(e.path)}">
              <span class="folder-row-left"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true"><path d="M3 7.5A2.5 2.5 0 0 1 5.5 5H9l2 2h7.5A2.5 2.5 0 0 1 21 9.5v7a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 16.5z"/></svg><span>${esc(e.name)}</span></span>
              <span class="small muted mono">${e.is_git ? "Git" : ""}</span></button>`).join("")
            : `<div class="small muted pad">${esc(T("folder.empty"))}</div>`;
          $$("[data-dir-path]", listEl).forEach((row) => row.addEventListener("click", () => browse(row.dataset.dirPath)));
        }
      } catch (err) {
        setErr(err.message);
        if (listEl) listEl.innerHTML = `<div class="small st-FAIL pad">${esc(err.message)}</div>`;
      }
    }
    $$("[data-open-folder-modal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeMenus();
        openModal("folder-modal");
        browse(currentDir || "");
      });
    });
    if (upBtn) upBtn.addEventListener("click", () => parentDir && browse(parentDir));
    if (goBtn) goBtn.addEventListener("click", () => pathInput && browse(pathInput.value.trim()));
    if (pathInput) {
      pathInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); browse(pathInput.value.trim()); }
      });
    }
    if (attachBtn) {
      attachBtn.addEventListener("click", async () => {
        const chosen = (pathInput?.value || currentDir || "").trim();
        if (!chosen) { setErr(T("folder.pick")); return; }
        setErr("");
        attachBtn.disabled = true;
        try {
          const r = await fetch("/api/workspaces/attach", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: chosen, name: (nameInput?.value || "").trim() || undefined, base_url: (urlInput?.value || "").trim() || undefined }),
          });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(T("folder.attached", { name: d.name }), "ok");
          closeModal("folder-modal");
          window.location.href = `/?target=${encodeURIComponent(d.target_id)}`;
        } catch (err) {
          setErr(err.message);
        } finally {
          attachBtn.disabled = false;
        }
      });
    }
    const mkdirToggle = $("#folder-mkdir-toggle");
    const mkdirRow = $("#folder-mkdir-row");
    const mkdirInput = $("#folder-mkdir-input");
    const mkdirCreateBtn = $("#folder-mkdir-create-btn");
    const mkdirCancelBtn = $("#folder-mkdir-cancel-btn");
    if (mkdirToggle && mkdirRow) {
      mkdirToggle.addEventListener("click", () => {
        mkdirRow.hidden = !mkdirRow.hidden;
        if (!mkdirRow.hidden && mkdirInput) { mkdirInput.value = ""; mkdirInput.focus(); }
      });
    }
    if (mkdirCancelBtn && mkdirRow) {
      mkdirCancelBtn.addEventListener("click", () => { mkdirRow.hidden = true; });
    }
    const doMkdir = async () => {
      const name = (mkdirInput?.value || "").trim();
      const parent = (pathInput?.value || currentDir || "").trim();
      if (!name || !parent) return;
      setErr("");
      if (mkdirCreateBtn) mkdirCreateBtn.disabled = true;
      try {
        const r = await fetch("/api/fs/mkdir", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ parent, name }),
        });
        const d = await readJson(r);
        if (!r.ok) throw new Error(errText(d, r.status));
        toast(T("folder.created", { name: d.name || name }), "ok");
        if (mkdirRow) mkdirRow.hidden = true;
        if (mkdirInput) mkdirInput.value = "";
        await browse(d.path || parent);
      } catch (err) {
        setErr(err.message);
      } finally {
        if (mkdirCreateBtn) mkdirCreateBtn.disabled = false;
      }
    };
    if (mkdirCreateBtn) mkdirCreateBtn.addEventListener("click", doMkdir);
    if (mkdirInput) {
      mkdirInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); doMkdir(); }
        if (e.key === "Escape" && mkdirRow) { mkdirRow.hidden = true; }
      });
    }

    $$("[data-sync-workspace]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tid = btn.dataset.syncWorkspace;
        btn.disabled = true;
        try {
          const r = await fetch("/api/workspaces/sync", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ target_id: tid }) });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(T("folder.resynced", { name: tid, langs: Object.keys(d.languages || {}).join(", ") || "-" }), "ok");
        } catch (err) {
          toast(err.message, "err");
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  /* ---- Interactive CVE Benchmark Studio ---- */
  function initBenchStudio() {
    const toggleBtn = $("#bench-toggle-runner-btn");
    const panel = $("#bench-runner-panel");
    const form = $("#bench-run-form");
    const statusEl = $("#bench-job-status");
    const logEl = $("#bench-job-log");
    const startBtn = $("#bench-start-btn");

    if (toggleBtn && panel) {
      toggleBtn.addEventListener("click", () => {
        panel.hidden = !panel.hidden;
      });
    }

    let pollTimer = null;
    let wasRunning = false;
    async function pollBenchStatus() {
      try {
        const r = await fetch("/api/bench/cve/status");
        if (!r || !r.ok) return;
        const d = await r.json();
        const logs = Array.isArray(d.logs) ? d.logs : Array.isArray(d.log) ? d.log : [];
        if (statusEl) {
          if (d.running) {
            const cList = Array.isArray(d.cases) ? `${d.cases.length} cases` : String(d.cases || "");
            statusEl.textContent = `${T("status.running")} · ${d.label || ""} (${cList})`;
          } else if (d.finished_at) {
            statusEl.textContent = `${d.label || ""}: ${d.error ? T("status.error") + " — " + d.error : T("status.done")}`;
          }
        }
        if (logEl && logs.length) {
          logEl.hidden = false;
          logEl.textContent = logs.join("\n");
          logEl.scrollTop = logEl.scrollHeight;
        }
        if (startBtn) startBtn.disabled = Boolean(d.running);
        if (d.running) {
          wasRunning = true;
          pollTimer = setTimeout(pollBenchStatus, 2500);
        } else if (wasRunning) {
          wasRunning = false;
          if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
          if (!d.error) setTimeout(() => window.location.reload(), 900);
        }
      } catch (_) {}
    }

    if (form) {
      pollBenchStatus();
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fd = new FormData(form);
        const features = fd.getAll("features").map((x) => String(x));
        const payload = {
          label: String(fd.get("label") || "v1").trim(),
          cases: String(fd.get("cases") || "dev").trim(),
          connection: String(fd.get("connection") || "").trim() || undefined,
          model: String(fd.get("model") || "").trim() || undefined,
          features,
        };
        if (startBtn) startBtn.disabled = true;
        try {
          const r = await fetch("/api/bench/cve/run", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
          });
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          toast(T("bench.started", { label: d.label || payload.label }), "ok");
          if (panel) panel.hidden = false;
          pollBenchStatus();
        } catch (err) {
          toast(err.message, "err");
          if (startBtn) startBtn.disabled = false;
        }
      });
    }

    $$("[data-bench-detail]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const spec = btn.dataset.benchDetail || "";
        const [label, caseId] = spec.split(":");
        if (!label || !caseId) return;
        const titleEl = $("#bench-detail-title");
        const bodyEl = $("#bench-detail-body");
        if (titleEl) titleEl.textContent = `${caseId} · ${label}`;
        if (bodyEl) bodyEl.innerHTML = `<div class="small muted">${esc(T("common.loading"))}</div>`;
        openModal("bench-detail-modal");
        try {
          const r = await fetch(`/api/bench/cve/${encodeURIComponent(label)}/${encodeURIComponent(caseId)}`);
          const d = await readJson(r);
          if (!r.ok) throw new Error(errText(d, r.status));
          const c = d.case || {};
          const v = d.vuln || {};
          const fx = d.fixed || {};
          const poc = d.poc || {};
          const renderList = (items) => (items || []).length
            ? items.map((f) => `<div class="finding-card"><div class="finding-card-top"><span class="badge sev-${esc(f.severity || "medium")}">${esc(capWord(f.severity || "medium"))}</span><span class="mono small muted">${esc(f.cwe ? f.cwe.id : "")} ${esc(f.location ? `${f.location.file}:${f.location.line || ""}` : "")}</span></div><div class="finding-title">${esc(f.title || "")}</div><div class="small muted">${esc(String(f.description || "").slice(0, 260))}</div></div>`).join("")
            : `<div class="small muted">${esc(T("run.no_findings"))}</div>`;
          if (bodyEl) {
            bodyEl.innerHTML = `
              <div class="stack">
                <div class="row-wrap">
                  <span class="pill mono">${esc(c.cve || caseId)}</span>
                  <span class="pill">Tier ${esc(c.tier ?? "-")}</span>
                  <span class="pill">${esc(c.split || "")}</span>
                  ${c.repo ? `<span class="small muted mono">${esc(c.repo)}</span>` : ""}
                </div>
                <div class="small"><b>${esc(c.title || "")}</b></div>
                <div class="conn-group-title">Vulnerable tree (${(v.findings || []).length} findings · ${esc(v.status || "-")})</div>
                ${renderList(v.findings)}
                ${fx && (fx.findings || fx.status) ? `<div class="conn-group-title">Fixed tree (${(fx.findings || []).length} findings · ${esc(fx.status || "-")})</div>${renderList(fx.findings)}` : ""}
                ${poc && Object.keys(poc).length ? `<div class="conn-group-title">Differential PoC Validation</div><pre>${esc(JSON.stringify(poc, null, 2))}</pre>` : ""}
              </div>`;
          }
        } catch (err) {
          if (bodyEl) bodyEl.innerHTML = `<div class="small st-FAIL">${esc(err.message)}</div>`;
        }
      });
    });
  }

  /* ---- Wiring ---- */
  document.addEventListener("DOMContentLoaded", () => {
    loadI18n();
    initTheme();
    initSidebar();
    initMenus();
    initActiveSelectionFromDOM();
    initModelModals();
    initSettings();
    initScanForm();
    initFolderSync();
    initComposer();
    initRunStudio();
    initBenchStudio();

    $$("[data-close-modal]").forEach((btn) => btn.addEventListener("click", () => closeModal(btn.dataset.closeModal)));
    $$(".modal-backdrop, .drawer-backdrop").forEach((bg) => {
      bg.addEventListener("click", (e) => { if (e.target === bg) closeModal(bg.id); });
    });
    document.addEventListener("keydown", (e) => {
      trapFocus(e);
      if (e.key === "Escape") closeAllOverlays();
      if ((e.metaKey || e.ctrlKey) && String(e.key || "").toLowerCase() === "k") {
        e.preventDefault();
        const trigger = $("[data-open-model-picker]");
        if (trigger && typeof trigger.click === "function") trigger.click();
      }
    });
  });

  window.T3Studio = { openEvidenceDrawer, openPlanPreview, toast, setImmediateSelection, state: StudioState };
})();
