/* ==========================================================================
   CryptoAssure Studio — Client Runtime (Vanilla ES6, Zero Build Step)
   DeepSeek-Harness Patterns: Capsule Composer, Model-Aware Effort, Live
   DisclosureRow Trajectory, Scoped Multi-Facet Findings & ContextMeter
   ========================================================================== */
(() => {
  "use strict";

  const $ = (sel, root = document) => (root && root.querySelector ? root.querySelector(sel) : null);
  const $$ = (sel, root = document) => (root && root.querySelectorAll ? Array.from(root.querySelectorAll(sel)) : []);

  const EFFORT_LABELS = {
    off: "Off",
    low: "Low",
    medium: "Medium",
    high: "High",
    xhigh: "Xhigh",
    max: "Max",
  };
  const DEFAULT_EFFORTS = ["low", "medium", "high"];
  const PROCESS_TITLE_MINIMUM_MS = 150;
  const COLLAPSED_SUMMARY_ROWS = 4;

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function capWord(str) {
    const s = String(str ?? "").trim();
    return s ? s.charAt(0).toUpperCase() + s.slice(1) : "";
  }

  function cssEscape(str) {
    return typeof CSS !== "undefined" && typeof CSS.escape === "function"
      ? CSS.escape(String(str))
      : String(str).replace(/["\\]/g, "\\$&");
  }

  function fmtNum(n) {
    if (n === null || n === undefined || Number.isNaN(Number(n))) return "0";
    const v = Number(n);
    if (v >= 1_000_000) return (v / 1_000_000).toFixed(2) + "M";
    if (v >= 10_000) return (v / 1_000).toFixed(1) + "K";
    return v.toLocaleString("en-US");
  }

  function tailId(s) {
    const str = String(s || "");
    const parts = str.split(":");
    return parts[parts.length - 1];
  }

  function latestParagraphFirstLine(text) {
    const clean = String(text || "").replace(/\*\*/g, "").trim();
    if (!clean) return "Thinking...";
    const parts = clean.split(/\n+/).map((x) => x.trim()).filter(Boolean);
    return (parts[parts.length - 1] || clean).slice(0, 140);
  }

  /* ---- Toast Notifications (aria-live="polite") ---- */
  function toast(message, kind = "info") {
    const stack = $("#toast-stack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.setAttribute("role", "status");
    el.innerHTML = `<span class="dot ${kind === "ok" ? "on" : kind === "err" ? "danger" : "pulse"}"></span><span>${esc(message)}</span>`;
    stack.appendChild(el);
    setTimeout(() => {
      if (el.style) {
        el.style.opacity = "0";
        el.style.transition = "opacity 200ms ease";
      }
      setTimeout(() => el.remove && el.remove(), 220);
    }, 3400);
  }

  /* ---- Theme Switcher ---- */
  function initTheme() {
    const btn = $("#theme-toggle");
    if (!btn) return;
    const syncLabel = () => {
      const dark = document.documentElement.dataset.theme !== "light";
      const label = $(".sidebar-theme-label", btn);
      const moon = $(".ico-moon", btn);
      const sun = $(".ico-sun", btn);
      if (label) label.textContent = dark ? "Giao diện sáng" : "Giao diện tối";
      if (moon && moon.style) moon.style.display = dark ? "none" : "inline";
      if (sun && sun.style) sun.style.display = dark ? "inline" : "none";
      btn.setAttribute("aria-label", dark ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối");
    };
    syncLabel();
    btn.addEventListener("click", () => {
      const root = document.documentElement;
      const next = root.dataset.theme === "light" ? "dark" : "light";
      root.classList.add("theme-switching");
      root.dataset.theme = next;
      void root.offsetHeight;
      if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(() => root.classList.remove("theme-switching"));
      } else {
        root.classList.remove("theme-switching");
      }
      try { localStorage.setItem("t3_theme", next); } catch (_) {}
      syncLabel();
    });
  }

  /* ---- Sidebar Collapse & Mobile Drawer ---- */
  function initSidebar() {
    const collapseBtn = $("#sidebar-collapse-btn");
    const mobileBtn = $("#mobile-menu-btn");
    const backdrop = $("#sidebar-backdrop");
    const filterInput = $("#sessions-filter-input");

    if (collapseBtn) {
      collapseBtn.addEventListener("click", () => {
        const collapsed = document.documentElement.dataset.sidebar === "collapsed";
        document.documentElement.dataset.sidebar = collapsed ? "expanded" : "collapsed";
        try { localStorage.setItem("t3_sidebar", collapsed ? "expanded" : "collapsed"); } catch (_) {}
      });
    }

    const closeMobile = () => {
      document.documentElement.dataset.sidebarMobile = "closed";
    };
    if (mobileBtn) {
      mobileBtn.addEventListener("click", () => {
        const open = document.documentElement.dataset.sidebarMobile === "open";
        document.documentElement.dataset.sidebarMobile = open ? "closed" : "open";
      });
    }
    if (backdrop) backdrop.addEventListener("click", closeMobile);

    if (filterInput) {
      filterInput.addEventListener("input", () => {
        const q = filterInput.value.trim().toLowerCase();
        $$(".session-item").forEach((item) => {
          const hay = (item.dataset.search || item.textContent || "").toLowerCase();
          item.style.display = !q || hay.includes(q) ? "" : "none";
        });
      });
    }
  }

  /* ---- Global Modal & Drawer Helpers ---- */
  function openModal(id) {
    const el = $(`#${cssEscape(id)}`);
    if (!el) return;
    el.classList.add("open");
    el.setAttribute("aria-hidden", "false");
    const focusable = $("input, select, textarea, button", el);
    if (focusable && typeof focusable.focus === "function") {
      setTimeout(() => focusable.focus(), 20);
    }
  }
  function closeModal(id) {
    const el = $(`#${cssEscape(id)}`);
    if (!el) return;
    el.classList.remove("open");
    el.setAttribute("aria-hidden", "true");
  }
  function closeAllOverlays() {
    $$(".modal-backdrop.open, .drawer-backdrop.open").forEach((el) => {
      el.classList.remove("open");
      el.setAttribute("aria-hidden", "true");
    });
    document.documentElement.dataset.sidebarMobile = "closed";
  }

  /* ---- Active Model + Reasoning Effort State (Synced Immediately to Prompt Bar) ---- */
  const StudioState = {
    llm: null,
    selection: {
      connection: "",
      model: "",
      effort: "high",
      efforts: ["low", "medium", "high"],
      thinking: "adaptive",
      ok: true,
      transport: "",
    },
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
    return numeric.reduce((best, cur) =>
      Math.abs(order.indexOf(cur) - wantIdx) < Math.abs(order.indexOf(best) - wantIdx) ? cur : best
    );
  }

  function populateEffortSelect(selectEl, efforts, selectedEffort, thinking = "unknown", allowOff = true) {
    if (!selectEl) return;
    const list = Array.isArray(efforts) ? efforts : [];
    if (!list.length) {
      selectEl.innerHTML = `<option value="off">Auto (Fixed)</option>`;
      selectEl.value = "off";
      selectEl.disabled = true;
      return;
    }
    selectEl.disabled = false;
    const ordered = [];
    if (allowOff && thinking !== "none") ordered.push("off");
    list.forEach((lv) => {
      if (!ordered.includes(lv)) ordered.push(lv);
    });
    selectEl.innerHTML = ordered
      .map((lv) => `<option value="${esc(lv)}">${esc(EFFORT_LABELS[lv] || capWord(lv))}</option>`)
      .join("");
    const eff = clampEffortForList(list, selectedEffort, thinking) || ordered[0] || "high";
    selectEl.value = eff;
  }

  function initActiveSelectionFromDOM() {
    const el = $("#studio-initial-llm");
    if (el) {
      try {
        const d = JSON.parse(el.textContent || "{}");
        StudioState.selection = {
          connection: d.connection || "",
          model: d.model || "",
          effort: d.effort || "high",
          efforts: Array.isArray(d.efforts) ? d.efforts : DEFAULT_EFFORTS,
          thinking: d.thinking || "unknown",
          ok: Boolean(d.ok),
          transport: d.transport || "",
        };
      } catch (_) {}
    }
    try {
      const saved = sessionStorage.getItem("t3_active_selection");
      if (saved) {
        const parsed = JSON.parse(saved);
        if (parsed && parsed.connection) {
          StudioState.selection = { ...StudioState.selection, ...parsed };
        }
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
    try {
      sessionStorage.setItem("t3_active_selection", JSON.stringify(StudioState.selection));
    } catch (_) {}
    syncModelBadges();
    if (!silent) {
      const effText = StudioState.selection.effort ? ` (${capWord(StudioState.selection.effort)})` : "";
      toast(`Đã chọn ${StudioState.selection.connection} · ${StudioState.selection.model}${effText} — áp dụng ngay lượt lệnh này`, "ok");
    }
  }

  function syncModelBadges() {
    const s = StudioState.selection;
    const shortLabel = s.connection ? `${s.connection} · ${s.model || "auto"}` : "Chưa chọn model";
    $$("[data-active-model-label]").forEach((el) => { el.textContent = shortLabel; });
    $$("[data-active-model-conn]").forEach((el) => { el.textContent = s.connection || "none"; });
    $$("[data-active-model-name]").forEach((el) => {
      const eff = s.effort ? capWord(s.effort) : "Auto";
      el.textContent = `${s.model || "auto"} (${eff})`;
    });
    $$("[data-active-model-dot]").forEach((el) => {
      el.className = `dot ${s.ok ? "on" : "warn"}`;
    });

    const composerEffort = $("#composer-effort");
    if (composerEffort) {
      populateEffortSelect(composerEffort, s.efforts, s.effort, s.thinking, true);
    }
    const modalEffort = $("#model-picker-effort");
    if (modalEffort && s.efforts && s.efforts.length) {
      populateEffortSelect(modalEffort, s.efforts, s.effort, s.thinking, true);
    } else if (modalEffort && s.effort) {
      modalEffort.value = s.effort;
    }
  }

  /* ---- Model & Provider Switcher Modal ---- */
  async function loadLLMState(force = false) {
    if (StudioState.llm && !force) return StudioState.llm;
    const res = await fetch("/api/llm/state");
    if (!res.ok) throw new Error("Không tải được cấu hình LLM");
    StudioState.llm = await res.json();
    const meta = resolveModelMeta(StudioState.selection.connection, StudioState.selection.model);
    if (meta && meta.conn) {
      StudioState.selection.ok = meta.conn.ok;
      StudioState.selection.transport = meta.conn.transport;
      if (!StudioState.selection.model) StudioState.selection.model = meta.conn.model;
      if (meta.model) {
        StudioState.selection.efforts = Array.isArray(meta.model.efforts) ? meta.model.efforts : DEFAULT_EFFORTS;
        StudioState.selection.thinking = meta.model.thinking || "unknown";
        StudioState.selection.effort = clampEffortForList(
          StudioState.selection.efforts,
          StudioState.selection.effort,
          StudioState.selection.thinking
        );
      }
      syncModelBadges();
    }
    return StudioState.llm;
  }

  function renderModelPicker(query = "") {
    const body = $("#model-modal-body");
    const effortSel = $("#model-picker-effort");
    if (!body || !StudioState.llm) return;
    populateEffortSelect(
      effortSel,
      StudioState.selection.efforts,
      StudioState.selection.effort,
      StudioState.selection.thinking,
      true
    );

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
    const cliGroup = filtered.filter((c) => c.transport === "cli_account");
    const apiGroup = filtered.filter((c) => c.transport !== "cli_account");

    const renderGroup = (title, items) => {
      if (!items.length) return "";
      return `
        <div>
          <div class="conn-group-title">${esc(title)}</div>
          <div style="display:flex;flex-direction:column;gap:8px">
            ${items.map((c) => {
              const isSelectedConn = StudioState.selection.connection === c.name;
              const isDefaultConn = defConn === c.name;
              const rawModels = Array.isArray(c.models) ? [...c.models] : [];
              if (c.model && !rawModels.some((m) => m.id === c.model)) {
                rawModels.unshift({ id: c.model, name: c.model, efforts: DEFAULT_EFFORTS, note: "configured" });
              }
              const models = rawModels.slice(0, 10);
              return `
                <div class="conn-card ${isSelectedConn ? "active" : ""}" data-conn="${esc(c.name)}">
                  <div class="conn-card-top">
                    <div class="conn-card-id">
                      <span class="dot ${c.ok ? "on" : "warn"}"></span>
                      <span>${esc(c.name)}</span>
                      <span class="pill">${esc(c.provider)}</span>
                      ${isDefaultConn ? `<span class="pill pill-accent">Mặc định (${esc(defModel || c.model)})</span>` : ""}
                    </div>
                    <div style="display:flex;align-items:center;gap:6px">
                      <button type="button" class="btn btn-sm" data-ping-conn="${esc(c.name)}">Ping test</button>
                      <button type="button" class="btn btn-sm" data-default-conn="${esc(c.name)}">Đặt mặc định</button>
                    </div>
                  </div>
                  <div class="small muted">
                    ${esc(c.detail || "")}
                    ${!c.ok && c.login ? ` · <code>${esc(c.login)}</code>` : ""}
                  </div>
                  <div class="conn-models">
                    ${models.map((m) => {
                      const activeChip = isSelectedConn && (StudioState.selection.model === m.id || (!StudioState.selection.model && m.id === c.model));
                      const mEfforts = Array.isArray(m.efforts) ? m.efforts : [];
                      return `
                        <button type="button"
                          class="model-chip ${activeChip ? "selected" : ""}"
                          data-pick-conn="${esc(c.name)}"
                          data-pick-model="${esc(m.id)}"
                          data-pick-efforts="${esc(JSON.stringify(mEfforts))}"
                          data-pick-thinking="${esc(m.thinking || "unknown")}"
                          data-pick-ok="${c.ok ? "1" : "0"}"
                          data-pick-transport="${esc(c.transport)}"
                          title="${esc(m.note || m.name || m.id)}">
                          ${esc(m.id)}
                        </button>`;
                    }).join("")}
                  </div>
                  <div class="small mono muted" data-ping-out="${esc(c.name)}" style="display:none"></div>
                </div>`;
            }).join("")}
          </div>
        </div>`;
    };

    const html =
      renderGroup("Đăng nhập bằng tài khoản (Account CLI)", cliGroup) +
      renderGroup("API trực tiếp & local", apiGroup);

    body.innerHTML = html || `<div class="muted small" style="padding:18px;text-align:center">Không tìm thấy provider hoặc model phù hợp với "${esc(query)}".</div>`;

    $$("[data-pick-conn]", body).forEach((btn) => {
      btn.addEventListener("click", () => {
        let mEfforts = DEFAULT_EFFORTS;
        try { mEfforts = JSON.parse(btn.dataset.pickEfforts || "[]"); } catch (_) {}
        const desiredEffort = effortSel && !effortSel.disabled ? effortSel.value : StudioState.selection.effort;
        const thinking = btn.dataset.pickThinking || "unknown";
        setImmediateSelection({
          connection: btn.dataset.pickConn,
          model: btn.dataset.pickModel,
          efforts: mEfforts,
          thinking,
          effort: clampEffortForList(mEfforts, desiredEffort, thinking),
          ok: btn.dataset.pickOk === "1",
          transport: btn.dataset.pickTransport,
        });
        closeModal("model-modal");
      });
    });

    $$("[data-default-conn]", body).forEach((btn) => {
      btn.addEventListener("click", async () => {
        const connName = btn.dataset.defaultConn;
        const connObj = conns.find((x) => x.name === connName);
        const model =
          StudioState.selection.connection === connName && StudioState.selection.model
            ? StudioState.selection.model
            : connObj?.model || "";
        const effort = effortSel && !effortSel.disabled ? effortSel.value : StudioState.selection.effort || "high";
        btn.disabled = true;
        try {
          const r = await fetch("/api/llm/use", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ connection: connName, model, effort }),
          });
          const d = await r.json();
          if (!r.ok) throw new Error(d.detail || "Không thể đặt mặc định");
          setImmediateSelection({
            connection: d.default.connection,
            model: d.default.model,
            effort: d.default.effort,
            ok: Boolean(connObj?.ok),
            transport: connObj?.transport || "",
          }, true);
          toast(`Đã lưu mặc định: ${d.default.connection} · ${d.default.model}`, "ok");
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
        const model =
          StudioState.selection.connection === connName && StudioState.selection.model
            ? StudioState.selection.model
            : connObj?.model || "";
        const out = body.querySelector(`[data-ping-out="${cssEscape(connName)}"]`);
        btn.disabled = true;
        if (out) {
          out.style.display = "block";
          out.textContent = `Đang ping ${connName}/${model}...`;
        }
        try {
          const t0 = performance.now();
          const r = await fetch("/api/llm/test", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ connection: connName, model }),
          });
          const d = await r.json();
          const dt = ((performance.now() - t0) / 1000).toFixed(2);
          if (!r.ok || !d.ok) throw new Error(d.error || d.detail || "Ping thất bại");
          if (out) {
            out.style.color = "var(--ok-text)";
            out.textContent = `OK (${dt}s) · reply: ${d.reply || "OK"}`;
          }
          toast(`Ping ${connName}/${model} thành công (${dt}s)`, "ok");
        } catch (err) {
          if (out) {
            out.style.color = "var(--danger-text)";
            out.textContent = `Lỗi: ${err.message}`;
          }
          toast(`Ping ${connName} lỗi: ${err.message}`, "err");
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  function initModelModals() {
    $$("[data-open-model-picker]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        openModal("model-modal");
        const body = $("#model-modal-body");
        if (body && !StudioState.llm) {
          body.innerHTML = `<div class="muted small" style="padding:18px">Đang tải danh sách provider...</div>`;
        }
        try {
          await loadLLMState(true);
          renderModelPicker($("#model-search-input")?.value || "");
        } catch (err) {
          if (body) body.innerHTML = `<div class="st-FAIL small">${esc(err.message)}</div>`;
        }
      });
    });

    const searchInput = $("#model-search-input");
    if (searchInput) {
      searchInput.addEventListener("input", () => renderModelPicker(searchInput.value));
    }

    const modalEffortSel = $("#model-picker-effort");
    if (modalEffortSel) {
      modalEffortSel.addEventListener("change", () => {
        setImmediateSelection({ effort: modalEffortSel.value }, true);
      });
    }

    const composerEffortSel = $("#composer-effort");
    if (composerEffortSel) {
      composerEffortSel.addEventListener("change", () => {
        setImmediateSelection({ effort: composerEffortSel.value }, true);
      });
    }

    // Hydrate LLM state quietly so #composer-effort matches model catalog immediately
    loadLLMState(false).catch(() => {});

    // Add Provider Modal
    const openAddBtn = $("#open-add-provider-btn");
    const providerSel = $("#add-provider-kind");
    const fieldsWrap = $("#add-provider-fields");
    const addForm = $("#add-provider-form");

    function renderAddProviderFields() {
      if (!providerSel || !fieldsWrap || !StudioState.llm) return;
      const pid = providerSel.value;
      const p = (StudioState.llm.providers || []).find((x) => x.id === pid);
      if (!p) return;
      const hint = $("#add-provider-login-hint");
      if (hint) hint.textContent = p.login || "";
      const labels = {
        model: "Model mặc định",
        api_key_env: "Biến môi trường API key (VD: OPENAI_API_KEY)",
        base_url: "Base URL (VD: https://api.deepseek.com/v1)",
        binary: "Lệnh CLI (VD: claude / codex / gemini)",
        cli_bin: "Lệnh CLI (VD: claude / codex / gemini)",
        project: "Project ID (Vertex)",
        region: "Region",
        profile: "AWS Profile",
        site_url: "Site URL",
        app_name: "App Name",
      };
      fieldsWrap.innerHTML = (p.fields || []).map((f) => `
        <label class="field">
          <span>${esc(labels[f] || f)}</span>
          <input class="input mono" name="${esc(f)}" value="${f === "model" ? esc(p.default_model || "") : ""}" placeholder="${esc(f)}">
        </label>
      `).join("");
    }

    if (openAddBtn) {
      openAddBtn.addEventListener("click", async () => {
        closeModal("model-modal");
        await loadLLMState();
        if (providerSel && StudioState.llm) {
          providerSel.innerHTML = (StudioState.llm.providers || [])
            .map((p) => `<option value="${esc(p.id)}">${esc(p.id)} — ${esc(p.label)}</option>`)
            .join("");
          renderAddProviderFields();
        }
        openModal("add-provider-modal");
      });
    }
    if (providerSel) providerSel.addEventListener("change", renderAddProviderFields);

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
          const r = await fetch("/api/llm/connect", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          const d = await r.json();
          if (!r.ok) throw new Error(d.detail || "Không lưu được provider");
          toast(`Đã lưu kết nối ${d.name} (${d.provider})`, "ok");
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

  /* ---- Scan Page (/scan) Connection -> Model -> Effort Sync ---- */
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
      const efforts = m && Array.isArray(m.efforts) ? m.efforts : DEFAULT_EFFORTS;
      populateEffortSelect(effortSel, efforts, effortSel.value || (llmState.default || {}).effort || "high", m?.thinking || "unknown", true);
    };

    const syncModelsForConn = () => {
      const c = conns.find((x) => x.name === connSel.value);
      const models = (c && c.models) || [];
      if (models.length) {
        modelSel.innerHTML = models.map((m) => `<option value="${esc(m.id)}">${esc(m.id)}</option>`).join("");
        const defModel = (llmState.default || {}).connection === connSel.value ? (llmState.default || {}).model : c.model;
        if (defModel && models.some((m) => m.id === defModel)) {
          modelSel.value = defModel;
        }
      }
      syncEffortsForModel();
    };

    connSel.addEventListener("change", syncModelsForConn);
    modelSel.addEventListener("change", syncEffortsForModel);
    syncEffortsForModel();
  }

  /* ---- Dry-Run Plan Preview Modal ---- */
  async function openPlanPreview(targetId, level = "", allowStateChange = false) {
    if (!targetId) {
      toast("Vui lòng chọn workspace trước", "err");
      return;
    }
    openModal("plan-modal");
    const body = $("#plan-modal-body");
    const title = $("#plan-modal-title");
    if (title) title.textContent = `Xem trước kế hoạch quét · ${targetId}`;
    if (body) body.innerHTML = `<div class="muted small">Đang phân tích hồ sơ mục tiêu (không gửi request)...</div>`;
    try {
      const qs = new URLSearchParams();
      if (level) qs.set("level", level);
      if (allowStateChange) qs.set("allow_state_change", "true");
      const r = await fetch(`/api/targets/${encodeURIComponent(targetId)}/plan?${qs.toString()}`);
      const d = await r.json();
      if (!r.ok) throw new Error(d.detail || "Không tạo được kế hoạch xem trước");
      const dyn = d.dynamic;
      body.innerHTML = `
        <div class="meter-grid">
          <div class="meter-stat"><div class="meter-stat-k">Môi trường / Loại</div><div class="meter-stat-v">${esc(d.environment)} · ${esc(d.kind)}</div></div>
          <div class="meter-stat"><div class="meter-stat-k">Chính sách hiệu lực</div><div class="meter-stat-v">${esc(d.effective_policy)}</div></div>
          <div class="meter-stat"><div class="meter-stat-k">SBOM / Telemetry</div><div class="meter-stat-v">${esc((d.sbom || []).join(", ") || "-")} / ${esc((d.telemetry || []).join(", ") || "-")}</div></div>
          <div class="meter-stat"><div class="meter-stat-k">Ước lượng request</div><div class="meter-stat-v">${dyn ? `~${fmtNum(dyn.est_requests)} req (${esc(dyn.level)})` : "Chỉ quét tĩnh"}</div></div>
        </div>
        ${dyn ? `
          <div class="small muted">Endpoint: <span class="mono">${esc(dyn.base_url)}</span> (chưa gửi request nào)</div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Test ID</th><th>Mức</th><th>Hành động</th><th>~Req</th><th>Lý do</th></tr></thead>
              <tbody>
                ${(dyn.tests || []).map((t) => `
                  <tr>
                    <td class="mono small">${esc(t.test_id)}</td>
                    <td class="small">${esc(t.level)}${t.state_changing ? " (State)" : ""}</td>
                    <td class="small ${t.action === "RUN" ? "st-PASS" : "st-SKIP"}">${esc(t.action)}</td>
                    <td class="mono small">${esc(t.est_requests)}</td>
                    <td class="small muted">${esc(t.reason || "")}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        ` : `<div class="card small muted">Mục tiêu này không cấu hình URL dịch vụ — sẽ chạy kiểm toán mã nguồn, bí mật và phụ thuộc.</div>`}
      `;
    } catch (err) {
      if (body) body.innerHTML = `<div class="st-FAIL small">${esc(err.message)}</div>`;
    }
  }

  /* ---- Slide-Over Evidence JSON Drawer ---- */
  async function openEvidenceDrawer(runId, seq) {
    openModal("evidence-drawer");
    const title = $("#evidence-drawer-title");
    const body = $("#evidence-drawer-body");
    const fullLink = $("#evidence-drawer-full-link");
    const cleanSeq = tailId(seq);
    if (title) title.textContent = `${runId}:${cleanSeq}`;
    if (fullLink) fullLink.href = `/runs/${encodeURIComponent(runId)}/evidence/${encodeURIComponent(cleanSeq)}`;
    if (body) body.innerHTML = `<div class="muted small">Đang tải bằng chứng ${esc(cleanSeq)}...</div>`;
    try {
      const r = await fetch(`/api/runs/${encodeURIComponent(runId)}/evidence/${encodeURIComponent(cleanSeq)}/json`);
      const d = await r.json();
      if (!r.ok) throw new Error(d.detail || "Không tìm thấy bản ghi bằng chứng");
      const rec = d.record || {};
      const prettyResult = JSON.stringify(d.result, null, 2);
      body.innerHTML = `
        <div class="meter-grid">
          <div class="meter-stat"><div class="meter-stat-k">Tool</div><div class="meter-stat-v">${esc(rec.tool || rec.kind || "-")}</div></div>
          <div class="meter-stat"><div class="meter-stat-k">Thời điểm</div><div class="meter-stat-v small">${esc((rec.ts || "").replace("T", " ").slice(0, 19))}</div></div>
        </div>
        <div class="card small">
          <div><b>Tóm tắt:</b> ${esc(rec.summary || "-")}</div>
          <div class="muted mono" style="margin-top:6px;word-break:break-all">SHA-256: ${esc(rec.result_sha256 || "-")}</div>
          <div class="muted mono" style="margin-top:3px;word-break:break-all">Chain: ${esc((rec.prev_hash || "").slice(0, 16))}… → ${esc((rec.hash || "").slice(0, 16))}…</div>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between">
          <span class="conn-group-title" style="margin:0">Tham số &amp; kết quả thô</span>
          <button type="button" class="btn btn-sm" id="copy-evidence-json-btn">Sao chép JSON</button>
        </div>
        <pre style="max-height:52vh;overflow:auto">${esc(prettyResult)}</pre>
      `;
      const copyBtn = $("#copy-evidence-json-btn", body);
      if (copyBtn) {
        copyBtn.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(prettyResult);
            toast("Đã sao chép JSON bằng chứng", "ok");
          } catch (_) {
            toast("Trình duyệt chặn clipboard", "err");
          }
        });
      }
    } catch (err) {
      if (body) body.innerHTML = `<div class="st-FAIL small">${esc(err.message)}</div>`;
    }
  }

  /* ---- Capsule Prompt Composer (Workspace + Model + Effort + Stop) ---- */
  const SLASH_PROMPTS = {
    "/full-audit": {
      mode: "agent",
      context_profile: "balanced",
      task: "Thực hiện kiểm toán bảo mật mật mã toàn diện: quét tĩnh mã nguồn, quét bí mật, kiểm tra SBOM, chạy kiểm thử động (nonce/RNG/JWT/TLS), đối chiếu yêu cầu SR/CR và nộp báo cáo kết luận kèm khuyến nghị khắc phục.",
    },
    "/static-secrets": {
      mode: "agent",
      context_profile: "aggressive",
      no_dynamic: true,
      task: "Chạy quét tĩnh mã nguồn (run_static_scan) và quét bí mật (scan_secrets), ưu tiên các lỗi khóa/nonce/PRNG yếu và bí mật rò rỉ, sau đó nộp báo cáo ngắn gọn (không chạy test động).",
    },
    "/nonce-rng": {
      mode: "agent",
      context_profile: "balanced",
      task: "Tập trung phân tích sinh số ngẫu nhiên (PRNG/CSPRNG) và tái sử dụng nonce AEAD: kiểm tra mã nguồn, chạy kiểm thử động lấy mẫu nonce, xác minh CWE-323/CWE-337/CWE-338 và nộp báo cáo.",
    },
    "/jwt-tls": {
      mode: "agent",
      context_profile: "balanced",
      task: "Kiểm tra cấu hình JWT (xác minh chữ ký, thuật toán, hạn dùng) và cấu hình TLS/cipher trên dịch vụ mục tiêu, tổng hợp rủi ro thực tế và nộp báo cáo.",
    },
    "/threat-hunt": {
      mode: "agent",
      context_profile: "aggressive",
      task: "Thực hiện threat hunting trên telemetry/log và đối chiếu phát hiện tĩnh/động để tìm dấu hiệu lạm dụng khóa, lặp nonce hoặc xác thực bất thường.",
    },
    "/compact": {
      force_compact: true,
      context_profile: "aggressive",
      task: "Tối ưu ngữ cảnh phiên trước, rà soát các bước kiểm tra còn thiếu hoặc lỗ hổng ưu tiên cao, bổ sung bằng chứng nếu cần và cập nhật báo cáo cuối cùng.",
    },
  };

  function initComposer() {
    const form = $("#studio-composer-form");
    if (!form) return;

    const textarea = $("#composer-textarea");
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

    const autoGrow = () => {
      if (!textarea) return;
      textarea.style.height = "auto";
      textarea.style.height = Math.min(textarea.scrollHeight || 48, 220) + "px";
    };
    if (textarea) {
      textarea.addEventListener("input", autoGrow);
      textarea.addEventListener("keydown", (e) => {
        if (e.isComposing || e.keyCode === 229) return;
        if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
          e.preventDefault();
          submitComposer(false);
        }
      });
    }

    $$(".target-tile").forEach((tile) => {
      const selectTile = () => {
        const tid = tile.dataset.targetId;
        if (targetSel && tid) targetSel.value = tid;
        $$(".target-tile").forEach((t) => t.classList.toggle("selected", t.dataset.targetId === tid));
      };
      tile.addEventListener("click", selectTile);
      tile.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          selectTile();
        }
      });
    });
    if (targetSel) {
      targetSel.addEventListener("change", () => {
        $$(".target-tile").forEach((t) => t.classList.toggle("selected", t.dataset.targetId === targetSel.value));
      });
    }

    const applyPreset = (cmd) => {
      const p = SLASH_PROMPTS[cmd];
      if (!p) return;
      if (textarea) {
        textarea.value = p.task;
        autoGrow();
        textarea.focus();
      }
      if (modeSel && p.mode) modeSel.value = p.mode;
      if (contextSel && p.context_profile) contextSel.value = p.context_profile;
      if (noDynCheck) noDynCheck.checked = Boolean(p.no_dynamic);
    };

    $$("[data-slash-cmd]").forEach((btn) => {
      btn.addEventListener("click", () => applyPreset(btn.dataset.slashCmd));
    });

    if (planBtn) {
      planBtn.addEventListener("click", () => {
        const tid = targetSel ? targetSel.value : form.dataset.targetId;
        openPlanPreview(tid);
      });
    }

    if (stopBtn && runId) {
      stopBtn.addEventListener("click", async () => {
        stopBtn.disabled = true;
        try {
          const r = await fetch(`/api/runs/${encodeURIComponent(runId)}/cancel`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: "{}",
          });
          const d = await r.json();
          if (!r.ok) throw new Error(d.detail || "Không thể dừng phiên");
          toast(d.cancelled ? "Đã gửi yêu cầu dừng phiên kiểm toán" : "Phiên đã kết thúc", "info");
        } catch (err) {
          toast(err.message, "err");
          stopBtn.disabled = false;
        }
      });
    }

    const showErr = (msg) => {
      if (!errBox) return;
      if (!msg) {
        errBox.classList.remove("show");
        errBox.textContent = "";
      } else {
        errBox.textContent = msg;
        errBox.classList.add("show");
      }
    };

    async function submitComposer(forceCompact = false) {
      showErr("");
      const rawTask = (textarea?.value || "").trim();
      let task = rawTask;
      if (SLASH_PROMPTS[rawTask]) {
        task = SLASH_PROMPTS[rawTask].task;
        if (SLASH_PROMPTS[rawTask].force_compact) forceCompact = true;
      }

      const sel = StudioState.selection;
      const selectedTarget = targetSel ? targetSel.value : form.dataset.targetId;
      const switchedWorkspace = Boolean(runId && selectedTarget && form.dataset.targetId && selectedTarget !== form.dataset.targetId);
      const effortVal =
        effortSel && !effortSel.disabled && effortSel.value
          ? effortSel.value
          : sel.effort || "high";
      const mode = modeSel ? modeSel.value : "agent";
      const policy = policySel ? policySel.value : "auto";
      const context_profile = contextSel ? contextSel.value : forceCompact ? "aggressive" : "balanced";
      const no_dynamic = Boolean(noDynCheck && noDynCheck.checked);

      if (submitBtn) submitBtn.disabled = true;
      if (compactBtn) compactBtn.disabled = true;

      try {
        let endpoint = "/api/runs/start";
        let payload = {
          target: selectedTarget,
          mode,
          connection: sel.connection,
          model: sel.model,
          effort: effortVal,
          policy,
          task,
          no_dynamic,
          context_profile,
        };

        if (runId && !switchedWorkspace) {
          endpoint = `/api/runs/${encodeURIComponent(runId)}/continue`;
          payload = {
            mode: mode === "pipeline" ? "agent" : mode,
            connection: sel.connection,
            model: sel.model,
            effort: effortVal,
            policy,
            task,
            no_dynamic,
            context_profile,
            force_compact: forceCompact,
            in_place_resume: Boolean(forceCompact && form.dataset.hasCheckpoint === "1" && sel.transport !== "cli_account"),
          };
        }

        const r = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const d = await r.json();
        if (!r.ok) throw new Error(d.detail || d.error || `HTTP ${r.status}`);
        if (d.url) {
          window.location.href = d.url;
        }
      } catch (err) {
        showErr(err.message);
        toast(err.message, "err");
        if (submitBtn) submitBtn.disabled = false;
        if (compactBtn) compactBtn.disabled = false;
      }
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      submitComposer(false);
    });
    if (compactBtn) {
      compactBtn.addEventListener("click", () => submitComposer(true));
    }
  }

  /* ---- Run Studio (/runs/{id}) Trajectory, DisclosureRows, Stepper & Findings Inspector ---- */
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
        b.classList.toggle("active", b.dataset.tab === targetTab);
        b.setAttribute("aria-selected", String(b.dataset.tab === targetTab));
      });
      $$(".tab-panel", root).forEach((p) => {
        p.classList.toggle("active", p.dataset.panel === targetTab);
      });
    };

    const toggleInspector = () => {
      if (!splitEl) return;
      splitEl.classList.toggle("inspector-hidden");
      const hidden = splitEl.classList.contains("inspector-hidden");
      if (toggleInspBtn) toggleInspBtn.setAttribute("aria-pressed", String(!hidden));
    };
    if (toggleInspBtn) toggleInspBtn.addEventListener("click", toggleInspector);
    const dockCtxBtn = $("#dock-ctx-btn");
    if (dockCtxBtn) {
      dockCtxBtn.addEventListener("click", () => {
        if (splitEl && splitEl.classList.contains("inspector-hidden")) toggleInspector();
        switchTab("evidence");
      });
    }
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "i") {
        e.preventDefault();
        toggleInspector();
      }
    });

    $$(".tab-btn", root).forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    /* ---- Scoped Multi-Facet Findings Filtering (NEVER affects Dynamic/SR-CR/Context tabs) ---- */
    let activeSev = "all";
    const applyFindingsFilters = () => {
      if (!findingsPanel) return;
      const q = ($("#findings-search-input", findingsPanel)?.value || "").trim().toLowerCase();
      const orig = $("#findings-origin-filter", findingsPanel)?.value || "all";
      const ground = $("#findings-grounding-filter", findingsPanel)?.value || "all";
      $$(".finding-card", findingsPanel).forEach((card) => {
        const sevMatch = activeSev === "all" || card.dataset.sev === activeSev;
        const origMatch = orig === "all" || card.dataset.origin === orig;
        const groundMatch = ground === "all" || card.dataset.grounding === ground;
        const textHay = (card.dataset.search || card.textContent || "").toLowerCase();
        const textMatch = !q || textHay.includes(q);
        card.style.display = sevMatch && origMatch && groundMatch && textMatch ? "" : "none";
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

    // In-stream Summary Card toggle + jump-to-inspector
    const bindSummaryInteractions = () => {
      const toggleAllBtn = $("#toggle-summary-all-btn", root);
      if (toggleAllBtn) {
        toggleAllBtn.onclick = () => {
          const exp = toggleAllBtn.dataset.expanded === "1";
          toggleAllBtn.dataset.expanded = exp ? "0" : "1";
          const rows = $$(".summary-finding-row", $("#findings-summary-list", root));
          rows.forEach((row, idx) => {
            row.classList.toggle("summary-hidden", !exp ? false : idx >= COLLAPSED_SUMMARY_ROWS);
          });
          toggleAllBtn.textContent = exp ? `Show all (${rows.length})` : "Show less";
        };
      }
      $$("[data-jump-finding]", root).forEach((row) => {
        row.onclick = () => {
          if (splitEl && splitEl.classList.contains("inspector-hidden")) toggleInspector();
          switchTab("findings");
          const fid = row.dataset.jumpFinding;
          const card = $(`#finding-card-${cssEscape(fid)}`, findingsPanel);
          if (card) {
            $$(".finding-card.highlighted", findingsPanel).forEach((c) => c.classList.remove("highlighted"));
            card.classList.add("highlighted");
            if (typeof card.scrollIntoView === "function") {
              card.scrollIntoView({ block: "nearest", behavior: "smooth" });
            }
          }
        };
      });
    };
    bindSummaryInteractions();

    // Evidence Drawer Delegated Clicks (with stopPropagation from DisclosureRows)
    root.addEventListener("click", (e) => {
      const btn = e.target && e.target.closest ? e.target.closest("[data-evidence-seq]") : null;
      if (btn) {
        e.preventDefault();
        e.stopPropagation();
        openEvidenceDrawer(runId, btn.dataset.evidenceSeq);
      }
    });

    if (verifyBtn) {
      verifyBtn.addEventListener("click", async () => {
        verifyBtn.disabled = true;
        try {
          const r = await fetch(`/runs/${encodeURIComponent(runId)}/verify`);
          const d = await r.json();
          const labelEl = $("#verify-chain-label", verifyBtn);
          verifyBtn.classList.toggle("btn-ok", Boolean(d.ok));
          verifyBtn.classList.toggle("btn-danger", !d.ok);
          if (labelEl) labelEl.textContent = d.ok ? `SHA-256 OK (${d.records})` : "Hash lỗi";
          toast(d.ok ? `Hash-chain hợp lệ (${d.records} bản ghi)` : `Hash-chain lỗi: ${(d.errors || []).join("; ")}`, d.ok ? "ok" : "err");
        } catch (_) {
          toast("Không kiểm tra được hash-chain", "err");
        } finally {
          verifyBtn.disabled = false;
        }
      });
    }

    /* ---- Live Elapsed Timer (RunningStatus) ---- */
    let elapsedTimerId = null;
    const stopRunningFooter = (finalText = "") => {
      if (elapsedTimerId) {
        clearInterval(elapsedTimerId);
        elapsedTimerId = null;
      }
      if (runningEl) runningEl.hidden = true;
      if (stopBtn) stopBtn.hidden = true;
      if (runningTxt && finalText) runningTxt.textContent = finalText;
    };
    if (initialStatus === "running" && runningEl) {
      runningEl.hidden = false;
      const startMs = Date.parse(runningEl.dataset.startTs || "") || Date.now();
      const tick = () => {
        const secs = Math.max(0, Math.floor((Date.now() - startMs) / 1000));
        if (runningTxt) runningTxt.textContent = `Đang kiểm toán · ${secs}s`;
      };
      tick();
      elapsedTimerId = setInterval(tick, 1000);
    }

    /* ---- Scan Phase Stepper Updater ---- */
    const updatePhaseStepper = (stepsMap) => {
      const stepper = $("#scan-phase-stepper", root);
      if (!stepper || !stepsMap) return;
      $$("[data-step-key]", stepper).forEach((pill) => {
        const key = pill.dataset.stepKey;
        const st = stepsMap[key] || "pending";
        pill.setAttribute("data-phase-state", st);
        const dot = $(".dot", pill);
        if (dot) {
          dot.className =
            st === "PASS"
              ? "dot on"
              : st === "running"
                ? "dot pulse"
                : st === "ERROR" || st === "FAIL"
                  ? "dot danger"
                  : st === "PARTIAL" || st === "CANCELLED"
                    ? "dot warn"
                    : "dot off";
        }
      });
    };

    /* ---- Live Findings & Inspector Updater ---- */
    const renderFindingsSummary = (findings) => {
      const card = $("#findings-summary-card", root);
      const listEl = $("#findings-summary-list", root);
      const countEl = $("#summary-findings-count", root);
      if (!card || !listEl) return;
      if (!findings || !findings.length) {
        card.hidden = true;
        return;
      }
      card.hidden = false;
      if (countEl) countEl.textContent = String(findings.length);
      const expanded = $("#toggle-summary-all-btn", card)?.dataset.expanded === "1";
      listEl.innerHTML = findings.map((f, idx) => {
        const fid = tailId(f.finding_id);
        const loc = f.location ? `${String(f.location.file || "").split("/").pop()}${f.location.line ? ":" + f.location.line : ""}` : "";
        return `
          <button type="button" class="summary-finding-row ${!expanded && idx >= COLLAPSED_SUMMARY_ROWS ? "summary-hidden" : ""}" data-jump-finding="${esc(fid)}" title="${esc(f.title)}">
            <span class="summary-finding-main">
              <span class="badge sev-${esc(f.severity)}">${esc(capWord(f.severity))}</span>
              <span class="summary-finding-title">${esc(f.title)}</span>
            </span>
            <span class="summary-finding-meta mono">
              ${f.cwe ? `<span>${esc(f.cwe.id)}</span>` : ""}
              ${loc ? `<span>${esc(loc)}</span>` : ""}
            </span>
          </button>`;
      }).join("");
      const headActions = card.querySelector(".findings-summary-head > div");
      if (headActions) {
        if (findings.length > COLLAPSED_SUMMARY_ROWS) {
          headActions.innerHTML = `<button type="button" class="btn btn-sm btn-ghost" id="toggle-summary-all-btn" data-expanded="${expanded ? "1" : "0"}">${expanded ? "Show less" : `Show all (${findings.length})`}</button>`;
        } else {
          headActions.innerHTML = "";
        }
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
      if (!findings || !findings.length) {
        listEl.innerHTML = `<div class="card small muted">Chưa ghi nhận phát hiện nào cho phiên này.</div>`;
        return;
      }
      listEl.innerHTML = findings.map((f) => {
        const fid = tailId(f.finding_id);
        const detStr = (f.detectors || []).join(",").toLowerCase();
        const origin = f.extra && f.extra.confirmed_by && f.extra.confirmed_by.length ? "hybrid" : detStr.includes("agent") && !f.location ? "llm" : "deterministic";
        const grounding = f.evidence_ids && f.evidence_ids.length ? "supported" : "unverified";
        const loc = f.location ? `${String(f.location.file || "").split("/").pop()}${f.location.line ? ":" + f.location.line : ""}` : "";
        const remDetail = f.remediation_detail || null;
        const remTitle = remDetail ? remDetail.title : f.remediation ? f.remediation.title : "";
        const remId = f.remediation ? f.remediation.remediation_id : remDetail ? remDetail.id : "";
        return `
          <article class="finding-card" id="finding-card-${esc(fid)}" data-sev="${esc(f.severity)}" data-origin="${origin}" data-grounding="${grounding}" data-search="${esc(`${f.finding_id} ${f.title} ${f.weakness} ${f.cwe ? f.cwe.id : ""} ${loc}`)}">
            <div class="finding-card-top">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                <span class="mono small muted">${esc(fid)}</span>
                <span class="badge sev-${esc(f.severity)}">${esc(capWord(f.severity))}</span>
                ${f.cwe ? `<span class="pill mono">${esc(f.cwe.id)}</span>` : ""}
                <span class="small muted">${esc(f.confidence)}</span>
              </div>
              <span class="small subtle">${esc(f.context || "production")}</span>
            </div>
            <div class="finding-title">${esc(f.title)}</div>
            ${loc ? `<div class="mono small muted">${esc(loc)}</div>` : ""}
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              ${(f.evidence_ids || []).map((e) => `<button type="button" class="pill mono" data-evidence-seq="${esc(tailId(e))}" style="cursor:pointer">${esc(tailId(e))}</button>`).join("")}
            </div>
            <details class="finding-details">
              <summary>Chi tiết &amp; khắc phục</summary>
              <div style="margin-top:6px">${esc(f.description)}</div>
              ${f.cwe && f.cwe.rationale ? `<div class="muted" style="margin-top:4px">${esc(f.cwe.rationale)}</div>` : ""}
              ${((f.extra && f.extra.confirmed_by) || []).map((c) => `<div class="st-PASS" style="margin-top:4px">Xác nhận động (${esc(c.test_id)}): ${esc(c.summary)}</div>`).join("")}
              ${f.location && f.location.snippet ? `<pre>${esc(f.location.snippet)}</pre>` : ""}
              ${(remDetail || f.remediation) ? `
                <div class="remediation-box">
                  <div class="small"><b>Khắc phục (${esc(remId || "-")}):</b> ${esc(remTitle)}</div>
                  ${remDetail && remDetail.fix ? `<pre style="margin:4px 0">${esc(remDetail.fix)}</pre>` : ""}
                  ${remDetail && remDetail.retest && remDetail.retest.length ? `<div class="small muted">Kiểm chứng lại: <span class="mono">${esc(remDetail.retest.join(", "))}</span></div>` : ""}
                </div>` : ""}
            </details>
          </article>`;
      }).join("");
      applyFindingsFilters();
    };

    const renderDynamicAndCoverage = (dyn, cov, evidence) => {
      const dynPanel = $("#dynamic-panel", root);
      const dynCount = $("#tab-count-dynamic", root);
      if (dynCount) dynCount.textContent = String((dyn || []).length);
      if (dynPanel && Array.isArray(dyn)) {
        dynPanel.innerHTML = dyn.length
          ? dyn.map((t) => `
              <div class="finding-card">
                <div class="finding-card-top">
                  <span class="mono small"><b>${esc(t.test_id)}</b></span>
                  <span class="pill ${t.status === "PASS" ? "pill-ok" : t.status === "FAIL" ? "pill-danger" : "pill-warn"}">${esc(capWord(String(t.status || "").toLowerCase()))}</span>
                </div>
                <div class="small muted">${esc(t.summary)}</div>
                <div style="display:flex;align-items:center;justify-content:space-between">
                  <span class="mono small muted">${esc(t.duration_s)}s</span>
                  ${t.evidence_id ? `<button type="button" class="pill mono" data-evidence-seq="${esc(tailId(t.evidence_id))}" style="cursor:pointer">${esc(tailId(t.evidence_id))}</button>` : ""}
                </div>
              </div>`).join("")
          : `<div class="card small muted">Chưa có kết quả kiểm thử động trong phiên này.</div>`;
      }

      const covPanel = $("#coverage-panel", root);
      const covCount = $("#tab-count-coverage", root);
      const covKeys = Object.keys(cov || {});
      if (covCount) covCount.textContent = String(covKeys.length);
      if (covPanel && cov) {
        covPanel.innerHTML = covKeys.length
          ? covKeys.map((rid) => {
              const v = cov[rid];
              return `
                <div class="finding-card">
                  <div class="finding-card-top">
                    <b>${esc(rid)}</b>
                    <span class="pill ${v.status === "PASS" ? "pill-ok" : v.status === "FAIL" ? "pill-danger" : "pill-warn"}">${esc(capWord(String(v.status || "").toLowerCase()))}</span>
                  </div>
                  <div class="small muted">${esc(v.text)}</div>
                  <div class="small mono">
                    ${(v.checks || []).map((c) => `<span class="st-${esc(c.status)}">${esc(c.check)}=${esc(c.status)}</span>`).join(" · ")}
                  </div>
                </div>`;
            }).join("")
          : `<div class="card small muted">Chưa có ma trận yêu cầu cho phiên này.</div>`;
      }

      const evList = $("#evidence-ledger-list", root);
      const evCount = $("#tab-count-evidence", root);
      const ledgerCount = $("#ledger-count", root);
      if (evCount) evCount.textContent = String((evidence || []).length);
      if (ledgerCount) ledgerCount.textContent = String((evidence || []).length);
      if (evList && Array.isArray(evidence)) {
        evList.innerHTML = evidence.length
          ? evidence.map((e) => `
              <div class="finding-card">
                <div class="finding-card-top">
                  <button type="button" class="pill mono" data-evidence-seq="${esc(tailId(e.evidence_id))}" style="cursor:pointer">${esc(tailId(e.evidence_id))}</button>
                  <span class="mono small muted">${esc(String(e.hash || "").slice(0, 12))}…</span>
                </div>
                <div class="mono small"><b>${esc(e.tool || e.kind)}</b></div>
                <div class="small muted">${esc(e.summary)}</div>
              </div>`).join("")
          : `<div class="card small muted">Chưa có bản ghi bằng chứng.</div>`;
      }
    };

    /* ---- DisclosureRow / ReasoningRow / ToolRow / IN-OUT Builders ---- */
    let currentTextEl = null;
    let currentThinkingRow = null;
    let currentProcessGroup = null;
    let activeProcessCount = 0;
    const pendingTools = [];
    let lastTitleUpdateAt = 0;

    function ensureProcessGroup() {
      if (!currentProcessGroup && feed) {
        const grp = document.createElement("details");
        grp.className = "turn-process-group";
        grp.open = true;
        grp.innerHTML = `<summary><span class="dot pulse"></span><span class="grp-title">Đang thực thi kiểm toán</span></summary>`;
        feed.appendChild(grp);
        currentProcessGroup = grp;
        activeProcessCount = 0;
      }
      return currentProcessGroup || feed;
    }

    function foldProcessGroup(hasError = false) {
      if (!currentProcessGroup) return;
      const summary = $(".grp-title", currentProcessGroup);
      const dot = $(".dot", currentProcessGroup);
      if (hasError) {
        currentProcessGroup.open = true; // alwaysOpen on failure / cancellation
        if (dot) dot.className = "dot danger";
        if (summary) summary.textContent = `Dừng / có lỗi (${activeProcessCount} bước)`;
      } else {
        currentProcessGroup.open = false;
        if (dot) dot.className = "dot on";
        if (summary) summary.textContent = `Hoàn tất quy trình (${activeProcessCount} bước)`;
      }
      currentProcessGroup = null;
      activeProcessCount = 0;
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
    }

    function appendThinking(chunk) {
      currentTextEl = null;
      const container = ensureProcessGroup();
      if (!currentThinkingRow) {
        const det = document.createElement("details");
        det.className = "disclosure-row reasoning-row";
        det.innerHTML = `
          <summary class="disclosure-summary">
            <span class="disclosure-leading">
              <svg class="ico-glyph" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v4l2.5 2.5"/></svg>
              <svg class="ico-chevron" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>
            </span>
            <span class="disclosure-title">Suy luận</span>
            <span class="disclosure-sep"></span>
            <span class="disclosure-meta reasoning-preview">Thinking...</span>
          </summary>
          <div class="thinking-body"></div>`;
        container.appendChild(det);
        activeProcessCount += 1;
        currentThinkingRow = { det, body: $(".thinking-body", det), preview: $(".reasoning-preview", det), raw: "" };
      }
      currentThinkingRow.raw += chunk;
      if (currentThinkingRow.body) currentThinkingRow.body.textContent = currentThinkingRow.raw;
      if (currentThinkingRow.preview) {
        const now = performance.now();
        if (now - lastTitleUpdateAt >= PROCESS_TITLE_MINIMUM_MS || chunk.includes("\n")) {
          currentThinkingRow.preview.textContent = latestParagraphFirstLine(currentThinkingRow.raw);
          lastTitleUpdateAt = now;
        }
      }
    }

    function appendAssistantText(chunk, modelLabel = "") {
      currentThinkingRow = null;
      if (!currentTextEl) {
        const card = document.createElement("div");
        card.className = "msg-assistant";
        card.innerHTML = `
          <div class="msg-assistant-head">
            <span>CryptoAssure Agent ${modelLabel ? `· ${esc(modelLabel)}` : ""}</span>
          </div>
          <div class="msg-assistant-body"></div>`;
        appendEl(card);
        currentTextEl = $(".msg-assistant-body", card);
      }
      currentTextEl.textContent += chunk;
    }

    function addToolRow({ name, args = null, status = "running", seconds = null, evidence_id = null, error = null, summary = "" }) {
      currentTextEl = null;
      currentThinkingRow = null;
      const container = ensureProcessGroup();
      activeProcessCount += 1;

      const det = document.createElement("details");
      det.className = `disclosure-row tool-row${status === "error" ? " is-error" : ""}`;
      if (status === "error") det.open = true;

      const buildInner = (st, sec, eid, err, sumText) => {
        const glyph =
          st === "running"
            ? `<span class="spinner" aria-hidden="true"></span>`
            : `<span class="dot ${st === "ok" ? "on" : "danger"}"></span>`;
        const eSeq = eid ? tailId(eid) : "";
        const inJson = args && Object.keys(args).length ? JSON.stringify(args, null, 2) : "";
        const outText = err ? `ERROR: ${err}` : sumText || (eSeq ? `Đã lưu bằng chứng ${eSeq}` : "Hoàn tất");
        return `
          <summary class="disclosure-summary">
            <span class="disclosure-leading">
              <span class="ico-glyph">${glyph}</span>
              <svg class="ico-chevron" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>
            </span>
            <span class="disclosure-title mono">${esc(name)}</span>
            <span class="disclosure-sep"></span>
            <span class="disclosure-meta">${esc(err || sumText || (st === "running" ? "Đang chạy..." : "Xong"))}</span>
            <span class="disclosure-suffix">
              ${sec !== null && sec !== undefined ? `<span class="mono">${esc(sec)}s</span>` : ""}
              ${eSeq ? `<button type="button" class="pill mono" data-evidence-seq="${esc(eSeq)}" style="cursor:pointer">${esc(eSeq)}</button>` : ""}
            </span>
          </summary>
          <div class="disclosure-body">
            ${inJson ? `<div class="io-card"><span class="io-gutter">IN</span><div class="io-scroll"><pre>${esc(inJson)}</pre></div></div>` : ""}
            <div class="io-card ${err ? "is-error" : ""}"><span class="io-gutter">OUT</span><div class="io-scroll"><pre>${esc(outText)}</pre></div></div>
          </div>`;
      };

      det.innerHTML = buildInner(status, seconds, evidence_id, error, summary);
      det._update = (next) => {
        if (next.status === "error") {
          det.classList.add("is-error");
          det.open = true;
        }
        const apply = () => {
          det.innerHTML = buildInner(next.status, next.seconds, next.evidence_id, next.error, next.summary || summary);
          lastTitleUpdateAt = performance.now();
        };
        const elapsed = performance.now() - lastTitleUpdateAt;
        if (elapsed >= PROCESS_TITLE_MINIMUM_MS) apply();
        else setTimeout(apply, Math.max(0, PROCESS_TITLE_MINIMUM_MS - elapsed));
      };

      container.appendChild(det);
      if (status === "running") pendingTools.push({ name, row: det });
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

      const topMeter = $("#topbar-context-pill");
      if (topMeter) {
        topMeter.textContent = `Ctx ${fmtNum(totalIn + outTok)} · Cache ${cacheRatio !== null ? cacheRatio + "%" : "-"}`;
      }
      const arc = $("#composer-ctx-arc");
      if (arc && typeof arc.setAttribute === "function") {
        const offset = (37.7 * (1 - pct / 100)).toFixed(2);
        arc.setAttribute("stroke-dashoffset", offset);
      }
      const dockPct = $("#dock-ctx-pct");
      if (dockPct) dockPct.textContent = `Context: ${pct}% (${fmtNum(totalIn + outTok)})`;
      const dockCache = $("#dock-cache-pill");
      if (dockCache) dockCache.textContent = `Cache: ${cacheRatio !== null ? cacheRatio + "%" : "-"}`;
      const dockCost = $("#dock-cost-pill");
      if (dockCost && usage.cost_usd !== undefined) dockCost.textContent = `Cost: $${Number(usage.cost_usd).toFixed(4)}`;

      const fill = $("#inspector-ctx-fill");
      if (fill && fill.style) {
        fill.style.width = `${pct}%`;
        fill.className = `meter-fill ${pct > 80 ? "danger" : pct > 60 ? "warn" : ""}`;
      }
      const setTxt = (id, val) => { const el = $(`#${cssEscape(id)}`); if (el) el.textContent = val; };
      setTxt("stat-ctx-pct", `${pct}% (${fmtNum(totalIn + outTok)} / ${fmtNum(ctxWin)})`);
      setTxt("stat-cache-hit", cacheRatio !== null ? `${cacheRatio}%` : "-");
      setTxt("stat-out-tok", fmtNum(outTok));
      setTxt("stat-cost-usd", usage.cost_usd !== undefined ? `$${Number(usage.cost_usd).toFixed(4)}` : "-");
      if (harnessMetrics) {
        setTxt("stat-pruned", `${harnessMetrics.pruned_blocks || 0} blk / ${fmtNum(harnessMetrics.pruned_chars || 0)} ch`);
        setTxt("stat-compactions", String(harnessMetrics.compactions || 0));
        setTxt("stat-tool-calls", String(harnessMetrics.tool_calls || 0));
      }
    }

    let refreshTimer = null;
    let lastRefreshAt = 0;
    const scheduleIncrementalRefresh = () => {
      const now = Date.now();
      if (now - lastRefreshAt >= 400) {
        lastRefreshAt = now;
        hydrateRunState({ incremental: true });
      } else if (!refreshTimer) {
        refreshTimer = setTimeout(() => {
          refreshTimer = null;
          lastRefreshAt = Date.now();
          hydrateRunState({ incremental: true });
        }, 420);
      }
    };

    function renderEvent(ev) {
      const st = ev.stage || "";
      if (st === "user_prompt") {
        addUserPrompt(ev.message || "");
      } else if (st === "thinking") {
        appendThinking(ev.message || "");
      } else if (st === "text") {
        appendAssistantText(ev.message || "");
      } else if (st === "tool_call") {
        addToolRow({ name: ev.name || ev.message, args: ev.args || {}, status: "running" });
      } else if (st === "tool") {
        addToolRow({ name: ev.tool || ev.message, status: "running" });
      } else if (st === "tool_done") {
        const idx = pendingTools.findIndex((p) => p.name === ev.name);
        if (idx >= 0) {
          const item = pendingTools.splice(idx, 1)[0];
          item.row._update({
            status: ev.ok ? "ok" : "error",
            seconds: ev.seconds,
            evidence_id: ev.evidence_id,
            error: ev.ok ? null : ev.error || "failed",
          });
        } else {
          addToolRow({
            name: ev.name || ev.message,
            status: ev.ok ? "ok" : "error",
            seconds: ev.seconds,
            evidence_id: ev.evidence_id,
            error: ev.ok ? null : ev.error,
          });
        }
        scheduleIncrementalRefresh();
      } else if (st === "finding") {
        addHarnessChip(`Phát hiện mới: ${ev.message || ev.weakness || "finding"}`);
        scheduleIncrementalRefresh();
      } else if (st === "step") {
        addToolRow({
          name: ev.step || "step",
          status: ev.status === "ERROR" || ev.status === "FAIL" ? "error" : ev.status === "running" ? "running" : "ok",
          summary: ev.message || "",
        });
        scheduleIncrementalRefresh();
      } else if (st === "dynamic") {
        addToolRow({
          name: ev.test_id || "dynamic",
          status: ev.status === "FAIL" || ev.status === "ERROR" ? "error" : "ok",
          evidence_id: ev.evidence_id,
          summary: ev.message || "",
        });
        scheduleIncrementalRefresh();
      } else if (st === "usage" && ev.usage) {
        updateTelemetryUI(ev.usage);
      } else if (st === "harness" || st === "fallback" || st === "turn") {
        addHarnessChip(ev.message || st);
      } else if (st === "cancelled") {
        addHarnessChip(ev.message || "Phiên đã dừng theo yêu cầu");
        foldProcessGroup(true);
        stopRunningFooter("Đã dừng");
      } else if (st === "error") {
        addHarnessChip(`Lỗi: ${ev.message}`);
        foldProcessGroup(true);
        stopRunningFooter("Lỗi");
      } else if (st && st !== "done" && ev.message) {
        addToolRow({ name: st, status: ev.status === "FAIL" ? "error" : "ok", summary: ev.message });
      }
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
          const optsMeta = manifest.options || {};
          const task = (optsMeta.llm || {}).task;
          if (task) addUserPrompt(task);

          const msgs = (d.transcript || {}).messages || [];
          if (msgs.length) {
            msgs.forEach((m) => {
              if (m.role === "assistant" && Array.isArray(m.content)) {
                m.content.forEach((b) => {
                  if (b.type === "thinking" && b.thinking) appendThinking(b.thinking);
                  else if (b.type === "text" && b.text) appendAssistantText(b.text, (agent.llm || {}).model || "");
                  else if (b.type === "tool_use") {
                    addToolRow({ name: b.name, args: b.input || {}, status: "ok" });
                  }
                });
              }
            });
          } else {
            const evByTool = {};
            (d.evidence || []).forEach((e) => {
              if (e.tool) {
                evByTool[e.tool] = evByTool[e.tool] || [];
                evByTool[e.tool].push(e);
              }
            });
            const progress = d.progress || [];
            if (progress.length) {
              progress.forEach((ev) => {
                if (ev.stage === "tool" && ev.tool) {
                  const matched = (evByTool[ev.tool] || []).shift();
                  addToolRow({
                    name: ev.tool,
                    status: "ok",
                    evidence_id: matched ? matched.evidence_id : null,
                    summary: matched ? matched.summary : ev.message,
                  });
                } else if (ev.stage !== "user_prompt" && ev.stage !== "done") {
                  renderEvent(ev);
                }
              });
            } else {
              (d.evidence || []).forEach((e) => {
                addToolRow({
                  name: e.tool || e.kind || "step",
                  status: "ok",
                  evidence_id: e.evidence_id,
                  summary: e.summary,
                });
              });
            }
          }

          foldProcessGroup(manifest.status === "error" || manifest.status === "cancelled");

          const rep = agent.report;
          if (rep && rep.summary) {
            const card = document.createElement("div");
            card.className = "report-summary-card";
            const gateVerdict = (manifest.gate || {}).verdict;
            card.innerHTML = `
              <h3>
                <span>Tóm tắt đánh giá</span>
                ${rep.verdict_recommendation ? `<span class="gate-badge gate-${esc(rep.verdict_recommendation)}">Agent: ${esc(capWord(String(rep.verdict_recommendation).toLowerCase()))}</span>` : ""}
                ${gateVerdict ? `<span class="gate-badge gate-${esc(gateVerdict)}">Gate: ${esc(capWord(String(gateVerdict).toLowerCase()))}</span>` : ""}
              </h3>
              <div style="font-size:13.5px;line-height:1.65">${esc(rep.summary)}</div>
              ${(rep.key_risks || []).length ? `
                <div>
                  <div class="conn-group-title">Rủi ro trọng yếu</div>
                  <ul class="report-list">${rep.key_risks.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
                </div>` : ""}
              ${rep.coverage_notes ? `<div class="small muted"><b>Độ phủ:</b> ${esc(rep.coverage_notes)}</div>` : ""}
              ${(rep.next_steps || []).length ? `
                <div>
                  <div class="conn-group-title">Khuyến nghị bước tiếp theo</div>
                  <ul class="report-list">${rep.next_steps.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
                </div>` : ""}
            `;
            appendEl(card);
          }
        }
      } catch (_) {}
    }

    if (initialStatus === "running") {
      const es = new EventSource(`/runs/${encodeURIComponent(runId)}/events`);
      es.onmessage = (e) => {
        try {
          renderEvent(JSON.parse(e.data));
        } catch (_) {}
      };
      es.addEventListener("done", () => {
        es.close();
        stopRunningFooter("Hoàn tất");
        foldProcessGroup(false);
        hydrateRunState({ incremental: true });
        toast("Phiên kiểm toán đã hoàn tất — đã cập nhật kết quả", "ok");
        setTimeout(() => window.location.reload(), 650);
      });
      es.onerror = () => {};
    } else {
      hydrateRunState();
    }
  }

  /* ---- Local Machine Folder Sync Browser (#folder-modal) ---- */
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
      if (listEl) listEl.innerHTML = `<div class="small muted" style="padding:14px">Đang đọc thư mục trên máy...</div>`;
      try {
        const qs = dirPath ? `?path=${encodeURIComponent(dirPath)}` : "";
        const r = await fetch(`/api/fs/browse${qs}`);
        const d = await r.json();
        if (!r.ok) throw new Error(d.detail || "Không đọc được thư mục");
        currentDir = d.current || "";
        parentDir = d.parent || "";
        if (pathInput) pathInput.value = currentDir;
        if (upBtn) upBtn.disabled = !parentDir;
        if (hintEl) hintEl.textContent = `${currentDir}${d.git_branch ? ` (${d.git_branch})` : ""}`;
        if (rootsEl && Array.isArray(d.quick_roots)) {
          rootsEl.innerHTML = d.quick_roots
            .map((q) => `<button type="button" class="chip" data-root-path="${esc(q.path)}">${esc(q.label)}</button>`)
            .join("");
          $$("[data-root-path]", rootsEl).forEach((btn) => {
            btn.addEventListener("click", () => browse(btn.dataset.rootPath));
          });
        }
        if (listEl) {
          const entries = d.entries || [];
          if (!entries.length) {
            listEl.innerHTML = `<div class="small muted" style="padding:14px">Thư mục này không có thư mục con. Bạn có thể nhấn "Đồng bộ & mở phiên mới" để chọn trực tiếp thư mục hiện tại.</div>`;
          } else {
            listEl.innerHTML = entries
              .map((e) => `
                <button type="button" class="folder-row" data-dir-path="${esc(e.path)}">
                  <span class="folder-row-left">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true" style="flex:0 0 auto;color:var(--fg-muted)">
                      <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/>
                    </svg>
                    <span>${esc(e.name)}</span>
                  </span>
                  <span class="small muted mono">${e.is_git ? "Git" : ""}</span>
                </button>`)
              .join("");
            $$("[data-dir-path]", listEl).forEach((row) => {
              row.addEventListener("click", () => browse(row.dataset.dirPath));
            });
          }
        }
      } catch (err) {
        setErr(err.message);
        if (listEl) listEl.innerHTML = `<div class="small st-FAIL" style="padding:14px">${esc(err.message)}</div>`;
      }
    }

    $$("[data-open-folder-modal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        openModal("folder-modal");
        browse(currentDir || "");
      });
    });

    if (upBtn) upBtn.addEventListener("click", () => parentDir && browse(parentDir));
    if (goBtn) goBtn.addEventListener("click", () => pathInput && browse(pathInput.value.trim()));
    if (pathInput) {
      pathInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          browse(pathInput.value.trim());
        }
      });
    }

    if (attachBtn) {
      attachBtn.addEventListener("click", async () => {
        const chosen = (pathInput?.value || currentDir || "").trim();
        if (!chosen) {
          setErr("Vui lòng chọn một thư mục trên máy.");
          return;
        }
        setErr("");
        attachBtn.disabled = true;
        try {
          const r = await fetch("/api/workspaces/attach", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              path: chosen,
              name: (nameInput?.value || "").trim() || undefined,
              base_url: (urlInput?.value || "").trim() || undefined,
            }),
          });
          const d = await r.json();
          if (!r.ok) throw new Error(d.detail || "Không thể đồng bộ thư mục");
          toast(`Đã đồng bộ thư mục ${d.name}`, "ok");
          closeModal("folder-modal");
          window.location.href = `/?target=${encodeURIComponent(d.target_id)}`;
        } catch (err) {
          setErr(err.message);
          toast(err.message, "err");
        } finally {
          attachBtn.disabled = false;
        }
      });
    }

    $$("[data-sync-workspace]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tid = btn.dataset.syncWorkspace;
        btn.disabled = true;
        try {
          const r = await fetch("/api/workspaces/sync", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target_id: tid }),
          });
          const d = await r.json();
          if (!r.ok) throw new Error(d.detail || "Đồng bộ thất bại");
          const langs = Object.keys(d.languages || {}).join(", ") || "không đổi";
          toast(`Đã đồng bộ lại ${tid} (${langs})`, "ok");
        } catch (err) {
          toast(err.message, "err");
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  /* ---- Global Event Wiring ---- */
  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initSidebar();
    initActiveSelectionFromDOM();
    initModelModals();
    initScanForm();
    initFolderSync();
    initComposer();
    initRunStudio();

    $$("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
    });
    $$(".modal-backdrop, .drawer-backdrop").forEach((bg) => {
      bg.addEventListener("click", (e) => {
        if (e.target === bg) closeModal(bg.id);
      });
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeAllOverlays();
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        const trigger = $("[data-open-model-picker]");
        if (trigger && typeof trigger.click === "function") trigger.click();
      }
    });
  });

  window.T3Studio = {
    openEvidenceDrawer,
    openPlanPreview,
    toast,
    setImmediateSelection,
    state: StudioState,
  };
})();
