(() => {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const metaScheme = document.querySelector('meta[name="color-scheme"]');
  const btnTheme = $("#btn-theme");
  const themeLabel = $("#theme-label");
  const btnRun = $("#btn-run");
  const btnSeriesAdd = $("#btn-series-add");
  const btnSeriesFinish = $("#btn-series-finish");
  const btnSeriesClear = $("#btn-series-clear");
  const seriesChips = $("#series-chips");
  const seriesMatrixWrap = $("#series-matrix-wrap");
  const btnGotoZeroKey = $("#btn-goto-zerokey");
  const btnUpdateDb = $("#btn-update-db");
  const btnCopyAi = $("#btn-copy-ai");
  const chkOnline = $("#chk-online");
  const chkMask = $("#chk-mask");
  const inputLabel = $("#input-label");
  const inputProxy = $("#input-proxy");
  const inputPrice = $("#input-price");
  const inputCurrency = $("#input-currency");
  const banner = $("#status-banner");

  const termOutput = $("#term-output");
  const termLed = $("#term-led");
  const termState = $("#term-state");
  const btnTermStop = $("#btn-term-stop");
  const btnTermCopy = $("#btn-term-copy");
  const btnTermClear = $("#btn-term-clear");

  let activeAbortCtrl = null;

  // Sandbox elements
  const sandboxInput = $("#sandbox-input");
  const sandboxLabel = $("#sandbox-label");
  const sandboxScope = $("#sandbox-scope");
  const sandboxPrice = $("#sandbox-price");
  const sandboxCurrency = $("#sandbox-currency");
  const chkSandboxSpeed = $("#chk-sandbox-speed");
  const chkSandboxOnline = $("#chk-sandbox-online");
  const btnSandboxRun = $("#btn-sandbox-run");
  const btnSandboxParse = $("#btn-sandbox-parse");
  const btnTestScope = $("#btn-test-scope");
  const btnDownloadXray = $("#btn-download-xray");
  const sandboxMetaBar = $("#sandbox-meta-bar");
  const sandboxNodesWrap = $("#sandbox-nodes-wrap");
  const sandboxNodesList = $("#sandbox-nodes-list");
  const btnSelect10 = $("#btn-select-10");
  const btnSelectAll = $("#btn-select-all");
  const btnSelectNone = $("#btn-select-none");
  const btnBatchRun = $("#btn-batch-run");
  const batchMatrixWrap = $("#batch-matrix-wrap");

  // Arena elements
  const arenaSort = $("#arena-sort");
  const btnRefreshArena = $("#btn-refresh-arena");

  // Profile elements
  const profEngine = $("#prof-engine");
  const profPlatform = $("#prof-platform");
  const profCountry = $("#prof-country");
  const profName = $("#prof-name");
  const profProxy = $("#prof-proxy");
  const profUrl = $("#prof-url");
  const btnLaunchProfile = $("#btn-launch-profile");
  const btnRefreshProfiles = $("#btn-refresh-profiles");

  let lastPayload = null;
  let activeRole = "vpn_master";
  let parsedSubData = null;
  let sandboxLabelManual = false;
  let zeroKeySeries = [];
  let arenaData = { items: [], leaders: {} };
  let activeArenaPreset = "universal";

  const PRESET_CONFIG = {
    universal: {
      hint: "ИИ 35% · Чистота 30% · Кино 15% · РФ 10% · Гео 10%",
      weights: { ai: 0.35, purity: 0.30, streaming: 0.15, ru_compat: 0.10, geo: 0.10 },
    },
    work_ai: {
      hint: "ИИ 55% · Чистота 30% · РФ 15% (кино и гео не влияют)",
      weights: { ai: 0.55, purity: 0.30, ru_compat: 0.15 },
    },
    streaming: {
      hint: "Кино 50% · Чистота 35% · Гео 15%",
      weights: { streaming: 0.50, purity: 0.35, geo: 0.15 },
    },
    daily_ru: {
      hint: "РФ 35% · Чистота 35% · ИИ 15% · Кино 15%",
      weights: { ru_compat: 0.35, purity: 0.35, ai: 0.15, streaming: 0.15 },
    },
  };

  function calcPresetScore(it, presetKey) {
    const cfg = PRESET_CONFIG[presetKey] || PRESET_CONFIG.universal;
    const s = it.subscores;
    if (!s || typeof s !== "object") return it.vpn_score ?? it.score ?? 0;
    let total = 0;
    for (const [k, w] of Object.entries(cfg.weights)) {
      const v = typeof s[k] === "number" ? s[k] : (it.vpn_score ?? 50);
      total += v * w;
    }
    return Math.max(0, Math.min(100, Math.round(total)));
  }

  function calcPresetValue(presetScore, priceRub) {
    if (priceRub == null || priceRub <= 0) return null;
    return Number((presetScore / Math.pow(Math.max(priceRub, 50) / 100, 0.55)).toFixed(1));
  }

  function isSafeHttpUrl(u) {
    if (!u || typeof u !== "string") return false;
    return u.startsWith("https://") || u.startsWith("http://");
  }

  // --- View Switcher ---
  function switchView(viewName) {
    document.querySelectorAll(".nav-pill").forEach((b) => {
      b.classList.toggle("is-active", b.dataset.view === viewName);
    });
    $("#view-audit-controls").hidden = viewName !== "audit";
    const seriesSec = $("#view-audit-series");
    if (seriesSec) seriesSec.hidden = viewName !== "audit";
    $("#view-sandbox").hidden = viewName !== "sandbox";
    $("#view-arena").hidden = viewName !== "arena";
    $("#view-profiles").hidden = viewName !== "profiles";
    $("#view-docs").hidden = viewName !== "docs";
    // Show "Проверить подключение" ONLY on the active connection audit tab
    btnRun.hidden = viewName !== "audit";
    if (viewName === "profiles") loadProfilesStatus();
    if (viewName === "sandbox") loadStatus();
    if (viewName === "arena") loadArena();
  }

  document.querySelectorAll(".nav-pill").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  // --- Dark mode toggle (Modern Web Guidance) ---
  function getSystemScheme() {
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function getRenderedScheme() {
    const stored = (() => { try { return localStorage.getItem("color-scheme"); } catch { return null; } })();
    return stored === "dark" || stored === "light" ? stored : getSystemScheme();
  }

  function syncThemeLabel() {
    themeLabel.textContent = getRenderedScheme() === "dark" ? "Светлая тема" : "Тёмная тема";
  }

  btnTheme.addEventListener("click", () => {
    const target = getRenderedScheme() === "dark" ? "light" : "dark";
    const sys = getSystemScheme();
    try {
      if (target === sys) {
        localStorage.removeItem("color-scheme");
        metaScheme.content = "light dark";
      } else {
        localStorage.setItem("color-scheme", target);
        metaScheme.content = target;
      }
    } catch {
      metaScheme.content = target;
    }
    syncThemeLabel();
  });

  window.addEventListener("storage", (e) => {
    if (e.key === "color-scheme") {
      metaScheme.content = e.newValue || "light dark";
      syncThemeLabel();
    }
  });
  syncThemeLabel();

  // --- Live Green Terminal ---
  function termClear() { termOutput.textContent = ""; }
  function termSetState(mode, text) {
    termLed.className = `term-led term-led--${mode}`;
    termState.textContent = `STATUS: ${text}`;
  }

  function termMaskLine(msg) {
    if (!chkMask.checked) return msg;
    return msg.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, "$1.$2.x.x");
  }

  function termPrint(level, tag, msg, elapsedSec = null) {
    const div = document.createElement("div");
    div.className = `term-line term-line--${level}`;
    const ts = elapsedSec !== null ? `${elapsedSec.toFixed(2).padStart(5, "0")}s` : "00.00s";
    const icon = { ok: "✓", warn: "!", fail: "✗", info: ">", dim: "·" }[level] || ">";
    div.textContent = `[${ts}] ${icon} [${tag.padEnd(7, " ")}] ${termMaskLine(msg)}`;
    termOutput.appendChild(div);
    termOutput.scrollTop = termOutput.scrollHeight;
  }

  btnTermClear.addEventListener("click", () => {
    termClear();
    termPrint("dim", "SYS", "Console cleared · ready");
    termSetState("idle", "STANDBY");
  });

  btnTermCopy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(termOutput.innerText);
      const prev = btnTermCopy.textContent;
      btnTermCopy.textContent = "Copied";
      setTimeout(() => { btnTermCopy.textContent = prev; }, 1200);
    } catch (_) {}
  });

  // --- Helpers ---
  function showBanner(msg, isError = false) {
    banner.hidden = false;
    banner.textContent = msg;
    banner.classList.toggle("status-banner--error", isError);
  }
  function hideBanner() { banner.hidden = true; }

  function parsePriceVal(el) {
    const v = el.value.trim();
    if (!v) return null;
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 ? n : null;
  }

  function maskIp(ip) {
    if (!ip) return "—";
    if (!chkMask.checked) return ip;
    if (ip.includes(".")) {
      const p = ip.split(".");
      if (p.length === 4) return `${p[0]}.${p[1]}.x.x`;
    }
    if (ip.includes(":")) {
      const p = ip.split(":");
      return `${p[0]}:${p[1]}::xxxx`;
    }
    return ip;
  }

  function isPrivateIp(ip) {
    if (ip.includes(":")) return ip.startsWith("fe80") || ip.startsWith("fc") || ip.startsWith("fd") || ip === "::1";
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4) return true;
    const [a, b] = parts;
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }

  function currSym(c) {
    return { RUB: "₽", USD: "$", EUR: "€" }[c] || c;
  }

  // --- Local WebGL GPU <-> OS + WebRTC STUN ---
  function detectWebGlAndOs() {
    const platformOs = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "Unknown";
    let vendor = null, renderer = null, mismatch = false, note = null;
    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (gl) {
        const ext = gl.getExtension("WEBGL_debug_renderer_info");
        if (ext) {
          vendor = gl.getParameter(ext.UNMASKED_VENDOR_WEBGL);
          renderer = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);
        } else {
          renderer = gl.getParameter(gl.RENDERER);
        }
      }
    } catch (_) {}
    const rLow = (renderer || "").toLowerCase();
    const oLow = platformOs.toLowerCase();
    if (!renderer) note = "WebGL скрыт браузером";
    else if (rLow.includes("swiftshader") || rLow.includes("llvmpipe") || rLow.includes("basic render")) {
      mismatch = true;
      note = "Программный рендерер (SwiftShader/llvmpipe)";
    } else if (oLow.includes("win") && rLow.includes("apple gpu")) {
      mismatch = true;
      note = "Конфликт ОС Windows и Apple GPU";
    } else if (oLow.includes("mac") && rLow.includes("direct3d")) {
      mismatch = true;
      note = "Конфликт ОС macOS и Direct3D";
    }
    return { platformOs, vendor, renderer, mismatch, note };
  }

  async function collectBrowserAndWebRtc() {
    const t0 = performance.now();
    termPrint("info", "BROWSER", "Сбор ОС, часового пояса, языков и WebGL GPU...", 0.01);
    const gpu = detectWebGlAndOs();
    termPrint(gpu.mismatch ? "warn" : "ok", "WEBGL", `OS=${gpu.platformOs} | GPU=${(gpu.renderer || "hidden").slice(0, 46)}`, (performance.now() - t0) / 1000);

    const info = {
      checked: true,
      public_ips: [],
      local_ips: [],
      leaked_mismatch: false,
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || null,
      languages: Array.from(navigator.languages || [navigator.language]).slice(0, 5),
      user_agent: navigator.userAgent,
      platform_os: gpu.platformOs,
      webgl_vendor: gpu.vendor,
      webgl_renderer: gpu.renderer,
      gpu_os_mismatch: gpu.mismatch,
      gpu_os_note: gpu.note,
    };

    termPrint("info", "WEBRTC", "Локальный STUN-тест (Cloudflare + Google)...", (performance.now() - t0) / 1000);
    if (typeof RTCPeerConnection !== "undefined") {
      const found = new Set();
      try {
        const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }, { urls: "stun:stun.l.google.com:19302" }] });
        pc.createDataChannel("netcheck");
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, 2300);
          pc.onicecandidate = (evt) => {
            if (!evt.candidate) { clearTimeout(timer); resolve(); return; }
            const ipv4 = (evt.candidate.candidate || "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
            ipv4.forEach((ip) => found.add(ip));
          };
          pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(() => { clearTimeout(timer); resolve(); });
        });
        pc.close();
      } catch (_) {}
      for (const ip of found) {
        if (isPrivateIp(ip)) info.local_ips.push(ip);
        else info.public_ips.push(ip);
      }
    }
    termPrint("ok", "WEBRTC", `Кандидаты: ${info.public_ips.length} pub / ${info.local_ips.length} local | TZ: ${info.timezone}`, (performance.now() - t0) / 1000);
    return info;
  }

  btnTermStop.addEventListener("click", () => {
    if (activeAbortCtrl) {
      activeAbortCtrl.abort();
      activeAbortCtrl = null;
      termPrint("warn", "STOP", "Тест остановлен пользователем.");
      termSetState("idle", "STOPPED");
      btnTermStop.hidden = true;
    }
  });

  // --- SSE Stream Consumer ---
  async function consumeSseStream(url, bodyObj) {
    if (activeAbortCtrl) activeAbortCtrl.abort();
    activeAbortCtrl = new AbortController();
    btnTermStop.hidden = false;
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj),
        signal: activeAbortCtrl.signal,
      });
      if (!resp.ok || !resp.body) throw new Error(`HTTP ${resp.status}`);
      const reader = resp.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const chunks = buffer.split("\n\n");
        buffer = chunks.pop() || "";

        for (const chunk of chunks) {
          const line = chunk.trim();
          if (!line.startsWith("data:")) continue;
          const jsonStr = line.slice(5).trim();
          if (!jsonStr) continue;
          const evt = JSON.parse(jsonStr);
          if (evt.type === "log") {
            termPrint(evt.level, evt.tag, evt.msg, evt.t);
          } else if (evt.type === "result") {
            renderReport(evt.payload);
            const spd = evt.payload.sandbox?.speed?.ok ? ` · ${evt.payload.sandbox.speed.mbps} Mbps` : "";
            termSetState("done", `DONE (VPN ${evt.payload.report.vpn_score}/100${spd})`);
          } else if (evt.type === "batch_result") {
            renderBatchMatrix(evt.payload.batch_matrix);
            if (evt.payload.report) renderReport(evt.payload);
            termSetState("done", `BATCH ${evt.payload.batch_matrix.provider_score}/100 (${evt.payload.batch_matrix.alive_count}/${evt.payload.batch_matrix.total_tested})`);
          } else if (evt.type === "error") {
            termPrint("fail", "ERROR", evt.msg);
            termSetState("error", "FAILED");
            showBanner(`Ошибка: ${evt.msg}`, true);
          }
        }
      }
    } catch (err) {
      if (err.name === "AbortError") return;
      throw err;
    } finally {
      activeAbortCtrl = null;
      btnTermStop.hidden = true;
    }
  }

  // --- Batch Provider Matrix ---
  function renderBatchMatrix(m, targetEl = batchMatrixWrap) {
    if (!targetEl) return;
    targetEl.hidden = false;
    targetEl.textContent = "";

    const head = document.createElement("div");
    head.className = "section-head";
    const h3 = document.createElement("h3");
    h3.textContent = `Сводка провайдера «${m.provider_name}» — ${m.provider_score}/100 (живых узлов: ${m.alive_count} из ${m.total_tested})`;
    const badge = document.createElement("span");
    badge.className = "badge badge--ok";
    badge.textContent = "Добавлено на Арену VPN";
    head.append(h3, badge);
    targetEl.appendChild(head);

    if (m.subscores) {
      const s = m.subscores;
      const strip = document.createElement("div");
      strip.className = "subscore-strip";
      strip.textContent = `5 субиндексов: 🤖 ИИ ${s.ai ?? "—"} · 🎬 Кино ${s.streaming ?? "—"} · 🇷🇺 РФ ${s.ru_compat ?? "—"} · 🛡 Чистота ${s.purity ?? "—"} · 🌍 Гео ${s.geo ?? "—"}`;
      targetEl.appendChild(strip);
    }

    const grid = document.createElement("div");
    grid.className = "matrix-grid";
    const tiles = [
      ["🤖 Лучший под ИИ", m.best_ai ? `${m.best_ai.name} (${m.best_ai.ai_score}/100)` : "—"],
      ["🎬 Лучший под Стриминг", m.best_streaming ? `${m.best_streaming.name} (${m.best_streaming.streaming_score}/100)` : "—"],
      ["⚡ Минимальный пинг", m.fastest_ping ? `${m.fastest_ping.name} (${m.fastest_ping.median_latency_ms} мс)` : "—"],
      ["🚀 Макс. скорость", m.fastest_speed ? `${m.fastest_speed.name} (${m.fastest_speed.speed_mbps} Мбит/с)` : "—"],
    ];
    for (const [lbl, val] of tiles) {
      const t = document.createElement("div");
      t.className = "matrix-tile";
      t.innerHTML = `<span class="matrix-tile__label">${lbl}</span><span class="matrix-tile__val">${val}</span>`;
      grid.appendChild(t);
    }
    targetEl.appendChild(grid);

    const list = document.createElement("div");
    list.className = "nodes-list";
    for (const n of m.nodes || []) {
      const row = document.createElement("div");
      row.className = "node-item";
      const left = document.createElement("div");
      left.innerHTML = `<strong>${n.name}</strong> <span class="muted mono">${n.country || "?"} · VPN ${n.vpn_score}/100 · ${n.median_latency_ms ? n.median_latency_ms + " мс" : "—"} · ${n.speed_mbps ? n.speed_mbps + " Мбит/с" : "—"}</span>`;
      row.appendChild(left);
      if (n.audit_id) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn btn--secondary btn--sm";
        b.textContent = "Открыть отчёт";
        b.addEventListener("click", async () => {
          const r = await fetch(`/api/history/${n.audit_id}`);
          if (r.ok) {
            renderReport(await r.json());
            termPrint("info", "NODE", `Открыт детальный отчёт узла «${n.name}»`);
          }
        });
        row.appendChild(b);
      } else {
        const sp = document.createElement("span");
        sp.className = "badge badge--fail";
        sp.textContent = n.error ? "Ошибка" : "Недоступен";
        row.appendChild(sp);
      }
      list.appendChild(row);
    }
    targetEl.appendChild(list);
  }

  // --- Single Platform Instant Live Retest (clicking card!) ---
  async function retestPlatformCard(platformObj, cardEl) {
    cardEl.classList.add("is-retesting");
    termSetState("running", `PROBE ${platformObj.id.toUpperCase()}`);
    termPrint("info", "RETEST", `Живой точечный тест платформы «${platformObj.name}» (2 замера + медианный TTFB)...`);
    try {
      const resp = await fetch(`/api/probe/platform/${platformObj.id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ proxy: inputProxy.value.trim() || null }),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const d = await resp.json();
      for (const pr of d.probes || []) {
        termPrint(
          pr.ok ? "ok" : "fail",
          "RETEST",
          `${pr.name}: HTTP ${pr.status_code || "ERR"} · ${pr.latency_ms ?? "?"} мс ${pr.country ? `[${pr.country}]` : ""}`
        );
      }
      // Update card in memory & re-render
      if (lastPayload && lastPayload.report) {
        const target = lastPayload.report.platforms.find((x) => x.id === platformObj.id);
        if (target) {
          target.live_ok = d.live_ok;
          target.latency_ms = d.latency_ms;
          if (!d.live_ok) {
            target.connect_probability = Math.min(target.connect_probability, 25);
            target.probability_label = "Низкая · не отвечает сейчас";
            target.status = "caution";
            target.status_label = "Ряд замечаний";
          } else {
            target.connect_probability = Math.max(target.connect_probability, Math.min(99, Math.round(12 + target.rule_score * 0.87)));
          }
        }
        renderReport(lastPayload);
      }
      termSetState("done", `${platformObj.name.toUpperCase()} ${d.live_ok ? "OK" : "FAIL"} (${d.latency_ms ?? "—"}ms)`);
    } catch (err) {
      termPrint("fail", "RETEST", `${platformObj.name}: ${err.message}`);
      termSetState("error", "RETEST FAIL");
    } finally {
      cardEl.classList.remove("is-retesting");
    }
  }

  // --- Recommendations Tabs ---
  function renderRecommendations(recs) {
    const group = (recs || []).find((g) => g.role === activeRole) || (recs || [])[0];
    const okUl = $("#rec-ok-list");
    const todoUl = $("#rec-todo-list");
    okUl.textContent = "";
    todoUl.textContent = "";
    if (!group) return;
    for (const txt of (group.has_ok && group.has_ok.length ? group.has_ok : ["Нет подтверждённых пунктов."])) {
      const li = document.createElement("li"); li.textContent = txt; okUl.appendChild(li);
    }
    for (const txt of (group.missing_todo && group.missing_todo.length ? group.missing_todo : ["Замечаний нет."])) {
      const li = document.createElement("li"); li.textContent = txt; todoUl.appendChild(li);
    }
  }

  document.querySelectorAll(".role-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeRole = btn.dataset.role;
      document.querySelectorAll(".role-tab").forEach((b) => {
        const isAct = b === btn;
        b.classList.toggle("is-active", isAct);
        b.setAttribute("aria-selected", String(isAct));
      });
      if (lastPayload) renderRecommendations(lastPayload.report.recommendations);
    });
  });

  // --- Render Full Report ---
  function renderReport(payload) {
    lastPayload = payload;
    const r = payload.report;
    btnCopyAi.disabled = false;

    const vpnSc = r.vpn_score ?? r.score;
    const envSc = r.env_score ?? 100;
    $("#kpi-score").textContent = `${vpnSc} / 100`;
    $("#kpi-grade").textContent = r.webrtc?.checked
      ? `VPN: ${vpnSc} · Среда: ${envSc} · Итог: ${r.score} (${r.duration_ms} мс)`
      : `Оценка VPN-узла: ${vpnSc}/100 · ${r.duration_ms} мс`;

    $("#kpi-ai-ip").textContent = maskIp(r.primary_ai_ip);
    const on = r.online_reputation;
    const aiSub = [
      r.primary_ai_country || "Страна ?",
      r.median_latency_ms ? `${r.median_latency_ms} мс` : null,
      r.speed_mbps ? `${r.speed_mbps} Мбит/с` : null,
      on && on.enabled && on.org ? on.org : null,
    ].filter(Boolean).join(" · ");
    $("#kpi-ai-meta").textContent = aiSub || "Оффлайн-проверка";

    $("#kpi-ru-ip").textContent = maskIp(r.ru_direct_ip);
    if (r.sandbox_mode) {
      $("#kpi-split-status").textContent = "Голый узел (сплит не штрафуется)";
    } else if (r.split_tunnel_ok === true) {
      $("#kpi-split-status").textContent = "Сплит .RU работает (прямой выход)";
    } else if (r.split_tunnel_ok === false) {
      $("#kpi-split-status").textContent = "Внимание: .RU идёт через VPN";
    } else {
      $("#kpi-split-status").textContent = "Нет данных по .RU";
    }

    const leakIssues = [
      r.dns_leak?.is_ru_dns ? "DNS РФ" : null,
      r.ipv6_leak?.leaked ? "IPv6" : null,
      r.webrtc?.leaked_mismatch ? "WebRTC" : null,
    ].filter(Boolean);
    $("#kpi-leaks").textContent = leakIssues.length === 0 ? "0 утечек" : `${leakIssues.length} утечк.`;
    $("#kpi-leaks-meta").textContent =
      (leakIssues.length ? leakIssues.join(", ") : "DNS / WebRTC / IPv6 чисты") +
      ` · QUIC ${r.quic_check?.udp443_blocked ? "заблокирован" : "открыт"}`;

    // Interactive Platform Cards (12 in full mode, filtered in targeted scopes!)
    const scopeTitles = {
      full: `Ориентиры по платформам (${(r.platforms || []).length} направлений)`,
      gemini: "Целевой тест: Gemini / Antigravity",
      ai: "Целевой тест: ИИ и Dev (Claude · ChatGPT · Gemini · GitHub)",
      streaming: "Целевой тест: Стриминг и Медиа",
      ru_compat: "Целевой тест: РФ-совместимость",
    };
    const pTitle = $("#platforms-title");
    if (pTitle) pTitle.textContent = scopeTitles[r.target_scope || "full"] || scopeTitles.full;

    const pGrid = $("#platforms-grid");
    pGrid.textContent = "";
    for (const p of r.platforms || []) {
      const card = document.createElement("article");
      card.className = `plat-card plat-card--${p.status}`;
      card.title = `Кликните, чтобы мгновенно перепроверить ${p.name}`;

      const badgeCls = p.status === "good" ? "badge--ok" : (p.status === "attention" ? "badge--warn" : "badge--fail");
      const head = document.createElement("div");
      head.className = "plat-card__head";
      const nameEl = document.createElement("span");
      nameEl.className = "plat-card__name";
      nameEl.textContent = p.name;
      const badgeEl = document.createElement("span");
      badgeEl.className = `badge ${badgeCls}`;
      badgeEl.textContent = p.status_label;
      head.append(nameEl, badgeEl);

      // Ping + Entry probability row
      const metaRow = document.createElement("div");
      metaRow.className = "plat-card__meta-row";
      const probSpan = document.createElement("span");
      probSpan.innerHTML = `Вход: <strong>${p.connect_probability ?? 85}%</strong>`;
      const pingSpan = document.createElement("span");
      pingSpan.className = "mono muted";
      pingSpan.textContent = p.latency_ms != null ? `${p.latency_ms} мс ↻` : "тест ↻";
      metaRow.append(probSpan, pingSpan);

      const probBar = document.createElement("div");
      probBar.className = "prob-bar";
      const probFill = document.createElement("div");
      probFill.className = "prob-bar__fill";
      probFill.style.width = `${p.connect_probability ?? 85}%`;
      probBar.appendChild(probFill);

      const summary = document.createElement("p");
      summary.className = "plat-card__summary";
      summary.textContent = p.summary;

      const ul = document.createElement("ul");
      ul.className = "plat-card__signals";
      for (const sig of p.signals || []) {
        const li = document.createElement("li");
        li.textContent = sig;
        ul.appendChild(li);
      }

      const foot = document.createElement("div");
      foot.className = "plat-card__foot";
      const scores = document.createElement("div");
      scores.className = "plat-card__scores";
      scores.innerHTML = `
        <div class="plat-score"><span class="plat-score__label">Правила</span><span class="plat-score__val">${p.rule_score}</span></div>
        <div class="plat-score"><span class="plat-score__label">IP</span><span class="plat-score__val">${p.ip_score}</span></div>
      `;

      const fixBtn = document.createElement("button");
      fixBtn.type = "button";
      fixBtn.className = "btn btn--secondary btn--sm";
      fixBtn.textContent = "Профиль →";
      fixBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        profPlatform.value = p.id;
        if (r.primary_ai_country && [...profCountry.options].some((o) => o.value === r.primary_ai_country)) {
          profCountry.value = r.primary_ai_country;
        }
        profName.value = `${p.id}_${r.primary_ai_country || "US"}`;
        if (inputProxy.value.trim()) profProxy.value = inputProxy.value.trim();
        switchView("profiles");
        showBanner(`Мастер настроен под ${p.name} (${profCountry.value}).`);
      });

      card.addEventListener("click", () => retestPlatformCard(p, card));
      foot.append(scores, fixBtn);
      card.append(head, metaRow, probBar, summary, ul, foot);
      pGrid.appendChild(card);
    }

    renderRecommendations(r.recommendations);

    // Findings
    const fList = $("#findings-list");
    fList.textContent = "";
    for (const f of r.findings || []) {
      const li = document.createElement("li");
      li.className = `finding finding--${f.severity}`;
      const tag = document.createElement("span");
      tag.className = "finding__tag";
      const scopeTag = f.scope === "env" ? "СРЕДА" : "VPN";
      tag.textContent = f.penalty ? `${scopeTag} −${f.penalty}` : `${scopeTag} OK`;
      const body = document.createElement("div");
      body.className = "finding__body";
      const strong = document.createElement("strong");
      strong.textContent = f.title;
      const p = document.createElement("p");
      p.textContent = f.detail;
      body.append(strong, p);
      li.append(tag, body);
      fList.appendChild(li);
    }

    // Services table
    const okCount = r.services.filter((s) => s.ok).length;
    $("#services-meta").textContent = `Ответили ${okCount} из ${r.services.length}`;
    const tbody = $("#services-tbody");
    tbody.textContent = "";
    for (const s of r.services) {
      const tr = document.createElement("tr");
      const th = document.createElement("th"); th.scope = "row"; th.textContent = s.name; tr.append(th);

      const tdGrp = document.createElement("td"); tdGrp.dataset.label = "Группа"; tdGrp.className = "muted"; tdGrp.textContent = s.group; tr.append(tdGrp);

      const tdSt = document.createElement("td"); tdSt.dataset.label = "Статус";
      const stSpan = document.createElement("span"); stSpan.className = s.ok ? "badge badge--ok" : "badge badge--fail";
      stSpan.textContent = s.ok ? `OK (${s.status_code})` : `FAIL (${s.error || s.status_code})`;
      tdSt.append(stSpan); tr.append(tdSt);

      const tdIp = document.createElement("td"); tdIp.dataset.label = "Выходной IP"; tdIp.className = "mono"; tdIp.textContent = maskIp(s.ip);
      if (s.ip_note) { const sub = document.createElement("span"); sub.className = "ip-subnote"; sub.title = s.ip_note; sub.textContent = "(VPN)"; tdIp.append(sub); }
      tr.append(tdIp);

      const tdCountry = document.createElement("td"); tdCountry.dataset.label = "Страна";
      if (s.supported_region === false) { const sp = document.createElement("span"); sp.className = "badge badge--fail"; sp.textContent = s.country || "—"; tdCountry.append(sp); }
      else tdCountry.textContent = s.country || "—";
      tr.append(tdCountry);

      const tdColo = document.createElement("td"); tdColo.dataset.label = "Узел / Сеть"; tdColo.className = "mono"; tdColo.textContent = s.colo || "—"; tr.append(tdColo);
      const tdLat = document.createElement("td"); tdLat.dataset.label = "Пинг"; tdLat.className = "num"; tdLat.textContent = s.latency_ms != null ? `${s.latency_ms} мс` : "—"; tr.append(tdLat);
      tbody.append(tr);
    }

    const tzDeltaStr = [
      r.webrtc?.timezone || "—",
      r.timezone_mismatch === true ? "(отличается от IP)" : (r.timezone_mismatch === false ? "(совпадает)" : ""),
      r.latency_delta_ms != null ? `· Δ ${r.latency_delta_ms} мс` : "",
    ].filter(Boolean).join(" ");

    renderKvList($("#leaks-dl"), [
      ["DNS-резолвер (Google TXT)", r.dns_leak?.resolver_ip ? maskIp(r.dns_leak.resolver_ip) : (r.dns_leak?.error || "—")],
      ["EDNS Client Subnet", r.dns_leak?.edns_subnet || "Скрыт (отлично)"],
      ["IPv6 мимо туннеля", r.ipv6_leak?.leaked ? `АКТИВЕН (${maskIp(r.ipv6_leak.ipv6_address)})` : "Нет утечки"],
      ["QUIC UDP:443", r.quic_check?.udp443_blocked ? "Заблокирован (норма)" : "Открыт"],
      [
        "WebRTC (браузер STUN)",
        r.webrtc?.checked
          ? (r.webrtc.leaked_mismatch ? `УТЕЧКА: ${r.webrtc.public_ips.map(maskIp).join(", ")}` : `Чисто (${r.webrtc.public_ips.length ? r.webrtc.public_ips.map(maskIp).join(", ") : "скрыт"})`)
          : "Не проверялся (песочница/CLI)",
      ],
      [
        "WebGL GPU ↔ ОС",
        r.webrtc?.checked
          ? (r.webrtc.gpu_os_mismatch ? `Аномалия (${r.webrtc.webgl_renderer || "?"})` : `${r.webrtc.platform_os || "OS"} · ${(r.webrtc.webgl_renderer || "OK").slice(0, 34)}`)
          : "—",
      ],
      ["Часовой пояс / Дельта пинга", tzDeltaStr],
    ]);

    const off = r.offline_reputation;
    renderKvList($("#reputation-dl"), [
      ["X4BNet VPN (оффлайн)", off ? (off.in_x4b_vpn ? "НАЙДЕН (риск)" : "Чисто") : "—"],
      ["X4BNet Datacenter (оффлайн)", off ? (off.in_x4b_datacenter ? "Дата-центр (норма для VPS)" : "Нет в базе DC") : "—"],
      ["SecOps Tor Exits (оффлайн)", off ? (off.in_tor_exits ? "НАЙДЕН (Tor)" : "Чисто") : "—"],
      ["FFraud Abusive ASN (оффлайн)", off ? (off.in_ffraud_asn ? "Проблемная ASN" : "Чисто") : "—"],
      ["Spamhaus ZEN (DNSBL)", off ? (off.in_spamhaus_zen ? `ЛИСТИНГ (${off.spamhaus_codes.join(", ")})` : "Чисто") : "—"],
      [
        "Онлайн второе мнение",
        on && on.enabled
          ? `${(on.sources_used || []).join(", ") || "нет ответа"} · ${on.asn || "—"} · Fraud: ${on.fraud_score ?? "—"}/100`
          : "Отключено (строго локально)",
      ],
    ]);
  }

  function renderKvList(dl, rows) {
    dl.textContent = "";
    for (const [k, v] of rows) {
      const div = document.createElement("div"); div.className = "kv-row";
      const dt = document.createElement("dt"); dt.textContent = k;
      const dd = document.createElement("dd"); dd.textContent = v;
      div.append(dt, dd); dl.append(div);
    }
  }

  // --- VPN ARENA ---
  async function loadArena() {
    try {
      const res = await fetch("/api/arena?limit=60");
      arenaData = await res.json();
      renderArena();
    } catch (_) {}
  }

  function renderArena() {
    const rawItems = arenaData.items || [];
    const items = rawItems.map((it) => {
      const preset_score = calcPresetScore(it, activeArenaPreset);
      const preset_value = calcPresetValue(preset_score, it.price_rub);
      return { ...it, preset_score, preset_value };
    });

    // Dynamic leaders for active preset
    const bestQuality = items.length ? items.reduce((a, b) => (b.preset_score > a.preset_score ? b : a)) : null;
    const withVal = items.filter((x) => x.preset_value != null);
    const bestValue = withVal.length ? withVal.reduce((a, b) => (b.preset_value > a.preset_value ? b : a)) : null;
    const withSpeed = items.filter((x) => x.speed_mbps != null);
    const fastestSpeed = withSpeed.length ? withSpeed.reduce((a, b) => (b.speed_mbps > a.speed_mbps ? b : a)) : null;
    const withPing = items.filter((x) => x.median_latency_ms != null);
    const lowestPing = withPing.length ? withPing.reduce((a, b) => (b.median_latency_ms < a.median_latency_ms ? b : a)) : null;

    const leaders = {
      best_quality_id: bestQuality?.id || null,
      best_value_id: bestValue?.id || null,
      fastest_speed_id: fastestSpeed?.id || null,
      lowest_ping_id: lowestPing?.id || null,
    };

    const sortBy = arenaSort.value;
    items.sort((a, b) => {
      if (sortBy === "median_latency_ms" || sortBy === "price_rub") {
        const av = a[sortBy] ?? 999999;
        const bv = b[sortBy] ?? 999999;
        return av - bv;
      }
      if (sortBy === "created_at") return (b.created_at || "").localeCompare(a.created_at || "");
      if (sortBy === "value_index") {
        const av = a.preset_value ?? -1;
        const bv = b.preset_value ?? -1;
        if (bv !== av) return bv - av;
        return (b.preset_score ?? -1) - (a.preset_score ?? -1);
      }
      if (sortBy === "preset_score" || sortBy === "vpn_score") {
        return (b.preset_score ?? -1) - (a.preset_score ?? -1);
      }
      const av = a[sortBy] ?? -1;
      const bv = b[sortBy] ?? -1;
      return bv - av;
    });

    // Leaders bar
    const lBox = $("#arena-leaders");
    lBox.textContent = "";
    const byId = Object.fromEntries(items.map((x) => [x.id, x]));
    const leaderSpecs = [
      ["🏆 Лучшее качество", leaders.best_quality_id, (x) => `Балл ${x.preset_score}/100 · ${x.primary_ai_country || "?"}`],
      ["💎 Лучший Цена/Качество", leaders.best_value_id, (x) => `Индекс ${x.preset_value} · ${x.price_amount} ${currSym(x.price_currency)}/мес`],
      ["🚀 Макс. скорость", leaders.fastest_speed_id, (x) => `${x.speed_mbps} Мбит/с`],
      ["⚡ Минимальный пинг", leaders.lowest_ping_id, (x) => `${x.median_latency_ms} мс`],
    ];
    for (const [tag, lid, metaFn] of leaderSpecs) {
      const it = lid ? byId[lid] : null;
      const card = document.createElement("div");
      card.className = "leader-card";
      const sTag = document.createElement("span"); sTag.className = "leader-card__tag"; sTag.textContent = tag;
      const sName = document.createElement("span"); sName.className = "leader-card__name"; sName.textContent = it ? (it.label || it.provider_name || it.id) : "—";
      const sMeta = document.createElement("span"); sMeta.className = "leader-card__meta"; sMeta.textContent = it ? metaFn(it) : "Добавьте тесты / цены";
      card.append(sTag, sName, sMeta);
      lBox.appendChild(card);
    }

    const tbody = $("#arena-tbody");
    tbody.textContent = "";
    if (!items.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="empty-cell">Арена пока пуста — запустите аудит или тест демо-ключа.</td></tr>';
      return;
    }

    items.forEach((it, idx) => {
      const tr = document.createElement("tr");
      const thRank = document.createElement("th"); thRank.scope = "row"; thRank.textContent = String(idx + 1); tr.append(thRank);

      const tdName = document.createElement("td"); tdName.dataset.label = "Провайдер / Узел";
      const badges = [];
      if (it.id === leaders.best_quality_id) badges.push("🏆");
      if (it.id === leaders.best_value_id) badges.push("💎");
      if (it.id === leaders.fastest_speed_id) badges.push("🚀");
      const strongName = document.createElement("strong");
      strongName.textContent = `${badges.join("")}${badges.length ? " " : ""}${it.label || it.provider_name || "Без метки"}`;
      const metaIp = document.createElement("div");
      metaIp.className = "muted mono";
      metaIp.textContent = `${maskIp(it.primary_ai_ip)} (${it.primary_ai_country || "?"})`;
      tdName.append(strongName, metaIp);
      if (it.subscores) {
        const s = it.subscores;
        const subStrip = document.createElement("div");
        subStrip.className = "subscore-strip";
        subStrip.textContent = `🤖${s.ai ?? "—"} · 🎬${s.streaming ?? "—"} · 🇷🇺${s.ru_compat ?? "—"} · 🛡${s.purity ?? "—"} · 🌍${s.geo ?? "—"}`;
        tdName.appendChild(subStrip);
      }
      tr.append(tdName);

      const tdScore = document.createElement("td"); tdScore.dataset.label = "Балл VPN"; tdScore.className = "num";
      const scCls = it.preset_score >= 85 ? "badge--ok" : (it.preset_score >= 70 ? "badge--info" : (it.preset_score >= 45 ? "badge--warn" : "badge--fail"));
      tdScore.innerHTML = `<span class="badge ${scCls}">${it.preset_score}/100</span>`;
      tr.append(tdScore);

      // Inline price editor
      const tdPrice = document.createElement("td"); tdPrice.dataset.label = "Цена / мес"; tdPrice.className = "num";
      const pWrap = document.createElement("div"); pWrap.className = "arena-price-edit";
      const pInp = document.createElement("input"); pInp.type = "number"; pInp.min = "0"; pInp.step = "any";
      pInp.placeholder = "цена";
      if (it.price_amount != null) pInp.value = String(it.price_amount);
      const pCur = document.createElement("select");
      ["RUB", "USD", "EUR"].forEach((c) => {
        const o = document.createElement("option"); o.value = c; o.textContent = currSym(c);
        if ((it.price_currency || "RUB") === c) o.selected = true;
        pCur.appendChild(o);
      });
      const savePrice = async () => {
        const val = pInp.value.trim() === "" ? null : Number(pInp.value);
        await fetch(`/api/arena/${it.id}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ price_amount: val, price_currency: pCur.value }),
        });
        await loadArena();
      };
      pInp.addEventListener("change", savePrice);
      pCur.addEventListener("change", savePrice);
      pWrap.append(pInp, pCur);
      tdPrice.appendChild(pWrap);
      tr.append(tdPrice);

      const tdVal = document.createElement("td"); tdVal.dataset.label = "Цена / Качество"; tdVal.className = "num";
      tdVal.innerHTML = it.preset_value != null
        ? `<span class="badge badge--info">${it.preset_value}</span>`
        : '<span class="muted">введите цену</span>';
      tr.append(tdVal);

      const tdSpd = document.createElement("td"); tdSpd.dataset.label = "Скорость"; tdSpd.className = "num mono";
      tdSpd.textContent = it.speed_mbps != null ? `${it.speed_mbps} Мбит/с` : "—";
      tr.append(tdSpd);

      const tdPing = document.createElement("td"); tdPing.dataset.label = "Пинг"; tdPing.className = "num mono";
      tdPing.textContent = it.median_latency_ms != null ? `${it.median_latency_ms} мс` : "—";
      tr.append(tdPing);

      const tdSrv = document.createElement("td"); tdSrv.dataset.label = "Сервисы"; tdSrv.className = "mono";
      tdSrv.textContent = it.services_total ? `${it.services_ok}/${it.services_total}` : "—";
      tr.append(tdSrv);

      const tdAct = document.createElement("td"); tdAct.dataset.label = "Действия";
      const actWrap = document.createElement("div"); actWrap.className = "section-actions";
      const btnOpen = document.createElement("button"); btnOpen.type = "button"; btnOpen.className = "btn btn--secondary btn--sm"; btnOpen.textContent = "Открыть";
      btnOpen.addEventListener("click", async () => {
        const r = await fetch(`/api/history/${it.id}`);
        if (r.ok) {
          const d = await r.json();
          renderReport(d);
          if (d.report.nodes_summary) renderBatchMatrix(d.report.nodes_summary);
          termPrint("info", "ARENA", `Открыт отчёт «${it.label || it.id}» (VPN ${it.vpn_score}/100)`);
        }
      });
      const btnDel = document.createElement("button"); btnDel.type = "button"; btnDel.className = "btn btn--secondary btn--sm"; btnDel.textContent = "✕"; btnDel.title = "Удалить запись";
      btnDel.addEventListener("click", async () => {
        await fetch(`/api/history/${it.id}`, { method: "DELETE" });
        await loadArena();
      });
      actWrap.append(btnOpen, btnDel);
      tdAct.appendChild(actWrap);
      tr.append(tdAct);

      tbody.appendChild(tr);
    });
  }

  arenaSort.addEventListener("change", renderArena);
  btnRefreshArena.addEventListener("click", loadArena);

  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeArenaPreset = btn.dataset.preset || "universal";
      document.querySelectorAll(".preset-btn").forEach((b) => {
        b.classList.toggle("is-active", b === btn);
      });
      const hint = $("#preset-formula-hint");
      if (hint && PRESET_CONFIG[activeArenaPreset]) {
        hint.textContent = PRESET_CONFIG[activeArenaPreset].hint;
      }
      renderArena();
    });
  });

  // --- Status & Profiles ---
  async function loadStatus() {
    try {
      const res = await fetch("/api/status");
      const data = await res.json();
      const db = data.offline_db;
      const updated = db.updated_at ? db.updated_at.slice(0, 16).replace("T", " ") + " UTC" : "ещё не загружены";
      $("#db-meta").textContent = `Оффлайн-базы: ${updated}`;
      const cores = data.sandbox_cores || {};
      const parts = [];
      if (cores.xray) parts.push("Xray-core OK");
      if (cores.sing_box) parts.push("sing-box OK");
      $("#sandbox-cores-meta").textContent = parts.length ? `Ядра: ${parts.join(" · ")}` : "Ядра не найдены — нажмите «Скачать Xray-core»";
    } catch (_) {}
  }

  async function loadProfilesStatus() {
    try {
      const res = await fetch("/api/profiles/status");
      const d = await res.json();
      const grid = $("#engines-grid");
      grid.textContent = "";
      const cards = [
        ["Изолированный Chrome / Edge", d.chromium.available, d.chromium.available ? `Найден: ${d.chromium.name}` : "Не найден"],
        ["Donut Browser (127.0.0.1:10108)", d.donut.running, d.donut.running ? `Запущен · профилей: ${d.donut.profiles_count}, прокси: ${d.donut.proxies_count}` : "Не запущен"],
        ["Camoufox (Open-Source Firefox)", d.camoufox.available, d.camoufox.available ? "Установлен" : "Не установлен (pip install camoufox[geoip])"],
      ];
      for (const [title, ready, sub] of cards) {
        const div = document.createElement("div");
        div.className = `engine-card ${ready ? "engine-card--ready" : ""}`;
        div.innerHTML = `<strong>${title}</strong><span class="muted">${sub}</span>`;
        grid.appendChild(div);
      }
      const wrap = $("#local-profiles-wrap");
      wrap.textContent = d.local_profiles?.length
        ? `Локальные изолированные профили (${d.local_profiles.length}): ${d.local_profiles.map((p) => p.name).join(", ")}`
        : "Локальных изолированных профилей пока нет.";
    } catch (_) {}
  }

  // --- Event Handlers: Live Audit & Zero-Key Series ---
  function renderSeriesChips() {
    if (!seriesChips || !btnSeriesFinish || !btnSeriesClear) return;
    seriesChips.textContent = "";
    const count = zeroKeySeries.length;
    seriesChips.hidden = count === 0;
    btnSeriesClear.hidden = count === 0;
    btnSeriesFinish.disabled = count === 0;
    btnSeriesFinish.textContent = `Свести в отчёт провайдера (${count})`;
    zeroKeySeries.forEach((item, idx) => {
      const chip = document.createElement("span");
      chip.className = "series-chip";
      const txt = document.createElement("span");
      txt.textContent = `#${idx + 1} ${item.country || "?"} · VPN ${item.vpn_score}/100 · ${item.median_latency_ms != null ? item.median_latency_ms + " мс" : "—"}`;
      const del = document.createElement("button");
      del.type = "button";
      del.className = "series-chip__del";
      del.title = "Убрать из серии";
      del.textContent = "×";
      del.addEventListener("click", () => {
        zeroKeySeries.splice(idx, 1);
        renderSeriesChips();
      });
      chip.append(txt, del);
      seriesChips.appendChild(chip);
    });
  }

  async function runActiveAudit(addToSeries = false) {
    btnRun.disabled = true;
    if (btnSeriesAdd) btnSeriesAdd.disabled = true;
    termClear();
    termSetState("running", addToSeries ? "ZERO-KEY STEP" : "SCANNING...");
    hideBanner();
    const prevId = lastPayload?.report?.id || null;
    try {
      const webrtc = await collectBrowserAndWebRtc();
      await consumeSseStream("/api/audit/stream", {
        label: inputLabel.value.trim(),
        provider_name: inputLabel.value.trim(),
        proxy: inputProxy.value.trim() || null,
        online_reputation: chkOnline.checked,
        price_amount: parsePriceVal(inputPrice),
        price_currency: inputCurrency.value,
        webrtc,
        client_epoch_ms: Date.now(),
      });
      await Promise.all([loadArena(), loadStatus()]);
      const rep = lastPayload?.report;
      if (addToSeries && rep && rep.id && rep.id !== prevId) {
        zeroKeySeries.push({
          id: rep.id,
          label: rep.label || `${rep.primary_ai_country || "Узел"} #${zeroKeySeries.length + 1}`,
          country: rep.primary_ai_country || "?",
          vpn_score: rep.vpn_score ?? rep.score,
          median_latency_ms: rep.median_latency_ms,
        });
        renderSeriesChips();
        termPrint("ok", "SERIES", `Замер добавлен в серию без ключа (${zeroKeySeries.length} шт.). Переключите локацию в клиенте для следующего шага.`);
        showBanner(`Добавлено в серию: #${zeroKeySeries.length} (${rep.primary_ai_country || "?"} · VPN ${rep.vpn_score}/100). Переключите локацию в VPN-клиенте или нажмите «Свести в отчёт провайдера».`);
      }
    } catch (err) {
      termPrint("fail", "FATAL", err.message);
      termSetState("error", "OFFLINE");
      showBanner(`Не удалось выполнить проверку: ${err.message}`, true);
    } finally {
      btnRun.disabled = false;
      if (btnSeriesAdd) btnSeriesAdd.disabled = false;
    }
  }

  btnRun.addEventListener("click", () => runActiveAudit(false));

  if (btnSeriesAdd) {
    btnSeriesAdd.addEventListener("click", () => runActiveAudit(true));
  }

  if (btnSeriesClear) {
    btnSeriesClear.addEventListener("click", () => {
      zeroKeySeries = [];
      renderSeriesChips();
      if (seriesMatrixWrap) seriesMatrixWrap.hidden = true;
      hideBanner();
    });
  }

  if (btnSeriesFinish) {
    btnSeriesFinish.addEventListener("click", async () => {
      if (!zeroKeySeries.length) return;
      btnSeriesFinish.disabled = true;
      termPrint("info", "SERIES", `Сводим ${zeroKeySeries.length} замеров без ключа в единый отчёт провайдера...`);
      try {
        const resp = await fetch("/api/series/aggregate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            provider_name: inputLabel.value.trim() || "Мой VPN (Zero-Key)",
            audit_ids: zeroKeySeries.map((x) => x.id),
            price_amount: parsePriceVal(inputPrice),
            price_currency: inputCurrency.value,
          }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
        renderBatchMatrix(data.batch_matrix, seriesMatrixWrap);
        renderReport(data);
        await loadArena();
        termPrint("ok", "SERIES", `Готово! Сводка «${data.batch_matrix.provider_name}» (${data.batch_matrix.provider_score}/100) сохранена и добавлена на Арену VPN.`);
        showBanner(`Серия сведена: «${data.batch_matrix.provider_name}» — ${data.batch_matrix.provider_score}/100 (добавлено на Арену VPN).`);
      } catch (err) {
        termPrint("fail", "SERIES", err.message);
        showBanner(`Ошибка сведения серии: ${err.message}`, true);
      } finally {
        btnSeriesFinish.disabled = zeroKeySeries.length === 0;
      }
    });
  }

  if (btnGotoZeroKey) {
    btnGotoZeroKey.addEventListener("click", () => {
      switchView("audit");
      const sec = $("#view-audit-series");
      if (sec) sec.scrollIntoView({ behavior: "smooth", block: "center" });
      showBanner("Режим «Без ключа»: включите нужную локацию в своём VPN-клиенте и нажмите «+ Проверить и добавить в серию».");
    });
  }

  // --- Event Handlers: Sandbox & Multi-Node Batch ---
  let autoParseTimer = null;
  sandboxLabel.addEventListener("input", () => {
    sandboxLabelManual = sandboxLabel.value.trim().length > 0;
  });

  sandboxInput.addEventListener("input", () => {
    // New subscription / key pasted -> reset cached parse, clear stale provider name & auto-preview
    parsedSubData = null;
    sandboxLabelManual = false;
    sandboxLabel.value = "";
    if (autoParseTimer) clearTimeout(autoParseTimer);
    const val = sandboxInput.value.trim();
    if (
      val.startsWith("http://") ||
      val.startsWith("https://") ||
      val.startsWith("vless://") ||
      val.startsWith("vmess://") ||
      val.startsWith("trojan://") ||
      val.startsWith("ss://") ||
      val.startsWith("hy2://") ||
      val.startsWith("hysteria2://") ||
      val.startsWith("{") ||
      val.startsWith("[")
    ) {
      autoParseTimer = setTimeout(() => {
        if (!parsedSubData && sandboxInput.value.trim() === val) {
          parseCurrentSubscription();
        }
      }, 450);
    }
  });

  async function runSandboxForKey(keyText, lbl, provName) {
    btnSandboxRun.disabled = true;
    btnBatchRun.disabled = true;
    if (btnTestScope) btnTestScope.disabled = true;
    termClear();
    termSetState("running", "SANDBOX TEST");
    hideBanner();
    try {
      await consumeSseStream("/api/sandbox/test/stream", {
        key_or_json: keyText,
        label: lbl || sandboxLabel.value.trim(),
        provider_name: provName || sandboxLabel.value.trim(),
        target_scope: sandboxScope ? sandboxScope.value : "full",
        online_reputation: chkSandboxOnline.checked,
        run_speed_test: chkSandboxSpeed.checked,
        price_amount: parsePriceVal(sandboxPrice),
        price_currency: sandboxCurrency.value,
      });
      await Promise.all([loadArena(), loadStatus()]);
    } catch (err) {
      termPrint("fail", "SANDBOX", err.message);
      termSetState("error", "SANDBOX FAIL");
      showBanner(`Ошибка песочницы: ${err.message}`, true);
    } finally {
      btnSandboxRun.disabled = false;
      btnBatchRun.disabled = false;
      if (btnTestScope) btnTestScope.disabled = false;
    }
  }

  btnSandboxRun.addEventListener("click", async () => {
    const raw = sandboxInput.value.trim();
    if (!raw) { showBanner("Вставьте ссылку на подписку, ключ или JSON.", true); return; }
    if (raw.startsWith("http://") || raw.startsWith("https://")) { await parseCurrentSubscription(); return; }
    await runSandboxForKey(raw, sandboxLabel.value.trim(), sandboxLabel.value.trim());
  });

  async function parseCurrentSubscription() {
    const raw = sandboxInput.value.trim();
    if (!raw) { showBanner("Вставьте ссылку на подписку, ключ или JSON.", true); return null; }
    btnSandboxParse.disabled = true;
    if (btnTestScope) btnTestScope.disabled = true;
    batchMatrixWrap.hidden = true;
    termPrint("info", "SUB", "Извлечение названия сервиса, метаданных и списка локаций...");
    try {
      const resp = await fetch("/api/sandbox/parse", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ input_text: raw, proxy: inputProxy.value.trim() || null }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
      parsedSubData = data;
      if (!sandboxLabelManual) {
        sandboxLabel.value = data.provider_name || "";
      }

      // Render Happ-style Provider Info Card
      sandboxMetaBar.hidden = false;
      sandboxMetaBar.textContent = "";

      const topRow = document.createElement("div");
      topRow.className = "happ-card__top";
      const titleSpan = document.createElement("span");
      titleSpan.className = "happ-card__title";
      titleSpan.textContent = data.provider_name || "Подписка VPN";

      const badgesWrap = document.createElement("div");
      badgesWrap.className = "happ-card__links";
      const cntBadge = document.createElement("span");
      cntBadge.className = data.count > 0 ? "badge badge--ok" : "badge badge--warn";
      cntBadge.textContent = `Локаций: ${data.count}`;
      badgesWrap.appendChild(cntBadge);

      if (data.update_interval_hours) {
        const updBadge = document.createElement("span");
        updBadge.className = "badge badge--neutral";
        updBadge.textContent = `↻ ${data.update_interval_hours} ч`;
        badgesWrap.appendChild(updBadge);
      }

      const splitBadge = document.createElement("span");
      splitBadge.className = data.has_routing_rules ? "badge badge--info" : "badge badge--neutral";
      splitBadge.textContent = data.has_routing_rules ? "Сплит-правила: Да" : "Сплит-правила: Нет";
      badgesWrap.appendChild(splitBadge);

      if (data.hwid_required) {
        const hwBadge = document.createElement("span");
        hwBadge.className = "badge badge--warn";
        hwBadge.title = "Подписка требует привязку устройства (HWID) на стороне клиента.";
        hwBadge.textContent = "🔒 HWID-привязка";
        badgesWrap.appendChild(hwBadge);
      }
      topRow.append(titleSpan, badgesWrap);
      sandboxMetaBar.appendChild(topRow);

      // Traffic & Expiry meta row
      const metaItems = [];
      if (data.userinfo) {
        const u = data.userinfo;
        if (u.total_gb) metaItems.push(`📊 Трафик: осталось ${u.remaining_gb} / ${u.total_gb} ГБ`);
        if (u.expire_iso) metaItems.push(`📅 Активна до: ${u.expire_iso} (осталось ${u.days_left} дн.)`);
      }
      if (metaItems.length) {
        const metaRow = document.createElement("div");
        metaRow.className = "happ-card__meta";
        for (const mTxt of metaItems) {
          const sp = document.createElement("span");
          sp.textContent = mTxt;
          metaRow.appendChild(sp);
        }
        sandboxMetaBar.appendChild(metaRow);
      }

      // Announce + separated info notices (never shown as testable servers!)
      const noticeLines = [];
      if (data.announce) noticeLines.push(data.announce.trim());
      if (Array.isArray(data.info_notices) && data.info_notices.length) {
        for (const n of data.info_notices) {
          if (n && !noticeLines.join("\n").includes(n)) noticeLines.push(`• ${n}`);
        }
      }
      if (noticeLines.length) {
        const annBox = document.createElement("pre");
        annBox.className = "happ-card__announce";
        annBox.textContent = noticeLines.join("\n");
        sandboxMetaBar.appendChild(annBox);
      }

      // Support / Website action links
      const linksRow = document.createElement("div");
      linksRow.className = "happ-card__links";
      if (isSafeHttpUrl(data.web_page_url)) {
        const aWeb = document.createElement("a");
        aWeb.className = "happ-link-btn";
        aWeb.href = data.web_page_url;
        aWeb.target = "_blank";
        aWeb.rel = "noopener noreferrer";
        aWeb.textContent = "➤ Сайт / Кабинет";
        linksRow.appendChild(aWeb);
      }
      if (isSafeHttpUrl(data.support_url)) {
        const aSup = document.createElement("a");
        aSup.className = "happ-link-btn";
        aSup.href = data.support_url;
        aSup.target = "_blank";
        aSup.rel = "noopener noreferrer";
        aSup.textContent = "? Поддержка";
        linksRow.appendChild(aSup);
      }
      if (linksRow.childElementCount) {
        sandboxMetaBar.appendChild(linksRow);
      }

      if (data.hwid_warning) {
        showBanner(data.hwid_warning, true);
        termPrint("warn", "HWID", data.hwid_warning);
      } else {
        hideBanner();
      }

      const infoCnt = (data.info_notices || []).length;
      termPrint(
        "ok",
        "SUB",
        `Провайдер: ${data.provider_name || "?"} | Реальных узлов: ${data.count}${infoCnt ? ` (+${infoCnt} инфо-строк в карточке)` : ""} | Автовыбор: ${data.default_selected.length}`
      );

      sandboxNodesList.textContent = "";
      sandboxNodesWrap.hidden = false;
      $("#sandbox-nodes-title").textContent = data.count > 0
        ? `Локации подписки (${data.count} реальных узлов, автовыбор: ${data.default_selected.length})`
        : "Реальные узлы скрыты HWID-защитой подписки";

      if (data.count === 0) {
        const emptyHint = document.createElement("div");
        emptyHint.className = "node-item";
        emptyHint.textContent = "Подписка вернула только информационную витрину (HWID-привязка). Чтобы протестировать этот VPN, подключитесь через ваш клиент (Happ/FlClashX) и нажмите «Проверить подключение» на вкладке «Аудит сети», либо экспортируйте один ключ/JSON из клиента.";
        sandboxNodesList.appendChild(emptyHint);
      } else {
        const defSet = new Set(data.default_selected || []);
        data.nodes.forEach((node, idx) => {
          const row = document.createElement("div");
          row.className = "node-item";

          const lbl = document.createElement("label");
          lbl.className = "node-check-label";
          const chk = document.createElement("input");
          chk.type = "checkbox";
          chk.className = "node-checkbox";
          chk.dataset.idx = String(idx);
          chk.checked = defSet.has(idx);

          const txt = document.createElement("span");
          const titleStrong = document.createElement("strong");
          titleStrong.textContent = node.name;
          const locBadge = document.createElement("span");
          locBadge.className = "badge badge--neutral";
          locBadge.style.marginLeft = "6px";
          locBadge.textContent = node.location_hint;
          txt.append(titleStrong, locBadge);

          const descLine = document.createElement("span");
          descLine.className = "node-desc mono";
          const protoInfo = node.proto_badge || `${node.protocol.toUpperCase()} · ${node.host}:${node.port}`;
          descLine.textContent = node.server_description
            ? `${node.server_description} · ${protoInfo}`
            : protoInfo;
          txt.appendChild(descLine);
          lbl.append(chk, txt);

          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn--secondary btn--sm";
          btn.textContent = "Тест 1 узла";
          btn.addEventListener("click", () => runSandboxForKey(node.raw, `${data.provider_name || "Demo"} · ${node.name}`, data.provider_name));

          row.append(lbl, btn);
          sandboxNodesList.appendChild(row);
        });
      }
      return data;
    } catch (err) {
      termPrint("fail", "SUB", err.message);
      showBanner(`Ошибка разбора подписки: ${err.message}`, true);
      return null;
    } finally {
      btnSandboxParse.disabled = false;
      if (btnTestScope) btnTestScope.disabled = false;
    }
  }

  async function runCheckupFlow() {
    const raw = sandboxInput.value.trim();
    if (!raw) {
      showBanner("Сначала вставьте ссылку на подписку, ключ или JSON.", true);
      return;
    }
    if (!parsedSubData) {
      const parsed = await parseCurrentSubscription();
      if (!parsed) return;
    }
    if (!parsedSubData || !parsedSubData.nodes?.length) {
      showBanner("В подписке нет доступных реальных узлов для тестирования (проверьте HWID-предупреждение).", true);
      return;
    }
    let checked = [...document.querySelectorAll(".node-checkbox:checked")];
    if (!checked.length) {
      const defSet = new Set(parsedSubData.default_selected?.length ? parsedSubData.default_selected : [0]);
      document.querySelectorAll(".node-checkbox").forEach((c) => {
        c.checked = defSet.has(Number(c.dataset.idx));
      });
      checked = [...document.querySelectorAll(".node-checkbox:checked")];
    }
    if (checked.length === 1) {
      const node = parsedSubData.nodes[Number(checked[0].dataset.idx)];
      const prov = sandboxLabel.value.trim() || parsedSubData.provider_name || "Demo";
      await runSandboxForKey(node.raw, `${prov} · ${node.name}`, prov);
    } else {
      btnBatchRun.click();
    }
  }

  btnSandboxParse.addEventListener("click", async () => {
    if (autoParseTimer) { clearTimeout(autoParseTimer); autoParseTimer = null; }
    await runCheckupFlow();
  });

  if (btnTestScope) {
    btnTestScope.addEventListener("click", async () => {
      if (autoParseTimer) { clearTimeout(autoParseTimer); autoParseTimer = null; }
      await runCheckupFlow();
    });
  }

  btnSelect10.addEventListener("click", () => {
    if (!parsedSubData) return;
    const defSet = new Set(parsedSubData.default_selected || []);
    document.querySelectorAll(".node-checkbox").forEach((c) => { c.checked = defSet.has(Number(c.dataset.idx)); });
  });
  btnSelectAll.addEventListener("click", () => {
    document.querySelectorAll(".node-checkbox").forEach((c) => { c.checked = true; });
  });
  btnSelectNone.addEventListener("click", () => {
    document.querySelectorAll(".node-checkbox").forEach((c) => { c.checked = false; });
  });

  btnBatchRun.addEventListener("click", async () => {
    if (!parsedSubData || !parsedSubData.nodes?.length) return;
    const selectedKeys = [];
    document.querySelectorAll(".node-checkbox:checked").forEach((c) => {
      const node = parsedSubData.nodes[Number(c.dataset.idx)];
      if (node) selectedKeys.push(node.raw);
    });
    if (!selectedKeys.length) { showBanner("Выберите хотя бы один узел галочкой.", true); return; }

    btnBatchRun.disabled = true;
    btnSandboxRun.disabled = true;
    if (btnTestScope) btnTestScope.disabled = true;
    batchMatrixWrap.hidden = true;
    termClear();
    termSetState("running", `BATCH (${selectedKeys.length})`);
    hideBanner();
    try {
      await consumeSseStream("/api/sandbox/batch/stream", {
        raw_keys: selectedKeys,
        provider_name: sandboxLabel.value.trim() || parsedSubData.provider_name || "Demo VPN",
        target_scope: sandboxScope ? sandboxScope.value : "full",
        has_routing_rules: Boolean(parsedSubData.has_routing_rules),
        online_reputation: chkSandboxOnline.checked,
        run_speed_test: chkSandboxSpeed.checked,
        price_amount: parsePriceVal(sandboxPrice),
        price_currency: sandboxCurrency.value,
      });
      await Promise.all([loadArena(), loadStatus()]);
    } catch (err) {
      termPrint("fail", "BATCH", err.message);
      termSetState("error", "BATCH FAIL");
      showBanner(`Ошибка мульти-аудита: ${err.message}`, true);
    } finally {
      btnBatchRun.disabled = false;
      btnSandboxRun.disabled = false;
      if (btnTestScope) btnTestScope.disabled = false;
    }
  });

  btnDownloadXray.addEventListener("click", async () => {
    btnDownloadXray.disabled = true;
    termPrint("info", "CORE", "Скачивание официального XTLS/Xray-core (MPL-2.0)...");
    try {
      const resp = await fetch("/api/sandbox/download-xray", { method: "POST" });
      const data = await resp.json();
      if (!data.ok) throw new Error(data.error || "Ошибка загрузки");
      termPrint("ok", "CORE", `Xray-core ${data.version} установлен: ${data.path}`);
      showBanner(`Xray-core ${data.version} установлен в bin/.`);
      await loadStatus();
    } catch (err) {
      termPrint("fail", "CORE", err.message);
      showBanner(`Ошибка загрузки Xray-core: ${err.message}`, true);
    } finally {
      btnDownloadXray.disabled = false;
    }
  });

  // --- Profile Launcher ---
  btnRefreshProfiles.addEventListener("click", loadProfilesStatus);
  btnLaunchProfile.addEventListener("click", async () => {
    btnLaunchProfile.disabled = true;
    const eng = profEngine.value;
    termPrint("info", "PROFILE", `Запуск/создание профиля (${eng}) под ${profPlatform.value} [${profCountry.value}]...`);
    try {
      const resp = await fetch("/api/profiles/launch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          engine: eng,
          name: profName.value.trim() || "CleanProfile",
          country: profCountry.value,
          platform_id: profPlatform.value,
          target_url: profUrl.value.trim() || null,
          proxy_url: profProxy.value.trim() || null,
        }),
      });
      const data = await resp.json();
      if (!data.ok) {
        termPrint("warn", "PROFILE", data.error || "Ошибка");
        showBanner(data.error || "Не удалось запустить профиль.", true);
      } else {
        termPrint("ok", "PROFILE", data.message);
        showBanner(data.message);
        await loadProfilesStatus();
      }
    } catch (err) {
      termPrint("fail", "PROFILE", err.message);
      showBanner(`Ошибка профиля: ${err.message}`, true);
    } finally {
      btnLaunchProfile.disabled = false;
    }
  });

  // --- DB Update & Copy AI ---
  btnUpdateDb.addEventListener("click", async () => {
    btnUpdateDb.disabled = true;
    termSetState("running", "UPDATING DB");
    termPrint("info", "DB", "Обновление локальных баз X4BNet VPN/DC, SecOps Tor, FFraud ASN...");
    try {
      const p = inputProxy.value.trim();
      const url = p ? `/api/db/update?proxy=${encodeURIComponent(p)}` : "/api/db/update";
      const resp = await fetch(url, { method: "POST" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      for (const [k, info] of Object.entries(data.results)) {
        termPrint(info.ok ? "ok" : "fail", "DB", `${k}: ${info.ok ? `${info.lines} записей` : info.error}`);
      }
      termSetState("done", "DB UPDATED");
      await loadStatus();
    } catch (err) {
      termPrint("fail", "DB", err.message);
      termSetState("error", "DB ERROR");
      showBanner(`Ошибка обновления баз: ${err.message}`, true);
    } finally {
      btnUpdateDb.disabled = false;
    }
  });

  btnCopyAi.addEventListener("click", async () => {
    if (!lastPayload) return;
    const text = chkMask.checked ? lastPayload.ai_markdown_masked : lastPayload.ai_markdown_full;
    try {
      await navigator.clipboard.writeText(text);
      const prev = btnCopyAi.textContent;
      btnCopyAi.textContent = "Скопировано";
      termPrint("ok", "CLIP", "Отчёт для нейросети скопирован в буфер обмена");
      setTimeout(() => { btnCopyAi.textContent = prev; }, 1600);
    } catch (_) {
      showBanner("Не удалось скопировать в буфер обмена.", true);
    }
  });

  chkMask.addEventListener("change", () => {
    if (lastPayload) renderReport(lastPayload);
    renderArena();
  });

  loadStatus();
  loadArena();
})();
