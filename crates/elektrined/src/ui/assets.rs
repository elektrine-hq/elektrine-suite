pub(super) const GEIST_LATIN_WOFF2: &[u8] = include_bytes!("fonts/Geist-latin.woff2");
pub(super) const GEIST_MONO_LATIN_WOFF2: &[u8] = include_bytes!("fonts/GeistMono-latin.woff2");
pub(super) const GEIST_PIXEL_LATIN_WOFF2: &[u8] = include_bytes!("fonts/GeistPixel-latin.woff2");

pub(super) const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" fill="#0c0f14"/><path transform="translate(5 7.25) scale(0.75)" d="M15.872 0V38.784L55.168 21.248V0H71.168V31.616L31.744 49.152H71.168V65.152H0V0H15.872Z" fill="#dce6f0"/></svg>"##;

pub(super) const THEME_JS: &str = r##"(function () {
  "use strict";
  var STORAGE_KEY = "elektrine:theme";
  var DARK_BG = "#0c0f14";
  var LIGHT_BG = "#f5f7fa";

  function themeMode() {
    return document.documentElement.dataset.themeMode || "";
  }

  function storedTheme() {
    try {
      var v = window.localStorage.getItem(STORAGE_KEY);
      return v === "light" || v === "dark" ? v : null;
    } catch (_e) {
      return null;
    }
  }

  function systemTheme() {
    return typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: light)").matches
      ? "light"
      : "dark";
  }

  function currentTheme() {
    var t = document.documentElement.dataset.theme;
    return t === "light" || t === "dark" ? t : systemTheme();
  }

  function syncControls(theme) {
    var mode = themeMode();
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta && mode !== "custom") {
      meta.setAttribute("content", theme === "light" ? LIGHT_BG : DARK_BG);
    }
    var next = theme === "light" ? "dark" : "light";
    var label = "Use " + next + " theme";
    var btns = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute("aria-label", label);
      btns[i].setAttribute("title", label);
    }
  }

  function applyTheme(theme, persist) {
    var mode = themeMode();
    if (mode === "custom") {
      syncControls(currentTheme());
      return;
    }
    var resolved = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = resolved;
    if (persist) {
      try {
        window.localStorage.setItem(STORAGE_KEY, resolved);
      } catch (_e) {}
    }
    syncControls(resolved);
    if (typeof window.CustomEvent === "function") {
      window.dispatchEvent(
        new CustomEvent("elektrine:theme-changed", { detail: { theme: resolved } })
      );
    }
  }

  (function bootTheme() {
    var mode = themeMode();
    if (mode === "custom") {
      syncControls(currentTheme());
    } else if (mode === "light" || mode === "dark") {
      applyTheme(mode, false);
    } else if (mode === "system") {
      applyTheme(systemTheme(), false);
    } else {
      applyTheme(storedTheme() || systemTheme(), false);
    }
  })();

  document.addEventListener("DOMContentLoaded", function () {
    syncControls(currentTheme());
  });

  document.addEventListener("click", function (ev) {
    if (themeMode() === "custom") return;
    var toggle = ev.target && ev.target.closest ? ev.target.closest("[data-theme-toggle]") : null;
    if (!toggle) return;
    ev.preventDefault();
    applyTheme(currentTheme() === "light" ? "dark" : "light", !themeMode());
  });

  if (typeof window.matchMedia === "function") {
    var mq = window.matchMedia("(prefers-color-scheme: light)");
    if (mq && typeof mq.addEventListener === "function") {
      mq.addEventListener("change", function () {
        var mode = themeMode();
        if (mode === "system" || (!mode && !storedTheme())) {
          applyTheme(systemTheme(), false);
        }
      });
    }
  }
})();
"##;

pub(super) const GRID_JS: &str = r#"(function () {
  "use strict";
  document.addEventListener("click", function (e) {
    var btn = e.target && e.target.closest ? e.target.closest("[data-copy-target]") : null;
    if (!btn) return;
    var targetId = btn.getAttribute("data-copy-target");
    var input = targetId ? document.getElementById(targetId) : null;
    if (!input) return;
    var val = input.value || "";
    function flash() {
      var orig = btn.getAttribute("data-orig-label") || btn.textContent || "Copy";
      btn.setAttribute("data-orig-label", orig);
      btn.textContent = "Copied";
      btn.classList.add("copy-flash");
      clearTimeout(btn._copyTimer);
      btn._copyTimer = setTimeout(function () {
        btn.classList.remove("copy-flash");
        btn.textContent = orig;
      }, 2000);
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(val).then(flash).catch(function () {
        input.select();
        try { if (document.execCommand("copy")) flash(); } catch (_err) {}
      });
    } else {
      input.select();
      try { if (document.execCommand("copy")) flash(); } catch (_err) {}
    }
  });

  function hasFinePointer() {
    if (typeof window.matchMedia !== "function") return true;
    if (window.matchMedia("(any-pointer: fine)").matches) return true;
    if (window.matchMedia("(pointer: fine)").matches) return true;
    return false;
  }

  function isFinePointerEvent(e) {
    return !e || e.pointerType !== "touch";
  }

  if (!hasFinePointer()) return;
  var overlay = document.getElementById("cursor-glow-overlay");
  if (!overlay) return;

  var OFFSCREEN = -1000;
  var BASE_RADIUS = 300;
  var RADIUS_BOOST = 110;
  var GRID_CELL_W = 180;
  var GRID_CELL_H = 312;
  var MARK_HALF_W = 270;
  var MARK_INSET_X = 90;
  var MARK_EXTENT_X = 390;
  var MARK_EXTENT_Y = 260;
  var CAPTURE_PASSIVE = { passive: true, capture: true };
  var PASSIVE = { passive: true };

  var rafId = null;
  var state = {
    targetX: OFFSCREEN,
    targetY: OFFSCREEN,
    lastX: OFFSCREEN,
    lastY: OFFSCREEN,
    currentX: OFFSCREEN,
    currentY: OFFSCREEN,
    velocity: 0,
    radius: BASE_RADIUS,
    opacity: 0,
    hovering: false
  };

  function clamp(v, min, max) {
    return Math.min(max, Math.max(min, v));
  }

  function setVar(name, value) {
    overlay.style.setProperty(name, String(value));
  }

  function syncHeaderClip() {
    if (!overlay) return;
    var hdr = document.querySelector("header");
    if (hdr && typeof hdr.offsetHeight === "number" && hdr.offsetHeight > 0) {
      setVar("--top-chrome-height", hdr.offsetHeight + "px");
    }
  }

  function placeHiddenMark() {
    if (!overlay) return;
    var width = overlay.clientWidth;
    var height = overlay.clientHeight;
    var half = width / 2;
    var minCol = Math.ceil((MARK_HALF_W - MARK_INSET_X - half) / GRID_CELL_W);
    var maxCol = Math.floor((half + MARK_HALF_W - MARK_EXTENT_X) / GRID_CELL_W);
    var maxRow = Math.floor((height - MARK_EXTENT_Y) / GRID_CELL_H);
    if (maxCol < minCol || maxRow < 0) return;
    setVar("--hidden-mark-col", minCol + Math.floor(Math.random() * (maxCol - minCol + 1)));
    setVar("--hidden-mark-row", Math.floor(Math.random() * (maxRow + 1)));
  }

  function ensureOverlay() {
    if (overlay && overlay.isConnected !== false) return overlay;
    var next = document.getElementById("cursor-glow-overlay");
    if (!next) {
      overlay = null;
      return null;
    }
    var changed = next !== overlay;
    overlay = next;
    if (changed) {
      syncHeaderClip();
      placeHiddenMark();
    }
    return overlay;
  }

  function applyState() {
    if (!ensureOverlay()) return;
    setVar("--cursor-x", state.currentX.toFixed(2) + "px");
    setVar("--cursor-y", state.currentY.toFixed(2) + "px");
    setVar("--cursor-radius", state.radius.toFixed(2) + "px");
    setVar("--cursor-opacity", state.opacity.toFixed(3));
  }

  function tick() {
    if (!ensureOverlay()) {
      rafId = null;
      return;
    }
    var reduced = typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var radiusLerp = reduced ? 1 : 0.2;
    var opacityLerp = reduced ? 1 : state.hovering ? 0.32 : 0.14;

    if (state.targetX !== OFFSCREEN && state.targetY !== OFFSCREEN) {
      state.currentX = state.targetX;
      state.currentY = state.targetY;
    }

    var targetRadius = BASE_RADIUS + clamp(state.velocity * 2, 0, RADIUS_BOOST);
    state.radius += (targetRadius - state.radius) * radiusLerp;
    state.velocity *= reduced ? 0 : 0.82;

    var targetOpacity = state.hovering ? 1 : 0;
    state.opacity += (targetOpacity - state.opacity) * opacityLerp;

    applyState();

    var settled =
      Math.abs(state.targetX - state.currentX) < 0.01 &&
      Math.abs(state.targetY - state.currentY) < 0.01 &&
      Math.abs(targetOpacity - state.opacity) < 0.008 &&
      Math.abs(targetRadius - state.radius) < 0.5;

    if (settled) {
      state.opacity = targetOpacity;
      state.radius = targetRadius;
      if (!state.hovering) {
        state.currentX = OFFSCREEN;
        state.currentY = OFFSCREEN;
        state.targetX = OFFSCREEN;
        state.targetY = OFFSCREEN;
        state.velocity = 0;
        state.radius = BASE_RADIUS;
      }
      applyState();
      rafId = null;
      return;
    }
    rafId = requestAnimationFrame(tick);
  }

  function ensureFrame() {
    if (!rafId) rafId = requestAnimationFrame(tick);
  }

  function activateAt(x, y, vel) {
    if (!ensureOverlay()) return;
    if (typeof x !== "number" || typeof y !== "number" || isNaN(x) || isNaN(y)) return;
    if (state.targetX !== OFFSCREEN && state.targetY !== OFFSCREEN) {
      state.velocity = Math.max(vel, Math.hypot(x - state.targetX, y - state.targetY));
    } else {
      state.velocity = vel;
    }
    state.targetX = x;
    state.targetY = y;
    state.lastX = x;
    state.lastY = y;
    state.hovering = true;
    state.currentX = x;
    state.currentY = y;
    applyState();
    ensureFrame();
  }

  function handleMove(e) {
    if (!isFinePointerEvent(e)) return;
    var vel = state.targetX !== OFFSCREEN && state.targetY !== OFFSCREEN
      ? Math.hypot(e.clientX - state.targetX, e.clientY - state.targetY)
      : 0;
    activateAt(e.clientX, e.clientY, vel);
  }

  function handleActivate(e) {
    if (!isFinePointerEvent(e)) return;
    activateAt(e.clientX, e.clientY, 0);
  }

  function handleWheel(e) {
    if (typeof e.clientX !== "number" || typeof e.clientY !== "number") return;
    if (e.clientX === 0 && e.clientY === 0) return;
    activateAt(e.clientX, e.clientY, 0);
  }

  function handleLeave() {
    state.hovering = false;
    ensureFrame();
  }

  function handleWindowMouseOut(e) {
    if (!e || (!e.relatedTarget && !e.toElement)) {
      state.hovering = false;
      ensureFrame();
    }
  }

  syncHeaderClip();
  placeHiddenMark();
  applyState();

  window.addEventListener("pointermove", handleMove, CAPTURE_PASSIVE);
  window.addEventListener("pointerdown", handleActivate, CAPTURE_PASSIVE);
  window.addEventListener("pointerover", handleActivate, CAPTURE_PASSIVE);
  window.addEventListener("wheel", handleWheel, CAPTURE_PASSIVE);
  window.addEventListener("mouseout", handleWindowMouseOut, PASSIVE);
  window.addEventListener("resize", syncHeaderClip, PASSIVE);
  document.addEventListener("mousemove", handleMove, CAPTURE_PASSIVE);
  document.addEventListener("mousedown", handleActivate, CAPTURE_PASSIVE);
  document.addEventListener("mouseenter", handleActivate, PASSIVE);
  document.addEventListener("mouseleave", handleLeave, PASSIVE);
  window.addEventListener("blur", handleLeave, PASSIVE);
  window.addEventListener("focus", function () {
    if (state.lastX !== OFFSCREEN && state.lastY !== OFFSCREEN) {
      activateAt(state.lastX, state.lastY, 0);
    }
  }, PASSIVE);
})();
"#;

pub(super) const LOGIN_JS: &str = r#"(function () {
  "use strict";
  var form = document.querySelector('form[action="/login/browser/start"]');
  if (!form || typeof window.fetch !== "function") return;
  var busy = false;
  function isPrivacyTarget() {
    if (form.getAttribute("data-privacy-mode") === "1") return true;
    var srvInput = form.querySelector('input[name="server_url"]');
    if (!srvInput || !srvInput.value) return false;
    try {
      var u = new URL(srvInput.value.trim());
      var h = (u.hostname || "").toLowerCase();
      return h === "onion" || h.endsWith(".onion") || h === "i2p" || h.endsWith(".i2p");
    } catch (_e) {
      return false;
    }
  }
  form.addEventListener("submit", function (ev) {
    if (busy) {
      ev.preventDefault();
      return;
    }
    var copyOnly = isPrivacyTarget();
    var approvalTab = null;
    if (!copyOnly && typeof window.open === "function") {
      try {
        approvalTab = window.open("about:blank", "_blank");
      } catch (_e) {
        approvalTab = null;
      }
      if (!approvalTab) {
        return;
      }
    }
    ev.preventDefault();
    busy = true;
    var body = new URLSearchParams(new FormData(form)).toString();
    fetch("/login/browser/start", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json"
      },
      body: body
    })
      .then(function (resp) {
        return resp.json().then(function (data) {
          return { ok: resp.ok, data: data };
        });
      })
      .then(function (res) {
        if (res.ok && res.data && res.data.connect_url) {
          if (res.data.copy_only || copyOnly) {
            if (approvalTab) {
              try { approvalTab.close(); } catch (_e) {}
            }
          } else if (approvalTab) {
            try { approvalTab.opener = null; } catch (_e) {}
            approvalTab.location.replace(res.data.connect_url);
          }
          window.location.assign(res.data.redirect || "/login/browser");
        } else {
          if (approvalTab) {
            try { approvalTab.close(); } catch (_e) {}
          }
          var msg = encodeURIComponent((res.data && res.data.error) || "Failed to start browser sign-in.");
          window.location.assign("/login?error=" + msg);
        }
      })
      .catch(function () {
        if (approvalTab) {
          try { approvalTab.close(); } catch (_e) {}
        }
        busy = false;
        form.submit();
      });
  });
})();
"#;

pub(super) const PAIRING_JS: &str = r#"(function () {
  "use strict";
  var secondsLeft = null;
  var secNode = document.getElementById("pairing-seconds-left");
  var errBox = document.getElementById("pairing-error-box");
  if (secNode) {
    var parsed = parseInt(secNode.textContent || "", 10);
    if (!isNaN(parsed)) secondsLeft = parsed;
  }

  function renderNotice(err) {
    if (!errBox) return;
    errBox.textContent = "";
    if (!err) return;
    var div = document.createElement("div");
    if (err.indexOf("automatically retrying") !== -1) {
      div.className = "notice notice-warn";
      div.textContent = err;
    } else {
      div.className = "notice notice-err";
      div.textContent = "Connection issue: " + err;
    }
    errBox.appendChild(div);
  }

  var tickTimer = setInterval(function () {
    if (secondsLeft !== null && secondsLeft > 0) {
      secondsLeft -= 1;
      if (secNode) secNode.textContent = String(secondsLeft);
    }
  }, 1000);

  var inFlight = false;
  var pollTimer = setInterval(function () {
    if (inFlight) return;
    inFlight = true;
    fetch("/login/browser/status", {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store"
    })
      .then(function (resp) {
        if (!resp.ok) return null;
        return resp.json();
      })
      .then(function (data) {
        inFlight = false;
        if (!data) return;
        if (data.state === "completed") {
          clearInterval(pollTimer);
          clearInterval(tickTimer);
          window.location.replace("/?paired=1");
          return;
        }
        if (data.state === "expired") {
          clearInterval(pollTimer);
          clearInterval(tickTimer);
          var msg = encodeURIComponent(data.error || "Browser pairing expired.");
          window.location.replace("/login?error=" + msg);
          return;
        }
        if (data.state === "idle") {
          clearInterval(pollTimer);
          clearInterval(tickTimer);
          window.location.replace("/login");
          return;
        }
        if (typeof data.seconds_left === "number") {
          secondsLeft = data.seconds_left;
          if (secNode) secNode.textContent = String(secondsLeft);
        }
        renderNotice(data.error || null);
      })
      .catch(function () {
        inFlight = false;
      });
  }, 2000);
})();
"#;

pub(super) const STATUS_JS: &str = r#"(function () {
  "use strict";
  var summaryEl = document.getElementById("sync-summary-line");
  var bannerBox = document.getElementById("sync-banner");
  if (!summaryEl) return;

  var remainingCooldown = null;
  var lastData = null;
  var inFlight = false;

  function formatSummary(data, cdSecs) {
    var ic = typeof data.inbox_count === "number" ? data.inbox_count : 0;
    var dc = typeof data.dav_count === "number" ? data.dav_count : 0;
    var statusText = data.last_sync_status || "Idle";
    if (data.sync_in_progress) {
      statusText = "Syncing...";
    } else if (cdSecs && cdSecs > 0) {
      statusText = "Paused for server rate limit (auto-syncing in " + cdSecs + "s)";
    }
    return "Last sync: " + statusText + " \u00b7 " + ic + " messages \u00b7 " + dc + " items";
  }

  function updateBanner(data, cdSecs) {
    if (!bannerBox) return;
    if (cdSecs && cdSecs > 0) {
      bannerBox.textContent = "";
      var warn = document.createElement("div");
      warn.className = "notice notice-warn";
      warn.textContent = "Paused for server rate limit - automatic sync will resume in " + cdSecs + "s.";
      bannerBox.appendChild(warn);
      return;
    }
    if (data.last_sync_error) {
      bannerBox.textContent = "";
      var err = document.createElement("div");
      err.className = "notice notice-err";
      err.textContent = "Sync error: " + data.last_sync_error;
      bannerBox.appendChild(err);
      return;
    }
    if (data.last_sync_version > 0) {
      var hasTransientBanner = bannerBox.querySelector(".notice-warn, .notice-err");
      if (hasTransientBanner) {
        bannerBox.textContent = "";
        if (window.history && typeof window.history.replaceState === "function" && window.location.search) {
          window.history.replaceState(null, "", window.location.pathname);
        }
      }
    }
  }

  setInterval(function () {
    if (remainingCooldown !== null && remainingCooldown > 0) {
      remainingCooldown -= 1;
      if (lastData) {
        summaryEl.textContent = formatSummary(lastData, remainingCooldown);
        updateBanner(lastData, remainingCooldown);
      }
      if (remainingCooldown === 0) {
        pollNow();
      }
    }
  }, 1000);

  function pollNow() {
    if (inFlight || document.hidden) return;
    inFlight = true;
    fetch("/status.json", {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store"
    })
      .then(function (resp) {
        if (!resp.ok) return null;
        return resp.json();
      })
      .then(function (data) {
        inFlight = false;
        if (!data) return;
        lastData = data;
        remainingCooldown =
          typeof data.rate_limit_remaining_secs === "number" && data.rate_limit_remaining_secs > 0
            ? data.rate_limit_remaining_secs
            : null;
        summaryEl.textContent = formatSummary(data, remainingCooldown);
        updateBanner(data, remainingCooldown);
        var ktBadge = document.getElementById("kt-status-badge");
        var ktDetail = document.getElementById("kt-detail-text");
        if (ktBadge) {
          if (!data.kt_configured) {
            ktBadge.className = "badge";
            ktBadge.textContent = "KT Unpinned";
          } else if (data.kt_verified) {
            ktBadge.className = "badge badge-ok";
            ktBadge.textContent = "KT Verified (" + (typeof data.kt_tree_size === "number" ? data.kt_tree_size : 0) + ")";
          } else {
            ktBadge.className = "badge badge-warn";
            ktBadge.textContent = "KT Pending";
          }
        }
        if (ktDetail) {
          if (!data.kt_configured) {
            ktDetail.textContent = "Not configured (set --kt-public-key)";
          } else if (data.kt_verified) {
            ktDetail.textContent = "Verified (size " + (typeof data.kt_tree_size === "number" ? data.kt_tree_size : 0) + ")";
          } else {
            ktDetail.textContent = "Pending checkpoint verification";
          }
        }
      })
      .catch(function () {
        inFlight = false;
      });
  }

  setInterval(pollNow, 3000);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) pollNow();
  });
})();
"#;
