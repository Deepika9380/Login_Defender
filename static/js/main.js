/**
 * Shared UI interactions: responsive popover navbar, password unmasking,
 * backend-synced 15-minute lockout countdown timer, and dev context override toggle.
 */
(function () {
  "use strict";

  // 1. Responsive Navbar (inline when wide, native popover when narrow)
  const header = document.getElementById("site-header");
  const inner = document.getElementById("header-inner");
  const menu = document.getElementById("site-menu");

  if (header && inner && menu) {
    let lastNarrowWidth = 0;

    function updateNavLayout() {
      const wasOpen =
        menu.matches(":popover-open") || menu.classList.contains(":popover-open");
      const isWide = header.classList.contains("is-wide");

      if (!isWide && inner.clientWidth <= lastNarrowWidth) {
        return;
      }

      header.classList.add("is-measuring", "is-wide");
      menu.removeAttribute("popover");

      const fitsInline = inner.scrollWidth <= inner.clientWidth + 1;

      if (fitsInline) {
        header.classList.add("is-wide");
        menu.removeAttribute("popover");
      } else {
        lastNarrowWidth = inner.clientWidth;
        header.classList.remove("is-wide");
        menu.setAttribute("popover", "auto");
        if (wasOpen && typeof menu.showPopover === "function") {
          try {
            menu.showPopover();
          } catch (_err) {
            // Ignore if popover API not active
          }
        }
      }

      requestAnimationFrame(() => {
        header.classList.remove("is-measuring");
      });
    }

    if (typeof ResizeObserver === "function") {
      const ro = new ResizeObserver(updateNavLayout);
      ro.observe(header);
      ro.observe(menu);
    } else {
      window.addEventListener("resize", updateNavLayout);
    }
    updateNavLayout();
  }

  // 2. Accessible Password Visibility Toggles
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;

      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      btn.setAttribute("aria-pressed", String(isHidden));
      btn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
      btn.textContent = isHidden ? "Hide" : "Show";
    });
  });

  // 3. Collapsible Context Override Panel on Login Page
  const labToggle = document.getElementById("toggle-lab-context");
  const labPanel = document.getElementById("lab-context-panel");
  if (labToggle && labPanel) {
    labToggle.addEventListener("click", () => {
      const isExpanded = labToggle.getAttribute("aria-expanded") === "true";
      labToggle.setAttribute("aria-expanded", String(!isExpanded));
      labPanel.hidden = isExpanded;
    });
  }

  // 4. Backend-Synced Lockout Countdown Timer & Auto-Restore
  const lockoutPanel = document.getElementById("lockout-panel");
  const countdownEl = document.getElementById("lockout-countdown");
  const loginForm = document.getElementById("login-form");
  const usernameInput = document.getElementById("username");
  const passwordInput = document.getElementById("password");
  const submitBtn = document.getElementById("login-submit-btn");

  if (loginForm) {
    loginForm.addEventListener("submit", (e) => {
      if (loginForm.dataset.submitting === "true") {
        e.preventDefault();
        return;
      }
      loginForm.dataset.submitting = "true";
      if (submitBtn) {
        setTimeout(() => {
          submitBtn.disabled = true;
        }, 0);
      }
    });
  }

  if (lockoutPanel && countdownEl) {
    const lockedUntilMs = Date.parse(lockoutPanel.getAttribute("data-locked-until") || "");
    const serverNowMs = Date.parse(lockoutPanel.getAttribute("data-server-now") || "");
    const serverDriftMs = Number.isFinite(serverNowMs) ? serverNowMs - Date.now() : 0;

    function formatMMSS(totalSeconds) {
      const mins = Math.floor(totalSeconds / 60);
      const secs = totalSeconds % 60;
      return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
    }

    function restoreLoginForm() {
      lockoutPanel.hidden = true;
      if (loginForm) loginForm.hidden = false;
      if (usernameInput) {
        usernameInput.disabled = false;
        usernameInput.focus();
      }
      if (passwordInput) passwordInput.disabled = false;
      if (submitBtn) submitBtn.disabled = false;
    }

    let timerId = null;
    let checkingExpiry = false;

    async function tick() {
      if (!Number.isFinite(lockedUntilMs)) return;
      const estimatedServerNow = Date.now() + serverDriftMs;
      const remainingSec = Math.max(0, Math.ceil((lockedUntilMs - estimatedServerNow) / 1000));
      countdownEl.textContent = formatMMSS(remainingSec);

      if (remainingSec <= 0 && !checkingExpiry) {
        checkingExpiry = true;
        try {
          const resp = await fetch("/api/lockout-status", { headers: { Accept: "application/json" } });
          if (resp.ok) {
            const data = await resp.json();
            if (!data.locked) {
              if (timerId) clearInterval(timerId);
              restoreLoginForm();
              return;
            }
          }
        } catch (_err) {
          // Retry on next tick if transient network issue
        }
        checkingExpiry = false;
      }
    }

    tick();
    timerId = setInterval(tick, 1000);
  }
})();
