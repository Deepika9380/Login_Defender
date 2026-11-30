/**
 * Admin Security Operations Dashboard controller:
 * - Fetches live SQLite telemetry from /api/dashboard
 * - Renders KPIs, HTML5 Canvas timeline & risk donut charts, signal bars
 * - Manages Account Lockouts, Failed Login History, Suspicious Activities, Admin Email Logs
 * - Manages Alerts, IP & device trust toggles, Activity Detail inspection, and Live Simulator
 */
(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  const elements = {
    totalLogins: document.getElementById("kpi-total-logins"),
    successfulLogins: document.getElementById("kpi-successful-logins"),
    failedLogins: document.getElementById("kpi-failed-logins"),
    suspiciousLogins: document.getElementById("kpi-suspicious-logins"),
    lockedAccounts: document.getElementById("kpi-locked-accounts"),
    openAlerts: document.getElementById("kpi-open-alerts"),
    avgRisk: document.getElementById("kpi-avg-risk"),
    alertsContainer: document.getElementById("alerts-container"),
    activityTbody: document.getElementById("activity-tbody"),
    lockoutsTbody: document.getElementById("locked-accounts-tbody"),
    registeredUsersTbody: document.getElementById("registered-users-tbody"),
    failedStreaksTbody: document.getElementById("failed-streaks-tbody"),
    failedHistoryTbody: document.getElementById("failed-history-tbody"),
    suspiciousHistoryTbody: document.getElementById("suspicious-history-tbody"),
    notificationsTbody: document.getElementById("notifications-tbody"),
    ipsTbody: document.getElementById("tracked-ips-tbody"),
    devicesTbody: document.getElementById("tracked-devices-tbody"),
    signalBars: document.getElementById("signal-bars"),
    timelineCanvas: document.getElementById("timeline-chart"),
    donutCanvas: document.getElementById("risk-donut-chart"),
    filterForm: document.getElementById("activity-filter-form"),
    filterSearch: document.getElementById("filter-search"),
    filterStatus: document.getElementById("filter-status"),
    filterRisk: document.getElementById("filter-risk"),
    alertStatusFilter: document.getElementById("alert-status-filter"),
    resetFiltersBtn: document.getElementById("reset-filters-btn"),
    refreshBtn: document.getElementById("refresh-dashboard-btn"),
    detailsDialog: document.getElementById("attempt-details-dialog"),
    closeDetailsBtn: document.getElementById("close-details-btn"),
    detailsBody: document.getElementById("attempt-details-body"),
    simDialog: document.getElementById("simulator-dialog"),
    openSimBtn: document.getElementById("open-simulator-btn"),
    closeSimBtn: document.getElementById("close-simulator-btn"),
    simForm: document.getElementById("simulator-form"),
    simOutput: document.getElementById("sim-output"),
  };

  let lastData = null;

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function addEmptyRow(tbody, colSpan, message) {
    const tr = createEl("tr");
    const td = createEl("td", "empty-cell", message);
    td.colSpan = colSpan;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  // Account Management Tabs
  document.querySelectorAll("[data-mgmt-tab]").forEach((tabBtn) => {
    tabBtn.addEventListener("click", () => {
      const target = tabBtn.getAttribute("data-mgmt-tab");
      document.querySelectorAll("[data-mgmt-tab]").forEach((b) => {
        const active = b === tabBtn;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", String(active));
      });
      document.querySelectorAll(".mgmt-panel").forEach((panel) => {
        panel.hidden = panel.id !== `mgmt-panel-${target}`;
      });
    });
  });

  async function fetchDashboard() {
    const params = new URLSearchParams({
      search: elements.filterSearch ? elements.filterSearch.value.trim() : "",
      status: elements.filterStatus ? elements.filterStatus.value : "ALL",
      risk_level: elements.filterRisk ? elements.filterRisk.value : "ALL",
      alert_status: elements.alertStatusFilter ? elements.alertStatusFilter.value : "ALL",
      limit: "35",
    });

    try {
      const resp = await fetch(`/api/dashboard?${params.toString()}`, {
        headers: { Accept: "application/json" },
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      lastData = data;
      renderAll(data);
    } catch (err) {
      if (elements.activityTbody) {
        elements.activityTbody.replaceChildren();
        addEmptyRow(elements.activityTbody, 8, `Failed to load telemetry: ${err.message}`);
      }
    }
  }

  function renderAll(data) {
    renderKpis(data.kpis);
    renderLockouts(data.lockouts || []);
    renderRegisteredUsers(data.registered_users || []);
    renderFailedStreaks(data.failed_streaks || []);
    renderFailedHistory(data.failed_history || []);
    renderSuspiciousHistory(data.suspicious_history || []);
    renderNotifications(data.notifications || []);
    renderAlerts(data.alerts || []);
    renderActivityTable(data.recent_attempts || []);
    renderTrackedIps(data.tracked_ips || []);
    renderTrackedDevices(data.tracked_devices || []);
    renderSignalBars(data.charts.signal_counts || {});
    drawTimelineChart(data.charts.timeline || []);
    drawRiskDonutChart(data.charts.risk_distribution || {});
  }

  function renderKpis(kpis) {
    elements.totalLogins.textContent = kpis.total_logins;
    elements.successfulLogins.textContent = kpis.successful_logins;
    elements.failedLogins.textContent = kpis.failed_logins;
    elements.suspiciousLogins.textContent = kpis.suspicious_logins;
    elements.lockedAccounts.textContent = kpis.locked_accounts;
    elements.openAlerts.textContent = kpis.open_alerts;
    elements.avgRisk.textContent = kpis.avg_risk_score;
  }

  function renderLockouts(lockouts) {
    elements.lockoutsTbody.replaceChildren();
    if (!lockouts.length) {
      addEmptyRow(elements.lockoutsTbody, 7, "No account lockout events recorded.");
      return;
    }

    lockouts.forEach((lk) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "", lk.username));

      const ipTd = createEl("td");
      ipTd.appendChild(createEl("code", "", lk.ip_address));
      tr.appendChild(ipTd);

      tr.appendChild(createEl("td", "", `${lk.failed_attempts_count} / 5`));
      tr.appendChild(createEl("td", "small-text", lk.locked_at));
      tr.appendChild(createEl("td", "small-text", lk.locked_until));

      const statusTd = createEl("td");
      if (lk.is_active) {
        statusTd.appendChild(createEl("span", "badge badge-danger", "LOCKED"));
      } else {
        statusTd.appendChild(
          createEl("span", "badge badge-safe", lk.unlock_reason === "MANUAL_ADMIN_UNLOCK" ? "UNLOCKED" : "EXPIRED")
        );
      }
      tr.appendChild(statusTd);

      const actTd = createEl("td");
      if (lk.is_active) {
        const unlockBtn = createEl("button", "btn btn-primary btn-sm", "Unlock Account");
        unlockBtn.type = "button";
        unlockBtn.addEventListener("click", async () => {
          const resp = await fetch(`/api/lockouts/${lk.id}/unlock`, {
            method: "POST",
            headers: { "X-CSRF-Token": csrfToken },
          });
          if (resp.ok) await fetchDashboard();
        });
        actTd.appendChild(unlockBtn);
      } else {
        actTd.appendChild(createEl("span", "small-text muted-text", lk.unlocked_at || "Cleared"));
      }
      tr.appendChild(actTd);
      elements.lockoutsTbody.appendChild(tr);
    });
  }

  function renderRegisteredUsers(users) {
    if (!elements.registeredUsersTbody) return;
    elements.registeredUsersTbody.replaceChildren();
    if (!users.length) {
      addEmptyRow(elements.registeredUsersTbody, 6, "No registered users found.");
      return;
    }

    users.forEach((u) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "", u.username));
      tr.appendChild(createEl("td", "small-text", u.email));

      const roleTd = createEl("td");
      roleTd.appendChild(
        createEl("span", `badge ${u.role === "admin" ? "badge-info" : "badge-neutral"}`, u.role.toUpperCase())
      );
      tr.appendChild(roleTd);

      tr.appendChild(createEl("td", "small-text", u.last_attempt || "No attempts yet"));

      const statusTd = createEl("td");
      if (u.active_lockout_id) {
        statusTd.appendChild(createEl("span", "badge badge-danger", `LOCKED until ${u.locked_until}`));
      } else {
        statusTd.appendChild(createEl("span", "badge badge-safe", "ACTIVE"));
      }
      tr.appendChild(statusTd);

      const actTd = createEl("td");
      if (u.active_lockout_id) {
        const unlockBtn = createEl("button", "btn btn-primary btn-sm", "Unlock Account");
        unlockBtn.type = "button";
        unlockBtn.addEventListener("click", async () => {
          const resp = await fetch(`/api/lockouts/${u.active_lockout_id}/unlock`, {
            method: "POST",
            headers: { "X-CSRF-Token": csrfToken },
          });
          if (resp.ok) await fetchDashboard();
        });
        actTd.appendChild(unlockBtn);
      } else {
        actTd.appendChild(createEl("span", "small-text muted-text", "OK"));
      }
      tr.appendChild(actTd);

      elements.registeredUsersTbody.appendChild(tr);
    });
  }

  function renderFailedStreaks(streaks) {
    elements.failedStreaksTbody.replaceChildren();
    if (!streaks.length) {
      addEmptyRow(elements.failedStreaksTbody, 6, "No failed login attempt counters recorded.");
      return;
    }

    streaks.forEach((st) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "", st.username));
      const ipTd = createEl("td");
      ipTd.appendChild(createEl("code", "", st.ip_address));
      tr.appendChild(ipTd);
      tr.appendChild(createEl("td", "", `${st.attempt_count} / 5`));
      tr.appendChild(createEl("td", "small-text", st.last_failed_at));

      const stateTd = createEl("td");
      stateTd.appendChild(
        createEl("span", `badge ${st.is_active ? "badge-warn" : "badge-neutral"}`, st.is_active ? "Active Streak" : "Reset")
      );
      tr.appendChild(stateTd);

      const actTd = createEl("td");
      if (st.is_active) {
        const resetBtn = createEl("button", "btn btn-ghost btn-sm", "Reset Counter");
        resetBtn.type = "button";
        resetBtn.addEventListener("click", async () => {
          const resp = await fetch(`/api/failed-attempts/${st.id}/reset`, {
            method: "POST",
            headers: { "X-CSRF-Token": csrfToken },
          });
          if (resp.ok) await fetchDashboard();
        });
        actTd.appendChild(resetBtn);
      } else {
        actTd.appendChild(createEl("span", "small-text muted-text", "Cleared"));
      }
      tr.appendChild(actTd);
      elements.failedStreaksTbody.appendChild(tr);
    });
  }

  function renderFailedHistory(rows) {
    elements.failedHistoryTbody.replaceChildren();
    if (!rows.length) {
      addEmptyRow(elements.failedHistoryTbody, 6, "No failed login attempts found.");
      return;
    }

    rows.forEach((row) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "", row.attempt_time));
      tr.appendChild(createEl("td", "", row.username));
      const ipTd = createEl("td");
      ipTd.appendChild(createEl("code", "", row.ip_address));
      tr.appendChild(ipTd);
      tr.appendChild(createEl("td", "", `${row.device_name} (${row.browser_name})`));
      tr.appendChild(createEl("td", "", `${row.failed_attempts_count ?? 0} / 5`));
      tr.appendChild(createEl("td", "small-text", row.reasons));
      elements.failedHistoryTbody.appendChild(tr);
    });
  }

  function renderSuspiciousHistory(rows) {
    elements.suspiciousHistoryTbody.replaceChildren();
    if (!rows.length) {
      addEmptyRow(elements.suspiciousHistoryTbody, 7, "No suspicious login activities recorded.");
      return;
    }

    rows.forEach((row) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "", row.attempt_time));
      tr.appendChild(createEl("td", "", row.username));

      const statusTd = createEl("td");
      statusTd.appendChild(
        createEl("span", `status-pill ${row.status === "SUCCESS" ? "status-success" : "status-failed"}`, row.status)
      );
      tr.appendChild(statusTd);

      const ipTd = createEl("td");
      ipTd.appendChild(createEl("code", "", row.ip_address));
      tr.appendChild(ipTd);
      tr.appendChild(createEl("td", "", row.device_name));

      const riskTd = createEl("td");
      riskTd.appendChild(
        createEl("span", `risk-pill risk-${row.risk_level.toLowerCase()}`, `${row.risk_level} (${row.risk_score})`)
      );
      tr.appendChild(riskTd);

      tr.appendChild(createEl("td", "small-text", row.reasons));
      elements.suspiciousHistoryTbody.appendChild(tr);
    });
  }

  function renderNotifications(rows) {
    elements.notificationsTbody.replaceChildren();
    if (!rows.length) {
      addEmptyRow(elements.notificationsTbody, 7, "No admin email notifications logged yet.");
      return;
    }

    rows.forEach((n) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "", n.created_at));

      const prioTd = createEl("td");
      prioTd.appendChild(
        createEl("span", `badge ${n.priority === "HIGH" ? "badge-danger" : "badge-info"}`, n.priority)
      );
      tr.appendChild(prioTd);

      tr.appendChild(createEl("td", "small-text", n.event_type));
      tr.appendChild(createEl("td", "", n.username));
      tr.appendChild(createEl("td", "small-text", n.recipient_email));
      tr.appendChild(createEl("td", "small-text", n.subject));

      const delTd = createEl("td");
      const cls =
        n.delivery_status === "SENT"
          ? "badge-safe"
          : n.delivery_status === "FAILED"
            ? "badge-danger"
            : "badge-warn";
      const badge = createEl("span", `badge ${cls}`, n.delivery_status);
      if (n.error_message) badge.title = n.error_message;
      delTd.appendChild(badge);
      tr.appendChild(delTd);

      elements.notificationsTbody.appendChild(tr);
    });
  }

  function renderAlerts(alerts) {
    elements.alertsContainer.replaceChildren();
    if (!alerts.length) {
      elements.alertsContainer.appendChild(
        createEl("p", "muted-text", "No security alerts match the selected filter.")
      );
      return;
    }

    alerts.forEach((alert) => {
      const card = createEl(
        "article",
        `alert-card severity-${alert.severity.toLowerCase()} status-${alert.status.toLowerCase()}`
      );

      const body = createEl("div");
      const meta = createEl("div", "alert-meta");
      meta.appendChild(
        createEl(
          "span",
          `risk-pill risk-${alert.severity === "HIGH" ? "high" : "medium"}`,
          `${alert.severity} (${alert.risk_score}/100)`
        )
      );
      meta.appendChild(createEl("strong", "", alert.title));
      meta.appendChild(createEl("span", "badge badge-neutral", alert.status));
      body.appendChild(meta);

      const details = createEl(
        "div",
        "small-text",
        `User: ${alert.username} | IP: ${alert.ip_address} | Device: ${alert.device_name} | Time: ${alert.created_at}`
      );
      body.appendChild(details);
      body.appendChild(createEl("p", "small-text muted-text", `Reason: ${alert.reason}`));
      card.appendChild(body);

      const actions = createEl("div", "alert-actions");
      if (alert.status === "OPEN") {
        const invBtn = createEl("button", "btn btn-secondary btn-sm", "Investigate");
        invBtn.type = "button";
        invBtn.addEventListener("click", () => updateAlertStatus(alert.id, "INVESTIGATING", false));
        actions.appendChild(invBtn);
      }
      if (alert.status === "OPEN" || alert.status === "INVESTIGATING") {
        const resBtn = createEl("button", "btn btn-primary btn-sm", "Resolve");
        resBtn.type = "button";
        resBtn.addEventListener("click", () => updateAlertStatus(alert.id, "RESOLVED", false));
        actions.appendChild(resBtn);

        const trustBtn = createEl("button", "btn btn-ghost btn-sm", "Mark Safe & Trust");
        trustBtn.type = "button";
        trustBtn.addEventListener("click", () => updateAlertStatus(alert.id, "DISMISSED", true));
        actions.appendChild(trustBtn);
      } else {
        const reopenBtn = createEl("button", "btn btn-ghost btn-sm", "Reopen");
        reopenBtn.type = "button";
        reopenBtn.addEventListener("click", () => updateAlertStatus(alert.id, "OPEN", false));
        actions.appendChild(reopenBtn);
      }
      card.appendChild(actions);

      elements.alertsContainer.appendChild(card);
    });
  }

  async function updateAlertStatus(alertId, status, trustContext) {
    try {
      const resp = await fetch(`/api/alerts/${alertId}/status`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({ status, trust_context: trustContext }),
      });
      if (!resp.ok) throw new Error("Failed to update alert");
      await fetchDashboard();
    } catch (err) {
      alert(err.message);
    }
  }

  function openAttemptDetails(row) {
    if (!elements.detailsDialog || !elements.detailsBody) return;
    elements.detailsBody.replaceChildren();
    const fields = [
      ["Username", row.username],
      ["Login Status", row.status],
      ["Date & Time", row.attempt_time],
      ["IP Address", row.ip_address],
      ["Device Information", `${row.device_name} (OS: ${row.os_name})`],
      ["Browser Information", row.browser_name],
      ["Failed Attempts Counter", `${row.failed_attempts_count ?? 0} / 5`],
      ["Risk Score", `${row.risk_score}/100 (${row.risk_level})`],
      ["Suspicious Flag", row.is_suspicious ? "Yes" : "No"],
      ["Detection Reason", row.reasons],
      ["Raw User-Agent", row.user_agent || "Unknown"],
    ];
    fields.forEach(([label, val]) => {
      const item = createEl("div", "detail-row");
      item.appendChild(createEl("strong", "small-text", label));
      item.appendChild(createEl("span", "small-text muted-text", val));
      elements.detailsBody.appendChild(item);
    });
    elements.detailsDialog.showModal();
  }

  if (elements.closeDetailsBtn && elements.detailsDialog) {
    elements.closeDetailsBtn.addEventListener("click", () => elements.detailsDialog.close());
  }

  function renderActivityTable(rows) {
    elements.activityTbody.replaceChildren();
    if (!rows.length) {
      addEmptyRow(elements.activityTbody, 8, "No login attempts match the current filter.");
      return;
    }

    rows.forEach((row) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "", row.attempt_time));
      tr.appendChild(createEl("td", "", row.username));

      const statusTd = createEl("td");
      statusTd.appendChild(
        createEl(
          "span",
          `status-pill ${row.status === "SUCCESS" ? "status-success" : "status-failed"}`,
          row.status
        )
      );
      tr.appendChild(statusTd);

      const ipTd = createEl("td");
      ipTd.appendChild(createEl("code", "", row.ip_address));
      tr.appendChild(ipTd);

      tr.appendChild(createEl("td", "", row.device_name));

      const riskTd = createEl("td");
      riskTd.appendChild(
        createEl(
          "span",
          `risk-pill risk-${row.risk_level.toLowerCase()}`,
          `${row.risk_level} (${row.risk_score})`
        )
      );
      tr.appendChild(riskTd);

      tr.appendChild(createEl("td", "small-text", row.reasons));

      const detTd = createEl("td");
      const detBtn = createEl("button", "btn btn-ghost btn-sm", "Review");
      detBtn.type = "button";
      detBtn.addEventListener("click", () => openAttemptDetails(row));
      detTd.appendChild(detBtn);
      tr.appendChild(detTd);

      elements.activityTbody.appendChild(tr);
    });
  }

  function renderTrackedIps(ips) {
    elements.ipsTbody.replaceChildren();
    if (!ips.length) {
      addEmptyRow(elements.ipsTbody, 5, "No IP records yet.");
      return;
    }

    ips.forEach((ip) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "", ip.username));
      const ipTd = createEl("td");
      ipTd.appendChild(createEl("code", "", ip.ip_address));
      tr.appendChild(ipTd);
      tr.appendChild(createEl("td", "", ip.attempt_count));

      const trustTd = createEl("td");
      trustTd.appendChild(
        createEl("span", `badge ${ip.is_trusted ? "badge-safe" : "badge-warn"}`, ip.is_trusted ? "Trusted" : "Untrusted")
      );
      tr.appendChild(trustTd);

      const actTd = createEl("td");
      const btn = createEl("button", "btn btn-ghost btn-sm", ip.is_trusted ? "Revoke" : "Trust");
      btn.type = "button";
      btn.addEventListener("click", async () => {
        await fetch(`/api/ips/${ip.id}/toggle-trust`, {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken },
        });
        await fetchDashboard();
      });
      actTd.appendChild(btn);
      tr.appendChild(actTd);
      elements.ipsTbody.appendChild(tr);
    });
  }

  function renderTrackedDevices(devices) {
    elements.devicesTbody.replaceChildren();
    if (!devices.length) {
      addEmptyRow(elements.devicesTbody, 5, "No device records yet.");
      return;
    }

    devices.forEach((dev) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("th", "", dev.username));
      tr.appendChild(createEl("td", "", dev.device_name));
      tr.appendChild(createEl("td", "", dev.attempt_count));

      const trustTd = createEl("td");
      trustTd.appendChild(
        createEl("span", `badge ${dev.is_trusted ? "badge-safe" : "badge-warn"}`, dev.is_trusted ? "Trusted" : "Untrusted")
      );
      tr.appendChild(trustTd);

      const actTd = createEl("td");
      const btn = createEl("button", "btn btn-ghost btn-sm", dev.is_trusted ? "Revoke" : "Trust");
      btn.type = "button";
      btn.addEventListener("click", async () => {
        await fetch(`/api/devices/${dev.id}/toggle-trust`, {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken },
        });
        await fetchDashboard();
      });
      actTd.appendChild(btn);
      tr.appendChild(actTd);
      elements.devicesTbody.appendChild(tr);
    });
  }

  function renderSignalBars(signalCounts) {
    elements.signalBars.replaceChildren();
    const entries = Object.entries(signalCounts);
    const maxVal = Math.max(1, ...entries.map(([, v]) => v));

    entries.forEach(([label, count]) => {
      const row = createEl("div", "signal-bar-row");
      const meta = createEl("div", "signal-bar-meta");
      meta.appendChild(createEl("span", "", label));
      meta.appendChild(createEl("strong", "", `${count}`));
      row.appendChild(meta);

      const track = createEl("div", "signal-track");
      const fill = createEl("div", "signal-fill");
      fill.style.width = `${Math.round((count / maxVal) * 100)}%`;
      track.appendChild(fill);
      row.appendChild(track);
      elements.signalBars.appendChild(row);
    });
  }

  function drawTimelineChart(buckets) {
    const canvas = elements.timelineCanvas;
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const width = canvas.parentElement.clientWidth || 560;
    const height = 240;
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    canvas.style.height = `${height}px`;

    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, width, height);

    const pad = { top: 20, right: 16, bottom: 34, left: 36 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    const maxCount = Math.max(
      2,
      ...buckets.map((b) => Math.max(b.normal_success, b.failed, b.suspicious))
    );

    ctx.strokeStyle = "rgba(59, 98, 158, 0.3)";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#8ca3c3";
    ctx.font = "11px system-ui, sans-serif";
    ctx.textAlign = "right";

    const steps = 4;
    for (let i = 0; i <= steps; i++) {
      const y = pad.top + (plotH / steps) * i;
      const val = Math.round(maxCount - (maxCount / steps) * i);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(width - pad.right, y);
      ctx.stroke();
      ctx.fillText(String(val), pad.left - 6, y + 4);
    }

    const groupW = plotW / Math.max(1, buckets.length);
    const barW = Math.min(16, Math.max(6, (groupW - 14) / 3));

    buckets.forEach((b, idx) => {
      const cx = pad.left + groupW * idx + groupW / 2;
      const series = [
        { val: b.normal_success, color: "#38bdf8" },
        { val: b.failed, color: "#fbbf24" },
        { val: b.suspicious, color: "#fb7185" },
      ];

      series.forEach((s, sIdx) => {
        const barH = (s.val / maxCount) * plotH;
        const x = cx - barW * 1.5 + sIdx * (barW + 2);
        const y = pad.top + plotH - barH;
        ctx.fillStyle = s.color;
        ctx.beginPath();
        ctx.roundRect(x, y, barW, Math.max(barH, s.val > 0 ? 3 : 0), [3, 3, 0, 0]);
        ctx.fill();
      });

      ctx.fillStyle = "#b7c8e0";
      ctx.textAlign = "center";
      ctx.fillText(b.label, cx, height - 12);
    });
  }

  function drawRiskDonutChart(dist) {
    const canvas = elements.donutCanvas;
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const size = 200;
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    canvas.style.width = `${size}px`;
    canvas.style.height = `${size}px`;

    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, size, size);

    const items = [
      { label: "LOW", val: dist.LOW || 0, color: "#34d399" },
      { label: "MEDIUM", val: dist.MEDIUM || 0, color: "#fbbf24" },
      { label: "HIGH", val: dist.HIGH || 0, color: "#fb7185" },
    ];
    const total = items.reduce((acc, i) => acc + i.val, 0);
    const cx = size / 2;
    const cy = size / 2;
    const radius = 66;
    const ringW = 20;

    if (total === 0) {
      ctx.strokeStyle = "#254170";
      ctx.lineWidth = ringW;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.stroke();
    } else {
      let startAngle = -Math.PI / 2;
      items.forEach((item) => {
        if (item.val === 0) return;
        const slice = (item.val / total) * Math.PI * 2;
        ctx.strokeStyle = item.color;
        ctx.lineWidth = ringW;
        ctx.beginPath();
        ctx.arc(cx, cy, radius, startAngle, startAngle + slice);
        ctx.stroke();
        startAngle += slice;
      });
    }

    ctx.fillStyle = "#f1f5f9";
    ctx.font = "bold 22px system-ui, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(String(total), cx, cy + 4);
    ctx.fillStyle = "#8ca3c3";
    ctx.font = "11px system-ui, sans-serif";
    ctx.fillText("TOTAL LOGINS", cx, cy + 20);
  }

  if (elements.filterForm) {
    elements.filterForm.addEventListener("submit", (e) => {
      e.preventDefault();
      fetchDashboard();
    });
  }
  if (elements.filterStatus) elements.filterStatus.addEventListener("change", fetchDashboard);
  if (elements.filterRisk) elements.filterRisk.addEventListener("change", fetchDashboard);
  if (elements.alertStatusFilter) elements.alertStatusFilter.addEventListener("change", fetchDashboard);
  if (elements.refreshBtn) elements.refreshBtn.addEventListener("click", fetchDashboard);
  if (elements.resetFiltersBtn) {
    elements.resetFiltersBtn.addEventListener("click", () => {
      elements.filterSearch.value = "";
      elements.filterStatus.value = "ALL";
      elements.filterRisk.value = "ALL";
      elements.alertStatusFilter.value = "ALL";
      fetchDashboard();
    });
  }

  if (elements.openSimBtn && elements.simDialog) {
    elements.openSimBtn.addEventListener("click", () => {
      elements.simOutput.hidden = true;
      elements.simDialog.showModal();
    });
    elements.closeSimBtn.addEventListener("click", () => elements.simDialog.close());
  }

  async function runSimulation(payload) {
    const resp = await fetch("/api/simulate-login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Simulation failed");
    return data.result;
  }

  function showSimResult(res) {
    elements.simOutput.hidden = false;
    elements.simOutput.className = `detection-result-box risk-${res.risk_level.toLowerCase()}`;
    elements.simOutput.replaceChildren();
    const head = createEl("div", "detection-result-head");
    head.appendChild(createEl("strong", "", `Status: ${res.status} (${res.device_name})`));
    head.appendChild(
      createEl("span", `risk-pill risk-${res.risk_level.toLowerCase()}`, `${res.risk_level} (${res.risk_score}/100)`)
    );
    elements.simOutput.appendChild(head);
    elements.simOutput.appendChild(createEl("p", "small-text", `Reasons: ${res.reasons}`));
    if (res.notification) {
      elements.simOutput.appendChild(
        createEl(
          "p",
          "small-text muted-text",
          `Admin Email (${res.notification.event_type}): ${res.notification.delivery_status}`
        )
      );
    }
  }

  document.querySelectorAll(".sim-preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const preset = btn.getAttribute("data-preset");
      const ipEl = document.getElementById("sim-ip");
      const hourEl = document.getElementById("sim-hour");
      const uaEl = document.getElementById("sim-ua");

      if (preset === "normal-context") {
        ipEl.value = "127.0.0.1";
        hourEl.value = "14";
        uaEl.value = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36";
      } else if (preset === "unknown-ip") {
        ipEl.value = "198.51.100.77";
        hourEl.value = "14";
        uaEl.value = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36";
      } else if (preset === "unknown-device") {
        ipEl.value = "127.0.0.1";
        hourEl.value = "14";
        uaEl.value = "python-requests/2.32.0";
      } else if (preset === "off-hours") {
        ipEl.value = "127.0.0.1";
        hourEl.value = "2";
        uaEl.value = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36";
      }
    });
  });

  if (elements.simForm) {
    elements.simForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await runSimulation({
          username: document.getElementById("sim-username").value,
          password: document.getElementById("sim-password").value,
          ip_address: document.getElementById("sim-ip").value,
          user_agent: document.getElementById("sim-ua").value,
          hour: document.getElementById("sim-hour").value,
        });
        showSimResult(res);
        await fetchDashboard();
      } catch (err) {
        elements.simOutput.hidden = false;
        elements.simOutput.className = "detection-result-box risk-high";
        elements.simOutput.textContent = err.message;
      }
    });
  }

  window.addEventListener("resize", () => {
    if (lastData) drawTimelineChart(lastData.charts.timeline);
  });

  fetchDashboard();
  setInterval(fetchDashboard, 15000);
})();
