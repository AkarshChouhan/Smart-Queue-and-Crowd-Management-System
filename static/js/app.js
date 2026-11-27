/* Client-side polling and interactive helpers for SQCMS */

(function () {
  "use strict";

  // Demo credential autofill buttons on login page
  document.addEventListener("click", function (event) {
    const btn = event.target.closest("[data-demo-email]");
    if (!btn) return;
    const emailInput = document.getElementById("loginEmail");
    const passwordInput = document.getElementById("loginPassword");
    if (emailInput && passwordInput) {
      emailInput.value = btn.getAttribute("data-demo-email") || "";
      passwordInput.value = btn.getAttribute("data-demo-password") || "";
      emailInput.focus();
    }
  });

  // Confirmation dialogs for destructive or queue-altering actions
  document.addEventListener("submit", function (event) {
    const form = event.target;
    const msg = form.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) {
      event.preventDefault();
    }
  });

  // Live polling for Visitor, Staff, Admin, and Public Display views
  const pollTarget = document.querySelector("[data-poll-url]");
  if (pollTarget) {
    const pollUrl = pollTarget.getAttribute("data-poll-url");
    const intervalMs = parseInt(pollTarget.getAttribute("data-poll-interval") || "5000", 10);
    const statusLabel = document.getElementById("liveSyncTimestamp");

    async function pollUpdate() {
      try {
        const res = await fetch(pollUrl, { headers: { Accept: "application/json" } });
        if (!res.ok) return;
        const data = await res.json();

        // Update timestamp badge
        if (statusLabel) {
          const now = new Date();
          statusLabel.textContent = "Synced at " + now.toLocaleTimeString();
        }

        // Update crowd status badge if present
        if (data.crowd) {
          const levelEl = document.getElementById("liveCrowdLevel");
          const countEl = document.getElementById("liveCrowdCount");
          if (levelEl) {
            levelEl.textContent = data.crowd.crowd_level;
            levelEl.className = "status-pill " + crowdPillClass(data.crowd.crowd_level);
          }
          if (countEl) {
            countEl.textContent = data.crowd.effective_count;
          }
        }

        // Update visitor active tokens if changed significantly or update counts
        if (Array.isArray(data.active_tokens)) {
          data.active_tokens.forEach(function (tok) {
            const statusEl = document.getElementById("token-status-" + tok.id);
            const posEl = document.getElementById("token-pos-" + tok.id);
            const waitEl = document.getElementById("token-wait-" + tok.id);
            const servingEl = document.getElementById("token-serving-" + tok.id);
            if (statusEl) {
              statusEl.textContent = tok.status;
              statusEl.className = "status-pill " + tokenPillClass(tok.status);
            }
            if (posEl) {
              posEl.textContent = tok.queue_position === 0 ? "Your Turn!" : (tok.queue_position ? "#" + tok.queue_position : "-");
            }
            if (waitEl) {
              waitEl.textContent = tok.estimated_wait_minutes === 0 ? "Now" : (tok.estimated_wait_minutes ? "~" + tok.estimated_wait_minutes + " min (approx.)" : "-");
            }
            if (servingEl) {
              servingEl.textContent = tok.current_serving_token || "None";
            }
          });
        }

        // Update public display active calls if on /display
        const displayCallsContainer = document.getElementById("displayActiveCalls");
        if (displayCallsContainer && Array.isArray(data.active_calls)) {
          if (data.active_calls.length === 0) {
            displayCallsContainer.innerHTML = '<div class="col-12"><div class="alert alert-info mb-0">No tokens are currently being called.</div></div>';
          } else {
            displayCallsContainer.innerHTML = data.active_calls.map(function (c) {
              const badgeClass = c.status === "Serving" ? "pill-green" : "pill-orange";
              return (
                '<div class="col-md-4 mb-3">' +
                '  <div class="sqcms-card text-center mb-0">' +
                '    <div class="text-muted small fw-semibold">' + escapeHtml(c.service_name) + '</div>' +
                '    <div class="token-display-code my-2">' + escapeHtml(c.token_number) + '</div>' +
                '    <div><span class="status-pill ' + badgeClass + '">' + escapeHtml(c.status) + '</span> ' +
                '    <span class="ms-2 fw-semibold">' + escapeHtml(c.counter_name || "Counter") + '</span></div>' +
                '  </div>' +
                '</div>'
              );
            }).join("");
          }
        }
      } catch (err) {
        // Silent fallback: never interrupt user interaction on transient poll failure
      }
    }

    setInterval(pollUpdate, intervalMs);
  }

  function crowdPillClass(level) {
    if (level === "Low") return "pill-green";
    if (level === "Moderate") return "pill-blue";
    if (level === "High") return "pill-orange";
    return "pill-red";
  }

  function tokenPillClass(status) {
    if (status === "Completed" || status === "Serving") return "pill-green";
    if (status === "Called") return "pill-orange";
    if (status === "Waiting") return "pill-blue";
    if (status === "Cancelled" || status === "Skipped") return "pill-red";
    return "pill-gray";
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }
})();
