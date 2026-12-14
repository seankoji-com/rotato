(function () {
  "use strict";

  const SIM_SCENARIOS = {
    happy: {
      state: "COMPLETED_TOTP_AND_PASSWORD",
      tone: "verified",
      steps: [
        {
          tone: "brass",
          text: "Stage new 20-char password into uplift_staged_password via 1Password DesktopAuth IPC and read back before typing."
        },
        {
          tone: "default",
          text: "Submit password change, enroll RFC 6238 authenticator key, stage otpauth:// URI before submitting verification code."
        },
        {
          tone: "verified",
          text: "Close browser context. Open a clean, cookie-free Chromium session and prove NEW_PASSWORD + TOTP_CODE sign in."
        },
        {
          tone: "verified",
          text: "Archive old password in uplift_previous_password, promote primary password and native TOTP field, verify read-back, delete staged copies last."
        }
      ],
      fields: [
        ["password (primary)", "Promoted new 20-char password (verified)"],
        ["one-time password", "Promoted native RFC 6238 TOTP field"],
        ["uplift_previous_password", "Old password archived for rollback"],
        ["uplift_staged_password", "(removed after primary read-back)"],
        ["uplift_rotated_at", "2026-12-15T00:30:00Z"]
      ],
      verdict:
        "Primary 1Password credentials change only after a separate cookie-free session proves the new password and authenticator code work."
    },
    ignored: {
      state: "FAILED_NO_CHANGE",
      tone: "brass",
      steps: [
        {
          tone: "brass",
          text: "Stage candidate password in uplift_staged_password and submit the site's change form. The site displays 'Password updated'."
        },
        {
          tone: "default",
          text: "Clean-context verification tries NEW_PASSWORD. The site explicitly rejects it."
        },
        {
          tone: "verified",
          text: "Verification tries CURRENT_PASSWORD in a clean context. The site accepts the original password."
        },
        {
          tone: "brass",
          text: "Move candidate from uplift_staged_password to uplift_unused_password. Primary password stays untouched."
        }
      ],
      fields: [
        ["password (primary)", "Original password (untouched, proven working)"],
        ["uplift_staged_password", "(cleared after old password proof)"],
        ["uplift_unused_password", "Typed candidate archived, never permanently deleted"]
      ],
      verdict:
        "Rotato never trusts a site's success banner. Because a typed password is never deleted, the retired candidate stays archived in 1Password."
    },
    corrupt: {
      state: "NEEDS_HUMAN_RECOVERY",
      tone: "halt",
      steps: [
        {
          tone: "brass",
          text: "Stage candidate password in uplift_staged_password and submit the change form."
        },
        {
          tone: "halt",
          text: "Clean-context verification tries NEW_PASSWORD: rejected. Tries CURRENT_PASSWORD: also rejected (or lockout notice detected)."
        },
        {
          tone: "halt",
          text: "Keep both primary password and uplift_staged_password intact. Record NEEDS_HUMAN_RECOVERY and halt the batch immediately."
        }
      ],
      fields: [
        ["password (primary)", "Original password (preserved)"],
        ["uplift_staged_password", "Staged candidate (preserved for manual recovery)"],
        ["batch_status", "Halted immediately — remaining accounts untouched"]
      ],
      verdict:
        "Safety circuit breaker: when neither password proves sign-in, Rotato preserves every secret it touched and stops before risking any other account."
    },
    crash: {
      state: "STAGED_UNVERIFIED -> RESUMED",
      tone: "verified",
      steps: [
        {
          tone: "brass",
          text: "Browser crashes or network drops right after typing NEW_PASSWORD. uplift_staged_password is already durable in 1Password."
        },
        {
          tone: "default",
          text: "Next run sees uplift_staged_password via CAS check. It refuses to generate or type a second password."
        },
        {
          tone: "verified",
          text: "Runs clean-context verification against the existing staged password, proves login, and completes promotion."
        }
      ],
      fields: [
        ["password (primary)", "Promoted on resume after clean-context proof"],
        ["uplift_previous_password", "Original password archived"],
        ["uplift_staged_password", "(removed only after verified promotion)"]
      ],
      verdict:
        "Write-ahead staging makes every run crash-resumable. A second run reconciles the staged secret instead of overwriting it."
    }
  };

  function renderSimulation(key) {
    const data = SIM_SCENARIOS[key];
    if (!data) return;

    const stepsEl = document.getElementById("sim-steps");
    const fieldsEl = document.getElementById("sim-fields");
    const stateEl = document.getElementById("sim-state");
    const verdictEl = document.getElementById("sim-verdict");

    stateEl.textContent = data.state;
    stateEl.dataset.tone = data.tone;

    stepsEl.innerHTML = "";
    data.steps.forEach((step, idx) => {
      const li = document.createElement("li");
      li.className = "sim-step";
      if (step.tone !== "default") {
        li.dataset.tone = step.tone;
      }
      const num = document.createElement("span");
      num.className = "sim-step-num";
      num.textContent = String(idx + 1);
      const text = document.createElement("span");
      text.textContent = step.text;
      li.append(num, text);
      stepsEl.appendChild(li);
    });

    fieldsEl.innerHTML = "";
    data.fields.forEach(([label, val]) => {
      const tr = document.createElement("tr");
      const td1 = document.createElement("td");
      td1.textContent = label;
      const td2 = document.createElement("td");
      td2.textContent = val;
      tr.append(td1, td2);
      fieldsEl.appendChild(tr);
    });

    verdictEl.textContent = data.verdict;
  }

  document.querySelectorAll(".sim-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".sim-tab").forEach((b) => b.setAttribute("aria-selected", "false"));
      btn.setAttribute("aria-selected", "true");
      renderSimulation(btn.dataset.sim);
    });
  });

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.filter;
      document.querySelectorAll(".filter-btn").forEach((b) => b.setAttribute("aria-pressed", "false"));
      btn.setAttribute("aria-pressed", "true");
      document.querySelectorAll("#scenario-rows tr").forEach((row) => {
        row.hidden = target !== "all" && row.dataset.cat !== target;
      });
    });
  });

  document.querySelectorAll(".install-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.install;
      document.querySelectorAll(".install-tab").forEach((b) => b.setAttribute("aria-selected", "false"));
      btn.setAttribute("aria-selected", "true");
      document.querySelectorAll(".install-pane").forEach((pane) => {
        pane.hidden = pane.dataset.installPane !== target;
      });
    });
  });

  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.dataset.copy || "";
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = "Copied";
        btn.dataset.copied = "true";
        window.setTimeout(() => {
          btn.textContent = orig;
          delete btn.dataset.copied;
        }, 1600);
      } catch (_err) {
        btn.textContent = "Select text";
      }
    });
  });

  renderSimulation("happy");
})();
