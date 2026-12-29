(() => {
  const $ = (id) => document.getElementById(id);
  let csrf = "";
  let tenants = [];
  let selectedTenant = null;
  let policies = [];

  const escapeHtml = (value) =>
    String(value ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    })[c]);

  async function request(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body) headers["Content-Type"] = "application/json";
    const response = await window.mailSandboxSession.fetch(
      path,
      { ...options, headers, cache: "no-store" },
      csrf,
    );
    if (!response.ok) {
      let message = `Request failed (${response.status})`;
      try {
        const body = await response.json();
        message =
          typeof body.error === "string"
            ? body.error
            : body.error?.message || message;
      } catch {}
      throw new Error(message);
    }
    return response.status === 204 ? null : response.json();
  }

  function showError(error) {
    const box = $("error");
    box.textContent = error instanceof Error ? error.message : String(error);
    box.hidden = false;
  }
  function clearError() {
    $("error").hidden = true;
    $("error").textContent = "";
  }

  function activeMailboxes() {
    return (selectedTenant?.mailboxes || []).filter((mailbox) => mailbox.active);
  }

  function renderSummary() {
    const domains = selectedTenant?.domains || [];
    const mailboxes = selectedTenant?.mailboxes || [];
    $("tenant-summary").innerHTML = [
      ["Tenant", selectedTenant?.name || "—"],
      ["Active domains", domains.filter((domain) => domain.active).length],
      ["Mailboxes", mailboxes.length],
      ["Active mailboxes", mailboxes.filter((mailbox) => mailbox.active).length],
    ]
      .map(
        ([label, value]) => `<article class="surface tenant-admin-stat">
          <small>${escapeHtml(label)}</small>
          <strong>${escapeHtml(value)}</strong>
        </article>`,
      )
      .join("");
  }

  function renderMailboxOptions() {
    const select = $("policy-mailbox");
    const rows = activeMailboxes();
    select.innerHTML =
      '<option value="">Please select a mailbox</option>' +
      rows
        .map(
          (mailbox) =>
            `<option value="${escapeHtml(mailbox.id)}">${escapeHtml(mailbox.email)}</option>`,
        )
        .join("");
  }

  async function createApiKey(mailbox) {
    const name = window.prompt(
      `Name this API key for ${mailbox.email}`,
      "tenant-admin",
    );
    if (!name) return;
    clearError();
    try {
      const key = await request(
        `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/mailboxes/${encodeURIComponent(mailbox.id)}/api-keys`,
        { method: "POST", body: JSON.stringify({ name }) },
      );
      $("credential-result").innerHTML =
        `<strong>API key created — copy it now</strong>
         <code>${escapeHtml(key.api_key)}</code>
         <small>This secret will not be shown again.</small>`;
      $("credential-result").hidden = false;
      await loadTenants(selectedTenant.id);
    } catch (error) {
      showError(error);
    }
  }

  async function resetPassword(mailbox) {
    if (!window.confirm(`Rotate the password for ${mailbox.email}?`)) return;
    clearError();
    try {
      const result = await request(
        `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/mailboxes/${encodeURIComponent(mailbox.id)}/reset-password`,
        { method: "POST", body: "{}" },
      );
      $("credential-result").innerHTML =
        `<strong>Password rotated — copy it now</strong>
         <code>${escapeHtml(result.pass)}</code>
         <small>Username: ${escapeHtml(result.user)}. This password will not be shown again.</small>`;
      $("credential-result").hidden = false;
    } catch (error) {
      showError(error);
    }
  }

  async function toggleMailbox(mailbox) {
    clearError();
    try {
      await request(
        `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/mailboxes/${encodeURIComponent(mailbox.id)}`,
        {
          method: "PATCH",
          body: JSON.stringify({ disabled: mailbox.active }),
        },
      );
      await loadTenants(selectedTenant.id);
    } catch (error) {
      showError(error);
    }
  }

  async function manageKeys(mailbox) {
    clearError();
    try {
      const result = await request(
        `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/mailboxes/${encodeURIComponent(mailbox.id)}/api-keys`,
      );
      const live = (result.keys || []).filter((key) => !key.revoked_at);
      if (!live.length) {
        await createApiKey(mailbox);
        return;
      }
      const labels = live
        .map((key, index) => `${index + 1}. ${key.name}`)
        .join("\n");
      const choice = window.prompt(
        `Active API keys for ${mailbox.email}:\n${labels}\n\nEnter a number to revoke, or leave blank to create another.`,
      );
      if (!choice) {
        await createApiKey(mailbox);
        return;
      }
      const index = Number(choice) - 1;
      if (!Number.isInteger(index) || !live[index])
        throw new Error("Choose a valid API key number.");
      if (!window.confirm(`Revoke API key “${live[index].name}”?`)) return;
      await request(
        `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/mailboxes/${encodeURIComponent(mailbox.id)}/api-keys/${encodeURIComponent(live[index].id)}`,
        { method: "DELETE" },
      );
      await loadTenants(selectedTenant.id);
    } catch (error) {
      showError(error);
    }
  }

  function renderMailboxes() {
    const rows = selectedTenant?.mailboxes || [];
    $("mailbox-list").innerHTML = rows.length
      ? rows
          .map(
            (mailbox) => `<article class="tenant-admin-row">
              <div>
                <strong>${escapeHtml(mailbox.email)}</strong>
                <small>${mailbox.active ? "Active" : "Disabled"} · ${escapeHtml(mailbox.api_key_count)} active API key(s)</small>
              </div>
              <div class="tenant-admin-actions">
                <button type="button" class="secondary-action" data-reset="${escapeHtml(mailbox.id)}">Reset password</button>
                <button type="button" class="secondary-action" data-keys="${escapeHtml(mailbox.id)}">API keys</button>
                <button type="button" class="${mailbox.active ? "danger-action" : "secondary-action"}" data-toggle="${escapeHtml(mailbox.id)}">${mailbox.active ? "Disable" : "Enable"}</button>
              </div>
            </article>`,
          )
          .join("")
      : '<p class="muted">No mailboxes in this Tenant.</p>';

    const byId = new Map(rows.map((mailbox) => [mailbox.id, mailbox]));
    $("mailbox-list").querySelectorAll("[data-reset]").forEach((button) =>
      button.addEventListener("click", () => void resetPassword(byId.get(button.dataset.reset))),
    );
    $("mailbox-list").querySelectorAll("[data-keys]").forEach((button) =>
      button.addEventListener("click", () => void manageKeys(byId.get(button.dataset.keys))),
    );
    $("mailbox-list").querySelectorAll("[data-toggle]").forEach((button) =>
      button.addEventListener("click", () => void toggleMailbox(byId.get(button.dataset.toggle))),
    );
    renderMailboxOptions();
  }

  function clearPolicyForm() {
    $("policy-form").reset();
    $("policy-revision").value = "0";
  }

  function editPolicy(policy) {
    $("policy-address").value = policy.address;
    $("policy-mailbox").value = policy.submission_mailbox_id || "";
    $("policy-reply-mode").value = policy.reply_mode;
    $("policy-reply-destination").value = policy.reply_destination || "";
    $("policy-owner").value = policy.owner_ref || "";
    $("policy-alternative").value = policy.alternative_contact || "";
    $("policy-revision").value = String(policy.revision || 0);
    $("policy-form").closest("details").open = true;
    $("policy-address").focus();
  }

  async function deletePolicy(policy) {
    if (!window.confirm(`Delete policy for ${policy.address}?`)) return;
    clearError();
    try {
      await request(
        `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/email-policies/${encodeURIComponent(policy.id)}`,
        {
          method: "DELETE",
          body: JSON.stringify({ expectedRevision: policy.revision }),
        },
      );
      await loadPolicies();
    } catch (error) {
      showError(error);
    }
  }

  function renderPolicies() {
    $("policy-list").innerHTML = policies.length
      ? policies
          .map(
            (policy) => `<article class="tenant-admin-row">
              <div>
                <strong>${escapeHtml(policy.address)}</strong>
                <small>${escapeHtml(policy.reply_mode.replaceAll("_", " "))} · revision ${escapeHtml(policy.revision)}</small>
              </div>
              <div class="tenant-admin-actions">
                <button type="button" class="secondary-action" data-policy-edit="${escapeHtml(policy.id)}">Edit</button>
                <button type="button" class="danger-action" data-policy-delete="${escapeHtml(policy.id)}">Delete</button>
              </div>
            </article>`,
          )
          .join("")
      : '<p class="muted">No email policies in this Tenant.</p>';
    const byId = new Map(policies.map((policy) => [policy.id, policy]));
    $("policy-list").querySelectorAll("[data-policy-edit]").forEach((button) =>
      button.addEventListener("click", () => editPolicy(byId.get(button.dataset.policyEdit))),
    );
    $("policy-list").querySelectorAll("[data-policy-delete]").forEach((button) =>
      button.addEventListener("click", () => void deletePolicy(byId.get(button.dataset.policyDelete))),
    );
  }

  async function loadPolicies() {
    if (!selectedTenant) return;
    const result = await request(
      `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/email-policies`,
    );
    policies = result.policies || [];
    renderPolicies();
  }

  async function loadDeletionConsents() {
    const id = selectedTenant?.id;
    if (!id) return;
    const result = await request("/api/v1/tenant-admin/tenants/" + encodeURIComponent(id) + "/deletion-authority-requests");
    if (selectedTenant?.id !== id) return;
    const root = $("deletion-consent-list");
    const rows = result.requests || [];
    root.innerHTML = rows.length ? rows.map(item =>
      '<article class="tenant-admin-row"><div><strong>Review ' + escapeHtml(item.review_id) +
      '</strong><small>' + escapeHtml(item.stage.replaceAll("_", " ")) +
      ' — consent evidence only</small></div><div class="tenant-admin-actions">' +
      (item.stage === "awaiting_owner" ? '<button type="button" class="secondary-action" data-owner-review="' + escapeHtml(item.review_id) + '">Record owner consent</button>' : '') +
      (item.owner_consent_recorded && item.stage !== "revoked" ? '<button type="button" class="secondary-action" data-revoke-review="' + escapeHtml(item.review_id) + '">Withdraw</button>' : '') +
      '</div></article>').join("") : '<p class="muted">No consent requests.</p>';
    for (const [attribute,action] of [["ownerReview","owner-consent"],["revokeReview","authority-revoke"]]) {
      root.querySelectorAll("[data-" + (attribute === "ownerReview" ? "owner-review" : "revoke-review") + "]").forEach(button =>
        button.addEventListener("click", async () => {
          const typedName = window.prompt("Type the exact Tenant name. This will not delete anything.", "");
          if (typedName === null) return;
          if (typedName !== selectedTenant?.name) { showError(new Error("Tenant name mismatch")); return; }
          button.disabled = true;
          try {
            await request("/api/v1/tenant-admin/tenants/" + encodeURIComponent(id) +
              "/deletion-reviews/" + encodeURIComponent(button.dataset[attribute]) + "/" + action,
              {method:"POST",body:JSON.stringify({typedName})});
            await loadDeletionConsents();
          } catch (error) { button.disabled = false; showError(error); }
        }),
      );
    }
  }

  async function loadActivity() {
    if (!selectedTenant) return;
    const result = await request(
      `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/activity`,
    );
    const rows = result.activity || [];
    $("activity-list").innerHTML = rows.length
      ? rows
          .slice(0, 30)
          .map(
            (event) => `<article class="tenant-admin-row">
              <div>
                <strong>${escapeHtml(event.action)}</strong>
                <small>${escapeHtml(event.object_type)} · ${escapeHtml(new Date(event.created_at).toLocaleString("en-AU"))}</small>
              </div>
              <span class="tenant-status-pill ${event.result === "success" || event.result === "created" || event.result === "granted" ? "is-active" : ""}">${escapeHtml(event.result)}</span>
            </article>`,
          )
          .join("")
      : '<p class="muted">No Tenant activity recorded.</p>';
  }

  async function selectTenant(id) {
    selectedTenant = tenants.find((tenant) => tenant.id === id) || tenants[0] || null;
    if (!selectedTenant) return;
    $("tenant-select").value = selectedTenant.id;
    $("credential-result").hidden = true;
    clearPolicyForm();
    renderSummary();
    renderMailboxes();
    await Promise.all([loadPolicies(), loadActivity(), loadDeletionConsents()]);
  }

  async function loadTenants(preferredId) {
    clearError();
    const result = await request("/api/v1/tenant-admin/tenants");
    tenants = result.tenants || [];
    $("viewer").textContent = `Signed in as ${result.viewer.email}`;
    if (!tenants.length)
      throw new Error("No active Tenant Admin assignments are available.");
    $("tenant-select").innerHTML = tenants
      .map((tenant) => `<option value="${escapeHtml(tenant.id)}">${escapeHtml(tenant.name)}</option>`)
      .join("");
    await selectTenant(
      preferredId && tenants.some((tenant) => tenant.id === preferredId)
        ? preferredId
        : tenants[0].id,
    );
    $("dashboard").hidden = false;
  }

  $("tenant-select").addEventListener("change", (event) =>
    void selectTenant(event.target.value).catch(showError),
  );

  $("open-mailbox-create").addEventListener("click", () => {
    $("mailbox-create-form").hidden = false;
    $("mailbox-email").focus();
  });
  $("mailbox-create-cancel").addEventListener("click", () => {
    $("mailbox-create-form").reset();
    $("mailbox-create-form").hidden = true;
  });
  $("mailbox-create-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();
    try {
      const account = await request(
        `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/mailboxes`,
        {
          method: "POST",
          body: JSON.stringify({ email: $("mailbox-email").value.trim() }),
        },
      );
      $("credential-result").innerHTML =
        `<strong>Mailbox created — copy the password now</strong>
         <code>${escapeHtml(account.user)}</code>
         <code>${escapeHtml(account.pass)}</code>
         <small>The password will not be shown again.</small>`;
      $("credential-result").hidden = false;
      $("mailbox-create-form").reset();
      $("mailbox-create-form").hidden = true;
      await loadTenants(selectedTenant.id);
    } catch (error) {
      showError(error);
    }
  });

  $("policy-clear").addEventListener("click", clearPolicyForm);
  $("policy-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();
    try {
      const replyMode = $("policy-reply-mode").value;
      const destination = $("policy-reply-destination").value.trim();
      await request(
        `/api/v1/tenant-admin/tenants/${encodeURIComponent(selectedTenant.id)}/email-policies`,
        {
          method: "PUT",
          body: JSON.stringify({
            address: $("policy-address").value.trim(),
            submissionMailboxId: $("policy-mailbox").value,
            replyMode,
            replyDestination: destination || null,
            fallback: false,
            owner: $("policy-owner").value.trim(),
            alternativeContact: $("policy-alternative").value.trim(),
            lifecycle: "active",
            expectedRevision: Number($("policy-revision").value || 0),
          }),
        },
      );
      clearPolicyForm();
      await Promise.all([loadPolicies(), loadActivity()]);
    } catch (error) {
      showError(error);
    }
  });

  async function bootstrap() {
    try {
      const session = await request("/api/v1/session");
      csrf = session.csrf;
      await loadTenants();
    } catch (error) {
      showError(error);
      $("dashboard").hidden = true;
    }
  }

  void bootstrap();
})();
