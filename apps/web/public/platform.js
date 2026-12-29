import { startPlatformNewMail } from "./platform-new-mail.js";

let csrf = "";
let viewerId = "";
let notificationViewerId = "";
let stopNewMailNotifications = null;

function stopNewMail() {
  stopNewMailNotifications?.();
  stopNewMailNotifications = null;
  notificationViewerId = "";
}

const $ = (id) => document.getElementById(id);
const errorBox = $("error");
const dashboard = $("dashboard");
const accountsBody = $("accounts");
const empty = $("empty");
const search = $("search");
const statusFilter = $("status-filter");
const roleFilter = $("role-filter");
const accountPageSize = $("accounts-page-size");
const accountTableWrap = $("accounts-table-wrap");
const activityRange = $("activity-range");
const activityCustomRange = $("activity-custom-range");
const activityStart = $("activity-start");
const activityEnd = $("activity-end");
const createMailboxButton = $("create-mailbox");
const createPanel = $("create-panel");
const createForm = $("create-form");
const createDomain = $("create-domain");

const creationFlyoutBackdrop = document.createElement("div");
creationFlyoutBackdrop.className = "creation-flyout-backdrop";
creationFlyoutBackdrop.setAttribute("aria-hidden", "true");
creationFlyoutBackdrop.hidden = true;
document.body.append(creationFlyoutBackdrop);

const creationFlyouts = {
  account: { panel: createPanel, form: createForm, trigger: createMailboxButton, focus: createDomain, status: $("create-account-status") },
  application: { panel: $("consumer-form"), form: $("consumer-form"), trigger: $("create-application"), focus: $("consumer-name"), status: $("consumer-create-status") },
};
let activeCreationFlyout = null;

function closeCreationFlyout({ reset = false } = {}) {
  if (!activeCreationFlyout) return;
  const { panel, form, trigger, returnFocus } = activeCreationFlyout;
  if (activeCreationFlyout.beforeClose?.() === false) return false;
  if (reset) form?.reset();
  activeCreationFlyout.onClose?.();
  panel.hidden = true;
  creationFlyoutBackdrop.hidden = true;
  document.body.classList.remove("creation-flyout-open");
  trigger.hidden = false;
  trigger.setAttribute("aria-expanded", "false");
  activeCreationFlyout = null;
  (returnFocus?.isConnected ? returnFocus : trigger)?.focus();
  return true;
}

function openCreationFlyout(kind) {
  const flyout = creationFlyouts[kind];
  if (!flyout) return;
  if (activeCreationFlyout && !closeCreationFlyout()) return;
  flyout.returnFocus = document.activeElement;
  if (flyout.status) flyout.status.textContent = "";
  flyout.panel.hidden = false;
  creationFlyoutBackdrop.hidden = false;
  document.body.classList.add("creation-flyout-open");
  flyout.trigger.setAttribute("aria-expanded", "true");
  activeCreationFlyout = flyout;
  requestAnimationFrame(() => flyout.focus.focus());
}

creationFlyoutBackdrop.addEventListener("click", () => closeCreationFlyout({ reset: true }));
document.addEventListener("keydown", (event) => {
  if (!activeCreationFlyout) return;
  if (event.key === "Escape") {
    event.preventDefault();
    closeCreationFlyout({ reset: true });
    return;
  }
  if (event.key !== "Tab") return;
  const controls = [...activeCreationFlyout.panel.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])')]
    .filter((element) => element.getClientRects().length > 0 && !element.closest("[hidden]"));
  if (!controls.length) return;
  const first = controls[0], last = controls[controls.length - 1];
  if (event.shiftKey && (document.activeElement === first || !activeCreationFlyout.panel.contains(document.activeElement))) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && (document.activeElement === last || !activeCreationFlyout.panel.contains(document.activeElement))) {
    event.preventDefault();
    first.focus();
  }
});
$("create-application").addEventListener("click", () => openCreationFlyout("application"));
$("consumer-close").addEventListener("click", () => closeCreationFlyout({ reset: true }));
$("create-panel-close").addEventListener("click", () => closeCreationFlyout({ reset: true }));

const createdCredentials = $("created-credentials");
const logLines = $("log-lines");
const logMeta = $("log-meta");
const logTailBadge = $("log-tail-badge");
const logNotice = $("log-notice");
const applicationLog = $("application-log");
const themeStorageKey = "sandbox_theme";
const validThemes = new Set([
  "forest",
  "midnight",
  "parchment",
  "studio",
  "control",
]);
const themeButtons = [...document.querySelectorAll("[data-theme-option]")];
const validAdminTabs = ["overview", "accounts", "applications", "tenants", "email-policies", "security", "logs"];
const tabButtons = [...document.querySelectorAll("[data-admin-tab]")];
const tabPanels = [...document.querySelectorAll("[data-admin-panel]")];
let lastCreatedCredentials = null;
let loadedAccounts = [];
let simulatorMailboxSettings = new Map();
let loadedDomains = [];
let domainsExpanded = false;
let currentActivity = null;
let selectedActivityDay = null;
let hoveredActivityDay = null;
let administrationEvents = [];
let mailboxTestSessions = [];
let loadAdministrationActivity = async () => {};
let accountPage = 1;
let accountsPerPage = 10;
let logRequestSerial = 0;
let logHasLoaded = false;

function tabFromHash() {
  const candidate = window.location.hash.slice(1);
  return validAdminTabs.includes(candidate) ? candidate : "overview";
}

function selectAdminTab(name, { focus = false, syncHash = true } = {}) {
  const selected = validAdminTabs.includes(name) ? name : "overview";
  for (const button of tabButtons) {
    const active = button.dataset.adminTab === selected;
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
    if (active && focus) button.focus();
  }
  for (const panel of tabPanels)
    panel.hidden = panel.dataset.adminPanel !== selected;
  if (selected === "security" && csrf) void loadConnectionSecurity();
  if (syncHash && window.location.hash !== `#${selected}`) {
    const url = new URL(window.location.href);
    url.hash = selected;
    window.history.replaceState(null, "", url);
  }
}

function moveAdminTab(event, current) {
  const index = validAdminTabs.indexOf(current);
  let next = current;
  if (event.key === "ArrowRight")
    next = validAdminTabs[(index + 1) % validAdminTabs.length];
  if (event.key === "ArrowLeft")
    next =
      validAdminTabs[
        (index - 1 + validAdminTabs.length) % validAdminTabs.length
      ];
  if (event.key === "Home") next = validAdminTabs[0];
  if (event.key === "End") next = validAdminTabs[validAdminTabs.length - 1];
  if (next === current) return;
  event.preventDefault();
  selectAdminTab(next, { focus: true });
}

function selectTheme(next) {
  if (!validThemes.has(next)) return;
  document.documentElement.dataset.theme = next;
  for (const button of themeButtons) {
    const selected = button.dataset.themeOption === next;
    button.classList.toggle("selected", selected);
    button.setAttribute("aria-pressed", String(selected));
  }
  try {
    localStorage.setItem(themeStorageKey, next);
  } catch {
    // Theme switching remains available for this page without persistent storage.
  }
}

const restoredTheme = validThemes.has(document.documentElement.dataset.theme)
  ? document.documentElement.dataset.theme
  : "studio";
selectTheme(restoredTheme);
for (const button of themeButtons) {
  button.addEventListener("click", () =>
    selectTheme(button.dataset.themeOption),
  );
}

const applicationHelpToggle = $("application-help-toggle");
const applicationHelp = $("application-help");
applicationHelpToggle?.addEventListener("click", () => {
  const nextOpen = applicationHelp?.hidden ?? true;
  if (applicationHelp) applicationHelp.hidden = !nextOpen;
  applicationHelpToggle.setAttribute("aria-expanded", String(nextOpen));
});

function dismissFloatingMenusOutside(target) {
  for (const menu of document.querySelectorAll(
    "details.account-menu[open], details.row-menu[open]",
  )) {
    if (!(target instanceof Node) || !menu.contains(target)) {
      menu.open = false;
    }
  }
}

document.addEventListener("click", (event) => {
  dismissFloatingMenusOutside(event.target);
});

async function loadServiceVersion() {
  try {
    const info = await request("/info");
    const link = $("service-version");
    link.textContent = `Version ${info.version}`;
    link.title = `${info.name} ${info.version} — release notes`;
  } catch {
    // Version visibility must never block the privileged admin workflow.
  }
}

function showError(error) {
  errorBox.textContent = error instanceof Error ? error.message : String(error);
  errorBox.hidden = false;
}

function clearError() {
  errorBox.hidden = true;
  errorBox.textContent = "";
}

async function request(path, options = {}) {
  const response = await window.mailSandboxSession.fetch(
    `/api/v1${path}`,
    {
      ...options,
      headers: {
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...options.headers,
      },
    },
    csrf,
  );
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      message = body.error ?? message;
    } catch {}
    throw new Error(message);
  }
  return response.status === 204 ? null : response.json();
}

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = String(text);
  if (className) element.className = className;
  return element;
}

function formatBytes(bytes) {
  const value = Number(bytes || 0);
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / 1024 / 1024).toFixed(1)} MB`;
}

function formatDate(value) {
  return value ? new Date(value).toLocaleString("en-AU") : "—";
}

function formatShortDate(value) {
  if (!value) return "—";
  return new Intl.DateTimeFormat("en-AU", {
    day: "numeric",
    month: "short",
    year: "numeric",
  }).format(new Date(value));
}

const metricIconPaths = {
  accounts:
    '<circle cx="8" cy="8" r="3"/><circle cx="16.5" cy="9" r="2.5"/><path d="M3 19c.4-3.5 2.3-5.5 5-5.5s4.6 2 5 5.5M14 14.5c2.9-.7 5.2 1 5.7 4.5"/>',
  admins:
    '<path d="M12 3 5.5 5.5v5.6c0 4.4 2.6 7.7 6.5 9.9 3.9-2.2 6.5-5.5 6.5-9.9V5.5z"/><path d="M12 8v7M9.5 11.5h5"/>',
  messages:
    '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m4.5 7 7.5 6 7.5-6"/>',
  data: '<ellipse cx="12" cy="5.5" rx="7" ry="3"/><path d="M5 5.5v6c0 1.7 3.1 3 7 3s7-1.3 7-3v-6M5 11.5v6c0 1.7 3.1 3 7 3s7-1.3 7-3v-6"/>',
  connections:
    '<path d="M8.5 7.5h-2a4 4 0 0 0 0 8h2M15.5 7.5h2a4 4 0 0 1 0 8h-2M8 12h8"/>',
  "auth-success":
    '<path d="M12 3 5.5 5.5v5.6c0 4.4 2.6 7.7 6.5 9.9 3.9-2.2 6.5-5.5 6.5-9.9V5.5z"/><path d="m8.7 12 2.1 2.1 4.5-4.7"/>',
  "auth-failure":
    '<path d="M12 3 5.5 5.5v5.6c0 4.4 2.6 7.7 6.5 9.9 3.9-2.2 6.5-5.5 6.5-9.9V5.5z"/><path d="m9.3 9.3 5.4 5.4M14.7 9.3l-5.4 5.4"/>',
  "rate-limited":
    '<circle cx="12" cy="12" r="8"/><path d="M12 7.5V12l3 2M8.5 3.8 7 2.5M15.5 3.8 17 2.5"/>',
  accepted:
    '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m4.5 7 7.5 6 7.5-6M15.5 16l1.5 1.5 3-3"/>',
  rejected:
    '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m4.5 7 7.5 6 7.5-6M15.5 14.5l4 4M19.5 14.5l-4 4"/>',
};

function metricIconMarkup(name) {
  return `<span class="metric-icon" aria-hidden="true"><svg viewBox="0 0 24 24">${metricIconPaths[name] || metricIconPaths.data}</svg></span>`;
}

function metricIcon(name) {
  const icon = node("span", undefined, "metric-icon");
  icon.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${metricIconPaths[name] || metricIconPaths.data}</svg>`;
  return icon;
}

function renderCards(overview) {
  const target = $("cards");
  target.replaceChildren();
  const cards = [
    ["accounts", overview.accounts.total, "accounts"],
    ["admins", overview.accounts.platform_admins, "admins"],
    ["messages", overview.messages.total, "messages"],
    ["data", formatBytes(overview.messages.captured_bytes), "captured"],
  ];
  for (const [iconName, value, label] of cards) {
    const card = node("article", undefined, "summary-card");
    const copy = node("div", undefined, "summary-copy");
    copy.append(node("strong", value), node("small", label));
    card.append(metricIcon(iconName), copy);
    target.append(card);
  }
}

function formatActivityDay(date, long = false) {
  return new Intl.DateTimeFormat("en-AU", {
    day: "numeric",
    month: long ? "short" : "numeric",
    ...(long ? { year: "numeric" } : {}),
    timeZone: "UTC",
  }).format(new Date(`${date}T00:00:00Z`));
}

function renderDailyActivity(days) {
  const chart = $("daily-chart");
  chart.replaceChildren();

  const maxDaily = Math.max(
    1,
    ...days.map((day) => Number(day.smtp) + Number(day.api) + Number(day.web)),
  );
  chart.style.minWidth = `${Math.max(520, days.length * 29)}px`;
  chart.setAttribute(
    "aria-label",
    `Daily submission activity from ${days[0]?.date ?? "unknown"} to ${days.at(-1)?.date ?? "unknown"}`,
  );

  const labelEvery = days.length <= 14 ? 1 : days.length <= 31 ? 5 : 15;

  days.forEach((day, index) => {
    const smtp = Number(day.smtp) || 0;
    const api = Number(day.api) || 0;
    const browser = Number(day.web) || 0;
    const total = smtp + api + browser;
    const bar = node("button", undefined, "daily-bar");
    bar.type = "button";
    bar.setAttribute(
      "aria-label",
      `${formatActivityDay(day.date, true)}: ${total} submissions; SMTP ${smtp}; API ${api}; Browser ${browser}; accepted ${day.accepted}; local deliveries ${day.internal_deliveries}`,
    );
    bar.title = bar.getAttribute("aria-label");
    bar.dataset.activityDate = day.date;
    bar.setAttribute("aria-pressed", String(day.date === selectedActivityDay));
    bar.addEventListener("pointerenter", () => previewActivityDay(day.date));
    bar.addEventListener("pointerleave", () => clearActivityPreview(day.date));
    bar.addEventListener("focus", () => previewActivityDay(day.date));
    bar.addEventListener("blur", () => clearActivityPreview(day.date));
    bar.addEventListener("click", () => selectActivityDay(day.date));

    const totalLabel = node("span", total || "", "daily-bar-total");
    const plot = node("span", undefined, "daily-bar-plot");
    const stack = node("span", undefined, "daily-bar-stack");
    for (const [kind, value] of [
      ["smtp", smtp],
      ["api", api],
      ["browser", browser],
    ]) {
      const segment = node("span", undefined, `daily-segment ${kind}`);
      segment.style.height = value
        ? `${Math.max(2, (value / maxDaily) * 100)}%`
        : "0";
      stack.append(segment);
    }
    plot.append(stack);

    const showLabel =
      index === 0 || index === days.length - 1 || index % labelEvery === 0;
    const dateLabel = node(
      "span",
      showLabel ? formatActivityDay(day.date) : "",
      "daily-bar-date",
    );
    bar.append(totalLabel, plot, dateLabel);
    chart.append(bar);
  });
}

function renderPeriodTotals(totals, context = "Selected-period submission totals") {
  const summary = $("activity-summary");
  const chart = $("delivery-chart");
  summary.replaceChildren();
  chart.replaceChildren();

  const sourceTotal =
    Number(totals.smtp) + Number(totals.api) + Number(totals.web);
  for (const [kind, value, label] of [
    ["submissions", sourceTotal, "Submissions"],
    ["accepted", totals.accepted, "Accepted"],
    ["local", totals.internal_deliveries, "Local deliveries"],
  ]) {
    const stat = node("div", undefined, `activity-summary-stat ${kind}`);
    stat.append(node("strong", value), node("span", label));
    summary.append(stat);
  }

  const sources = [
    ["smtp", "SMTP", Number(totals.smtp) || 0],
    ["api", "API", Number(totals.api) || 0],
    ["browser", "Browser", Number(totals.web) || 0],
  ];
  chart.setAttribute(
    "aria-label",
    `${context}: SMTP ${sources[0][2]}, API ${sources[1][2]}, Browser ${sources[2][2]}`,
  );

  for (const [kind, label, value] of sources) {
    const share = sourceTotal > 0 ? Math.round((value / sourceTotal) * 100) : 0;
    const row = node("div", undefined, `activity-bar-row ${kind}`);
    row.setAttribute("aria-label", `${label}: ${value} submissions, ${share}%`);
    const source = node("span", label, "activity-bar-label");
    const track = node("span", undefined, "activity-bar-track");
    const fill = node("span", undefined, "activity-bar-fill");
    fill.style.setProperty("--activity-share", `${share}%`);
    track.append(fill);
    const valueLabel = node("span", undefined, "activity-bar-value");
    valueLabel.append(node("strong", value), node("small", `${share}%`));
    row.append(source, track, valueLabel);
    chart.append(row);
  }
}

function previewActivityDay(date) {
  if (!currentActivity || hoveredActivityDay === date) return;
  hoveredActivityDay = date;
  renderSelectedActivityTotals();
}

function clearActivityPreview(date) {
  if (hoveredActivityDay !== date) return;
  hoveredActivityDay = null;
  renderSelectedActivityTotals();
}

function resetActivitySelection() {
  selectedActivityDay = null;
  hoveredActivityDay = null;
  syncActivitySelection();
  renderSelectedActivityTotals();
}

function syncActivitySelection() {
  for (const bar of $("daily-chart").querySelectorAll(".daily-bar")) {
    bar.setAttribute(
      "aria-pressed",
      String(bar.dataset.activityDate === selectedActivityDay),
    );
  }
}

function selectActivityDay(date) {
  if (!currentActivity) return;
  selectedActivityDay = selectedActivityDay === date ? null : date;
  hoveredActivityDay = null;
  syncActivitySelection();
  renderSelectedActivityTotals();
}

function renderSelectedActivityTotals() {
  if (!currentActivity) return;
  const activeDate = hoveredActivityDay ?? selectedActivityDay;
  const day = currentActivity.days.find(
    (entry) => entry.date === activeDate,
  );
  const context = $("activity-selection-status");
  $("activity-reset").disabled = !hoveredActivityDay && !selectedActivityDay;
  if (day) {
    const dateLabel = formatActivityDay(day.date, true);
    context.textContent = hoveredActivityDay
      ? `Previewing ${dateLabel} · Click or tap to keep this day`
      : `Showing ${dateLabel} · Select again or restore period totals`;
    $("activity-summary").setAttribute("aria-label", `${dateLabel} submission totals`);
    renderPeriodTotals(day, `${dateLabel} submission totals`);
  } else {
    context.textContent = "Period totals · Hover or select a day to inspect its figures";
    $("activity-summary").setAttribute("aria-label", "Selected period totals");
    renderPeriodTotals(currentActivity.totals);
  }
}

function renderActivity(activity) {
  currentActivity = activity;
  selectedActivityDay = null;
  hoveredActivityDay = null;
  $("activity-caption").textContent =
    `Daily captured submissions · ${formatActivityDay(activity.start, true)} – ${formatActivityDay(activity.end, true)} · ${activity.timeZone}`;
  renderDailyActivity(activity.days);
  renderSelectedActivityTotals();
}

function renderDomainList() {
  const target = $("domains");
  target.replaceChildren();
  const visible = domainsExpanded ? loadedDomains : loadedDomains.slice(0, 3);
  visible.forEach((domain) => target.append(node("code", domain, "domain")));

  if (loadedDomains.length > 3) {
    const hiddenCount = loadedDomains.length - 3;
    const toggle = node(
      "button",
      domainsExpanded ? "Show less" : `Show ${hiddenCount} more`,
      "domain-toggle",
    );
    toggle.type = "button";
    toggle.setAttribute("aria-expanded", String(domainsExpanded));
    toggle.addEventListener("click", () => {
      domainsExpanded = !domainsExpanded;
      renderDomainList();
      target.querySelector(".domain-toggle")?.focus();
    });
    target.append(toggle);
  }
}

function renderDomains(domains) {
  loadedDomains = [...domains];
  domainsExpanded = false;
  createDomain.replaceChildren();

  for (const domain of loadedDomains) {
    const option = document.createElement("option");
    option.value = domain;
    option.textContent = domain;
    createDomain.append(option);
  }
  renderDomainList();
}

function renderPolicy(policy) {
  const target = $("policy");
  target.replaceChildren();
  $("retention-explanation").textContent = policy.messageRetentionDays
    ? `Mail is kept while an account is active. After ${policy.messageRetentionDays} days without a successful sign-in or outgoing message, all mail in that account is deleted. Incoming mail does not reset the clock. Platform admins and explicitly exempt accounts are excluded from inactivity cleanup.`
    : "Automatic inactivity cleanup is disabled. Explicit account expiry still applies.";
  const rows = [
    [
      "External delivery",
      policy.captureOnly ? "Disabled" : "Enabled",
      policy.captureOnly ? "danger" : "safe",
    ],
    [
      "Account TTL",
      policy.accountTtlHours ? `${policy.accountTtlHours} hours` : "Unlimited",
    ],
    [
      "STARTTLS",
      policy.smtpRequireTls ? "Required" : "Optional",
      policy.smtpRequireTls ? "safe" : "danger",
    ],
    ["Max message size", `${policy.maxMessageSizeMb} MB`],
    [
      "Inactive-account cleanup",
      policy.messageRetentionDays
        ? `After ${policy.messageRetentionDays} idle days`
        : "Unlimited",
    ],
    ["Attachments", policy.maxAttachments],
  ];

  for (const [label, value, state] of rows) {
    const row = node("div");
    const term = node("dt", label);
    const definition = node("dd");
    if (state) {
      const stateValue = node("span", undefined, `state-value ${state}`);
      stateValue.append(
        node("span", undefined, "state-dot"),
        node("span", value),
      );
      definition.append(stateValue);
    } else {
      definition.textContent = value;
    }
    row.append(term, definition);
    target.append(row);
  }
}

async function mutateAccount(account, changes) {
  clearError();
  try {
    await request(`/admin/accounts/${account.id}`, {
      method: "PATCH",
      body: JSON.stringify(changes),
    });
    await load();
  } catch (error) {
    showError(error);
  }
}

async function manageTenantAdminAssignments(account) {
  clearError();
  try {
    const [assignmentResult, namespaceResult] = await Promise.all([
      extensionRequest(
        `/api/v1/admin/tenant-admins/${encodeURIComponent(account.id)}/assignments`,
      ),
      extensionRequest("/api/v1/admin/namespaces"),
    ]);
    const active = new Set(
      (assignmentResult.assignments || [])
        .filter((item) => !item.revoked_at)
        .map((item) => item.namespace_id),
    );
    // Deliberate first-admin grants are permitted while a Tenant is pending.
    const tenants = namespaceResult.namespaces || [];
    if (!tenants.length) throw new Error("No Tenants are available.");
    const choice = window.prompt(
      `Tenant Admin access for ${account.email_address}:\n\n${tenants
        .map(
          (tenant, index) =>
            `${index + 1}. [${active.has(tenant.id) ? "x" : " "}] ${tenant.name}${tenant.disabled_at ? " (inactive)" : ""}`,
        )
        .join("\n")}\n\nEnter a Tenant number to grant or revoke access.`,
    );
    if (!choice) return;
    const tenant = tenants[Number(choice) - 1];
    if (!tenant) throw new Error("Choose a valid Tenant number.");

    if (active.has(tenant.id)) {
      if (!window.confirm(`Revoke ${account.email_address} Tenant Admin access to ${tenant.name}?`))
        return;
      await extensionRequest(
        `/api/v1/admin/tenant-admins/${encodeURIComponent(account.id)}/assignments/${encodeURIComponent(tenant.id)}`,
        { method: "DELETE" },
      );
    } else {
      await extensionRequest(
        `/api/v1/admin/tenant-admins/${encodeURIComponent(account.id)}/assignments`,
        {
          method: "POST",
          body: JSON.stringify({ namespaceId: tenant.id }),
        },
      );
    }
    await load();
  } catch (error) {
    showError(error);
  }
}

async function resetPassword(account) {
  if (
    !window.confirm(
      `Reset the password for ${account.email_address}? Existing browser sessions and the old SMTP/web password will stop working immediately.`,
    )
  )
    return;
  clearError();
  clearCreatedCredentials();
  try {
    // Fetch public connection metadata first so a settings failure cannot happen
    // after an irreversible credential rotation.
    const settings = await request("/settings");
    const reset = await request(
      `/admin/accounts/${account.id}/reset-password`,
      {
        method: "POST",
      },
    );
    showCreatedCredentials({ ...reset, smtp: settings.smtp }, "reset");
    await load();
  } catch (error) {
    showError(error);
  }
}

function testSessionStateLabel(state) {
  return (
    {
      active: "Active",
      pending: "Waiting to open",
      launch_expired: "Launch expired",
      expired: "Expired",
      revoked: "Revoked",
    }[state] || state
  );
}

function renderMailboxTestSessions(sessions) {
  const target = $("test-sessions-list");
  if (!target) return;
  mailboxTestSessions = sessions;
  target.replaceChildren();

  if (!sessions.length) {
    target.append(node("p", "No recent mailbox test sessions.", "muted"));
    return;
  }

  const table = document.createElement("table");
  const head = document.createElement("thead");
  const headRow = document.createElement("tr");
  for (const label of ["Mailbox", "Opened by", "State", "Created", "Expires", ""]) {
    headRow.append(node("th", label));
  }
  head.append(headRow);
  table.append(head);

  const body = document.createElement("tbody");
  for (const session of sessions) {
    const row = document.createElement("tr");
    row.append(node("td", session.mailbox_email));
    row.append(node("td", session.creator_email));
    const stateCell = node("td");
    stateCell.append(
      node(
        "span",
        testSessionStateLabel(session.state),
        session.state === "active" || session.state === "pending"
          ? "status active"
          : "status disabled",
      ),
    );
    row.append(stateCell);
    row.append(node("td", formatShortDate(session.created_at)));
    row.append(node("td", formatShortDate(session.expires_at)));

    const actions = node("td", undefined, "row-actions");
    if (session.state === "active" || session.state === "pending") {
      const revoke = node("button", "Revoke", "secondary-action");
      revoke.type = "button";
      revoke.addEventListener("click", () => void revokeMailboxTestSession(session.id));
      actions.append(revoke);
    }
    row.append(actions);
    body.append(row);
  }
  table.append(body);
  target.append(table);
}

async function loadMailboxTestSessions() {
  const target = $("test-sessions-list");
  if (!target) return;
  const status = $("test-sessions-status");
  try {
    const result = await request("/admin/test-sessions");
    const sessions = Array.isArray(result.sessions) ? result.sessions : [];
    renderMailboxTestSessions(sessions);
    const active = sessions.filter((session) =>
      ["active", "pending"].includes(session.state),
    ).length;
    if (status)
      status.textContent = active
        ? `${active} test session${active === 1 ? "" : "s"} currently available.`
        : "No active test sessions.";
  } catch (error) {
    if (status)
      status.textContent = error instanceof Error ? error.message : String(error);
  }
}

async function revokeMailboxTestSession(id) {
  clearError();
  try {
    await request(`/admin/test-sessions/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
    await loadMailboxTestSessions();
    await loadAdministrationActivity();
  } catch (error) {
    showError(error);
  }
}

async function openTestMailbox(account) {
  clearError();
  const popup = window.open("about:blank", "_blank");
  if (!popup) {
    showError(new Error("Allow pop-ups for Mail Sandbox to open a test mailbox."));
    return;
  }
  try {
    popup.opener = null;
    popup.document.title = "Opening Mail Sandbox test session…";
    popup.document.body.textContent = "Opening isolated mailbox test session…";
    const created = await request("/admin/test-sessions", {
      method: "POST",
      body: JSON.stringify({ targetMailboxId: account.id }),
    });
    popup.location.replace(created.launchUrl);
    await loadMailboxTestSessions();
    await loadAdministrationActivity();
  } catch (error) {
    popup.close();
    showError(error);
  }
}

function renderAccountsFooter(total, pageCount) {
  const footer = $("accounts-footer");
  const count = $("accounts-count");
  const pagination = $("accounts-pagination");

  footer.hidden = total === 0;
  pagination.replaceChildren();
  if (total === 0) return;

  const pageSize = Number.isFinite(accountsPerPage) ? accountsPerPage : total;
  const first = (accountPage - 1) * pageSize + 1;
  const last = Math.min(accountPage * pageSize, total);
  count.textContent = `Showing ${first}–${last} of ${total} accounts`;

  if (pageCount <= 1) return;

  const addButton = (
    label,
    page,
    { current = false, disabled = false, ariaLabel } = {},
  ) => {
    const button = node("button", label, "page-button");
    button.type = "button";
    button.disabled = disabled;
    if (ariaLabel) button.setAttribute("aria-label", ariaLabel);
    if (current) button.setAttribute("aria-current", "page");
    button.addEventListener("click", () => {
      accountPage = page;
      renderAccounts(loadedAccounts);
      accountTableWrap.scrollTop = 0;
    });
    pagination.append(button);
  };

  addButton("‹", Math.max(1, accountPage - 1), {
    disabled: accountPage === 1,
    ariaLabel: "Previous account page",
  });

  const pages = [];
  if (pageCount <= 7) {
    for (let page = 1; page <= pageCount; page += 1) pages.push(page);
  } else {
    pages.push(1);
    const from = Math.max(2, accountPage - 1);
    const to = Math.min(pageCount - 1, accountPage + 1);
    if (from > 2) pages.push("…");
    for (let page = from; page <= to; page += 1) pages.push(page);
    if (to < pageCount - 1) pages.push("…");
    pages.push(pageCount);
  }

  for (const page of pages) {
    if (page === "…") {
      pagination.append(node("span", "…", "pagination-gap"));
    } else {
      addButton(String(page), page, {
        current: page === accountPage,
        ariaLabel: `Account page ${page}`,
      });
    }
  }

  addButton("›", Math.min(pageCount, accountPage + 1), {
    disabled: accountPage === pageCount,
    ariaLabel: "Next account page",
  });
}

function renderAccounts(accounts) {
  loadedAccounts = accounts;
  accountsBody.replaceChildren();

  const visible = accounts.filter((account) => {
    const disabled = Boolean(account.disabled_at);
    const statusMatches =
      statusFilter.value === "all" ||
      (statusFilter.value === "disabled" ? disabled : !disabled);
    const roleMatches =
      roleFilter.value === "all" || account.role === roleFilter.value;
    return statusMatches && roleMatches;
  });

  const pageCount = Number.isFinite(accountsPerPage)
    ? Math.max(1, Math.ceil(visible.length / accountsPerPage))
    : 1;
  accountPage = Math.min(accountPage, pageCount);
  const pageAccounts = Number.isFinite(accountsPerPage)
    ? visible.slice(
        (accountPage - 1) * accountsPerPage,
        accountPage * accountsPerPage,
      )
    : visible;
  empty.hidden = visible.length !== 0;
  renderAccountsFooter(visible.length, pageCount);

  const reservePageHeight =
    Number.isFinite(accountsPerPage) && visible.length > 0;
  const tenRowLayout = accountsPerPage === 10 && visible.length > 0;
  const fillTenRows = tenRowLayout && pageAccounts.length === 10;
  accountTableWrap.classList.toggle("reserve-page-height", reservePageHeight);
  accountTableWrap.classList.toggle("ten-row-layout", tenRowLayout);
  accountTableWrap.classList.toggle("fill-ten-rows", fillTenRows);

  for (const account of pageAccounts) {
    const row = document.createElement("tr");

    const identity = node("td");
    identity.append(node("span", account.email_address, "account-email"));
    const simulator = simulatorMailboxSettings.get(account.id);
    const transports = [
      simulator?.api_enabled ? "API" : "",
      simulator?.smtp_enabled ? "SMTP" : "",
    ].filter(Boolean);
    identity.append(node("small", `Provider simulation: ${!simulator ? "Unavailable" : transports.join(" + ") || "Off"}`, "muted"));
    if (account.mail_cleared_at) {
      const note = node("small", undefined, "mail-cleared-note");
      note.append(node("span", "Mail cleared", "mail-cleared-badge"));
      note.append(node("span", formatShortDate(account.mail_cleared_at), "muted"));
      note.title = `${account.mail_cleared_count} messages removed on ${new Date(account.mail_cleared_at).toLocaleString("en-AU")}`;
      identity.append(note);
    }
    row.append(identity);

    const roleLabel =
      account.role === "platform_admin"
        ? "Platform admin"
        : account.role === "tenant_admin"
          ? "Tenant admin"
          : "Mailbox";
    const roleCell = node("td");
    roleCell.append(node("span", roleLabel, "role-badge"));
    row.append(roleCell);
    if (account.retention_exempt || account.role === 'platform_admin') {
      const label = 'Mail protected from automatic cleanup';
      const note = node('small', label, 'retention-exempt-note');
      note.title = account.role === 'platform_admin' ? 'Protected automatically while this account is a platform admin.' : 'Protected by a manually enabled cleanup exemption.';
      identity.append(note);
    }

    const disabled = Boolean(account.disabled_at);
    const status = node(
      "span",
      disabled ? "Disabled" : "Active",
      disabled ? "status disabled" : "status active",
    );
    const statusCell = node("td");
    statusCell.append(status);
    row.append(statusCell);

    row.append(node("td", account.message_count));
    row.append(node("td", formatShortDate(account.last_used_at)));

    const actions = node("td", undefined, "row-actions");
    const menu = document.createElement("details");
    menu.className = "row-menu";
    const summary = document.createElement("summary");
    summary.textContent = "⋯";
    summary.setAttribute("aria-label", `Actions for ${account.email_address}`);
    const popover = node("div", undefined, "row-menu-popover");

    const roleControl = node("label", undefined, "menu-field");
    roleControl.append(node("span", "Role"));
    const role = document.createElement("select");
    role.setAttribute("aria-label", `Role for ${account.email_address}`);
    for (const value of ["mailbox", "tenant_admin", "platform_admin"]) {
      const option = document.createElement("option");
      option.value = value;
      option.textContent =
        value === "platform_admin"
          ? "Platform admin"
          : value === "tenant_admin"
            ? "Tenant admin (manage assignments below)"
            : "Mailbox";
      option.selected = account.role === value;
      option.disabled = value === "tenant_admin";
      role.append(option);
    }
    role.disabled = account.id === viewerId || account.role === "tenant_admin";
    role.addEventListener("change", () => {
      menu.open = false;
      void mutateAccount(account, { role: role.value });
    });
    roleControl.append(role);

    const expired =
      account.expires_at && new Date(account.expires_at) <= new Date();
    const reset = node("button", "Reset password", "menu-action");
    reset.type = "button";
    reset.disabled = account.id === viewerId || disabled || Boolean(expired);
    reset.addEventListener("click", () => void resetPassword(account));

    const toggle = node(
      "button",
      disabled ? "Enable account" : "Disable account",
      disabled ? "menu-action" : "menu-action danger-text",
    );
    toggle.type = "button";
    toggle.disabled = account.id === viewerId;
    toggle.addEventListener("click", () => {
      menu.open = false;
      void mutateAccount(account, { disabled: !disabled });
    });

    const openTest = node("button", "Open test mailbox", "menu-action");
    openTest.type = "button";
    openTest.disabled = disabled || Boolean(expired);
    openTest.addEventListener("click", () => {
      menu.open = false;
      void openTestMailbox(account);
    });

    const tenantAccess = node(
      "button",
      account.role === "tenant_admin"
        ? "Manage Tenant Admin access"
        : "Grant Tenant Admin access",
      "menu-action",
    );
    tenantAccess.type = "button";
    tenantAccess.disabled =
      account.id === viewerId ||
      account.role === "platform_admin" ||
      disabled ||
      Boolean(expired);
    tenantAccess.addEventListener("click", () => {
      menu.open = false;
      void manageTenantAdminAssignments(account);
    });

    const simulatorAction = node("button", "Provider simulation", "menu-action");
    simulatorAction.type = "button";
    simulatorAction.addEventListener("click", () => {
      menu.open = false;
      void openSimulatorAdmin(account);
    });
    const retention = node("div", undefined, "menu-field retention-exemption-control");
    const retentionLabel = node("span", "Exempt from inactivity cleanup");
    const retentionSwitch = node("button", undefined, "retention-switch");
    retentionSwitch.type = "button";
    retentionSwitch.setAttribute("role", "switch");
    retentionSwitch.setAttribute("aria-label", `Exempt ${account.email_address} from inactivity cleanup`);
    retentionSwitch.setAttribute("aria-checked", String(account.role === "platform_admin" || Boolean(account.retention_exempt)));
    retentionSwitch.disabled = account.role === "platform_admin";
    retentionSwitch.append(node("span", undefined, "retention-switch-thumb"));
    if (account.role === "platform_admin") retention.title = "Platform admins are automatically exempt while they hold this role.";
    retentionSwitch.addEventListener("click", () => {
      menu.open = false;
      void mutateAccount(account, { retentionExempt: !account.retention_exempt });
    });
    retention.append(retentionLabel, retentionSwitch);
    popover.append(roleControl, retention, openTest, tenantAccess, simulatorAction, reset, toggle);
    menu.append(summary, popover);
    actions.append(menu);
    row.append(actions);
    accountsBody.append(row);
  }
}

function clearCreatedCredentials() {
  lastCreatedCredentials = null;
  $("created-user").textContent = "";
  $("created-pass").textContent = "";
  $("created-smtp").textContent = "";
  createdCredentials.hidden = true;
}

function showCreatedCredentials(account, kind = "created") {
  lastCreatedCredentials = {
    user: account.user,
    pass: account.pass,
    smtp: `${account.smtp.host}:${account.smtp.port}`,
  };
  $("credentials-eyebrow").textContent =
    kind === "reset" ? "PASSWORD RESET" : "MAILBOX CREATED";
  $("credentials-title").textContent =
    kind === "reset"
      ? "Store this new password now"
      : "Store these credentials now";
  $("credentials-message").textContent =
    kind === "reset"
      ? "The old password and browser sessions are no longer valid. This new password cannot be retrieved again from Mail Sandbox."
      : "The password cannot be retrieved again from Mail Sandbox.";
  $("created-user").textContent = account.user;
  $("created-pass").textContent = account.pass;
  $("created-smtp").textContent =
    `${account.smtp.host}:${account.smtp.port} · SMTP AUTH · ${account.smtp.requireTLS ? "STARTTLS required" : account.smtp.starttls ? "STARTTLS" : "plaintext"}`;
  createdCredentials.hidden = false;
}

function setCreatePanelOpen(open, { reset = false } = {}) {
  if (open) openCreationFlyout("account");
  else closeCreationFlyout({ reset });
}

async function createMailbox(event) {
  event.preventDefault();
  clearError();
  clearCreatedCredentials();
  const submit = $("create-submit");
  submit.disabled = true;
  try {
    const payload = { domain: createDomain.value };
    const requestor = $("create-requestor").value.trim();
    const version = $("create-version").value.trim();
    if (requestor) payload.requestor = requestor;
    if (version) payload.version = version;
    const account = await request("/admin/accounts", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    setCreatePanelOpen(false, { reset: true });
    showCreatedCredentials(account);
    await load();
  } catch (error) {
    $("create-account-status").textContent = error.message;
  } finally {
    submit.disabled = false;
  }
}

async function copyCreatedCredentials() {
  if (!lastCreatedCredentials) return;
  const text = [
    `Username: ${lastCreatedCredentials.user}`,
    `Password: ${lastCreatedCredentials.pass}`,
    `SMTP: ${lastCreatedCredentials.smtp}`,
  ].join("\n");
  await navigator.clipboard.writeText(text);
  $("copy-credentials").textContent = "Copied";
  window.setTimeout(() => {
    $("copy-credentials").textContent = "Copy credentials";
  }, 1200);
}

async function loadLogs() {
  const requestSerial = ++logRequestSerial;

  if (!logHasLoaded) {
    logNotice.hidden = true;
    applicationLog.hidden = true;
    logMeta.replaceChildren();
    logTailBadge.hidden = true;
  }

  try {
    const result = await request(
      `/admin/logs?${new URLSearchParams({ lines: logLines.value })}`,
    );
    if (requestSerial !== logRequestSerial) return;

    const identity = node("div");
    identity.append(
      node("strong", result.fileName || "No configured log"),
      node("small", `Read ${formatDate(result.readAt)}`),
    );
    logMeta.replaceChildren(identity);
    logTailBadge.hidden = !result.truncated;
    logNotice.hidden = true;

    if (!result.available) {
      applicationLog.hidden = true;
      logNotice.textContent =
        result.message || "Application log is unavailable.";
      logNotice.hidden = false;
      logHasLoaded = true;
      return;
    }

    applicationLog.textContent = result.lines.length
      ? result.lines.join("\n")
      : "(no log entries in the selected tail)";
    applicationLog.hidden = false;
    logHasLoaded = true;

    requestAnimationFrame(() => {
      applicationLog.scrollTop = applicationLog.scrollHeight;
    });
  } catch (error) {
    if (requestSerial !== logRequestSerial) return;
    logNotice.textContent =
      error instanceof Error ? error.message : String(error);
    logNotice.hidden = false;
  }
}

function activityQueryString() {
  if (
    activityRange.value === "custom" &&
    activityStart.value &&
    activityEnd.value
  ) {
    return new URLSearchParams({
      start: activityStart.value,
      end: activityEnd.value,
    }).toString();
  }
  const range = ["7", "30", "90"].includes(activityRange.value)
    ? activityRange.value
    : "30";
  return new URLSearchParams({ range }).toString();
}

async function loadActivity() {
  clearError();
  try {
    const activity = await request(`/admin/activity?${activityQueryString()}`);
    renderActivity(activity);
  } catch (error) {
    showError(error);
  }
}

async function load() {
  clearError();
  const q = search.value.trim();
  try {
    const [overview, result, activity] = await Promise.all([
      request("/admin/overview"),
      request(`/admin/accounts?${new URLSearchParams({ q })}`),
      request(`/admin/activity?${activityQueryString()}`),
    ]);
    viewerId = overview.viewer.id;
    if (notificationViewerId !== viewerId) {
      stopNewMail();
      notificationViewerId = viewerId;
      stopNewMailNotifications = startPlatformNewMail({
        mailboxId: viewerId,
        request,
        document,
        window,
      });
    }
    $("viewer").textContent = `Signed in as ${overview.viewer.email}`;
    const localPart = String(overview.viewer.email || "A").split("@")[0];
    const initials =
      localPart
        .split(/[._-]+/)
        .filter(Boolean)
        .slice(0, 2)
        .map((part) => part[0])
        .join("")
        .toUpperCase() || "A";
    $("viewer-avatar").textContent = initials;
    renderCards(overview);
    renderActivity(activity);
    renderDomains(overview.domains);
    renderPolicy(overview.policy);
    renderAccounts(result.accounts);
    // A separate, read-only Platform Admin summary keeps defaults visible,
    // including accounts for which no simulator settings row exists.
    void refreshSimulatorAccountIndicators();
    dashboard.hidden = false;
    await loadMailboxTestSessions();
    await loadEmailPolicies();
    await loadAdministrationActivity();
  } catch (error) {
    stopNewMail();
    dashboard.hidden = true;
    showError(error);
  }
}

async function bootstrap() {
  try {
    const session = await request("/session");
    csrf = session.csrf;
    await load();
    await loadLogs();
    if (tabFromHash() === "security") await loadConnectionSecurity();
  } catch (error) {
    showError(error);
    $("viewer").textContent =
      "Sign in with a platform administrator account to continue.";
  }
}

for (const button of tabButtons) {
  button.addEventListener("click", () =>
    selectAdminTab(button.dataset.adminTab),
  );
  button.addEventListener("keydown", (event) =>
    moveAdminTab(event, button.dataset.adminTab),
  );
}
window.addEventListener("hashchange", () =>
  selectAdminTab(tabFromHash(), { syncHash: false }),
);
selectAdminTab(tabFromHash());

createMailboxButton.addEventListener("click", () => {
  clearError();
  clearCreatedCredentials();
  setCreatePanelOpen(true);
});
createForm.addEventListener("submit", (event) => void createMailbox(event));
$("copy-credentials").addEventListener(
  "click",
  () => void copyCreatedCredentials().catch(showError),
);
$("dismiss-credentials").addEventListener("click", clearCreatedCredentials);
$("refresh").addEventListener("click", () => void load());
$("refresh-logs").addEventListener("click", () => void loadLogs());
logLines.addEventListener("change", () => void loadLogs());
accountPageSize.addEventListener("change", () => {
  accountPage = 1;
  accountsPerPage =
    accountPageSize.value === "all"
      ? Number.POSITIVE_INFINITY
      : Number(accountPageSize.value);
  renderAccounts(loadedAccounts);
  accountTableWrap.scrollTop = 0;
});
search.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    accountPage = 1;
    void load();
  }
});
statusFilter.addEventListener("change", () => {
  accountPage = 1;
  renderAccounts(loadedAccounts);
  accountTableWrap.scrollTop = 0;
});
roleFilter.addEventListener("change", () => {
  accountPage = 1;
  renderAccounts(loadedAccounts);
  accountTableWrap.scrollTop = 0;
});
$("activity-reset").addEventListener("click", resetActivitySelection);
activityRange.addEventListener("change", () => {
  if (activityRange.value === "custom") {
    if (currentActivity) {
      activityStart.value = currentActivity.start;
      activityEnd.value = currentActivity.end;
    }
    activityCustomRange.hidden = false;
    activityStart.focus();
    return;
  }
  activityCustomRange.hidden = true;
  void loadActivity();
});
activityCustomRange.addEventListener("submit", (event) => {
  event.preventDefault();
  void loadActivity();
});
$("test-sessions-refresh")?.addEventListener(
  "click",
  () => void loadMailboxTestSessions(),
);

$("sign-out").addEventListener("click", async () => {
  stopNewMail();
  try {
    await request("/admin/session", { method: "DELETE" });
  } finally {
    // Replace rather than push so Back does not return to an authenticated admin page.
    // A replaced session stays on the notice instead of opening the new account.
    if (!window.mailSandboxSession.lost()) window.location.replace(`${window.mailSandboxBase ?? ""}/`);
  }
});

// HLP-120/HLP-122: explicit local routing and bounded SMTP security controls.
(function installRoutingAndSecurityPanels() {
  const accountsPanel = document.querySelector("#panel-accounts");
  const logsPanel = document.querySelector("#panel-logs");

  if (accountsPanel && !$("recipient-routing-surface")) {
    accountsPanel.insertAdjacentHTML(
      "beforeend",
      `<section id="recipient-routing-surface" class="surface admin-extension-surface recipient-routing-surface creation-flyout" role="dialog" aria-modal="true" aria-labelledby="recipient-routing-heading" hidden>
        <div class="section-heading routing-section-heading"><div>
          <h2 id="recipient-routing-heading">Local recipient routing</h2>
          <p class="muted">Capture addresses that look external while keeping every delivery inside Mail Sandbox.</p>
        </div><button id="recipient-routing-close" class="flyout-close-button creation-flyout-close" type="button" aria-label="Close recipient routing"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M5 5 19 19 M19 5 5 19"></path></svg></button></div>
        <div class="routing-workflow">
          <section class="routing-step" aria-labelledby="routing-step-mailbox">
            <div class="routing-step-heading">
              <span class="routing-step-number" aria-hidden="true">1</span>
              <div><h3 id="routing-step-mailbox">Create a local mailbox</h3>
              <p>Use the address you want Mail Sandbox to represent locally, such as <code>developer@example.test</code>.</p></div>
            </div>
            <form id="external-identity-form" class="extension-form routing-form">
              <label><span>Mailbox address</span>
                <input id="external-identity-email" type="email" placeholder="developer@example.test" required maxlength="254">
              </label>
              <div class="routing-form-actions">
                <button id="external-identity-submit" type="submit">Create mailbox</button>
                <span id="external-identity-status" class="routing-inline-status muted"></span>
              </div>
              <div id="external-identity-result" class="extension-result credential-result" hidden></div>
            </form>
            <div class="managed-identities">
              <span class="routing-mini-label">Available local mailboxes</span>
              <div id="external-identities-list" class="identity-chip-list"></div>
            </div>
          </section>
          <div class="routing-flow" aria-hidden="true"><span>→</span></div>
          <section class="routing-step" aria-labelledby="routing-step-rule">
            <div class="routing-step-heading">
              <span class="routing-step-number" aria-hidden="true">2</span>
              <div><h3 id="routing-step-rule">Route matching recipients</h3>
              <p>Match a specific address pattern, then choose which local mailbox receives it.</p></div>
            </div>
            <form id="recipient-rule-form" class="extension-form routing-form">
              <label><span>Match recipient</span>                <input id="recipient-rule-pattern" placeholder="pjeffery+*@gmail.com" required maxlength="254">
                <small>Use <code>*</code> only where the variable part of the address belongs.</small>
              </label>
              <label><span>Deliver locally to</span>
                <select id="recipient-rule-target" required></select>
              </label>
              <div class="routing-form-actions">
                <button id="recipient-rule-submit" type="submit">Add routing rule</button>
                <span id="recipient-rule-status" class="routing-inline-status muted"></span>
              </div>
            </form>
          </section>
        </div>
        <section class="routing-rules-section" aria-labelledby="active-routing-rules">
          <div class="routing-rules-heading">
            <div><h3 id="active-routing-rules">Active routing rules</h3>
            <p class="muted">Only these explicit matches are redirected to local mailboxes.</p></div>
          </div>
          <div id="recipient-rules-list" class="extension-list routing-rules-list"></div>
        </section>
      </section>`,
    );
  }

  // Routing is appended dynamically, after the static Accounts footer.
  // Move the existing audit disclosure to the actual end of the page.
  // This preserves its event target and keeps a single activity history.
  if (accountsPanel) {
    const footer = accountsPanel.querySelector(".accounts-activity-footer");
    if (footer) accountsPanel.append(footer);
  }
  if (logsPanel && !$("smtp-security-surface")) {
    logsPanel.insertAdjacentHTML(
      "beforeend",
      `<section id="smtp-security-surface" class="surface admin-extension-surface smtp-security-surface" role="tabpanel" aria-labelledby="log-view-tab-smtp-security" data-log-view-panel="smtp-security" hidden>
        <div class="section-heading"><div>
          <h2>SMTP security</h2>
          <p class="muted">Application security events. Current host Fail2ban bans remain operator-only.</p>
        </div>
        <button id="smtp-security-refresh" type="button" class="secondary-action"><span aria-hidden="true">↻</span> Refresh</button></div>
        <form id="smtp-security-filters" class="smtp-security-filters">
          <label class="security-field" for="smtp-security-ip"><span>Source IP</span>
            <input id="smtp-security-ip" type="text" placeholder="IPv4 or IPv6 (optional)" autocomplete="off" spellcheck="false" maxlength="64">
          </label>
          <label class="security-field" for="smtp-security-day"><span>UTC day</span>
            <input id="smtp-security-day" type="date">
          </label>
          <button type="submit" class="secondary-action">Search</button>
          <button id="smtp-security-clear" type="button" class="secondary-action">Clear</button>
        </form>
        <p class="muted smtp-security-note">Searches the retained SMTP security log. Older events may take more than one page; removed or rotated logs cannot be recovered here.</p>
        <div id="smtp-security-counters" class="security-counter-grid"></div>
        <div id="smtp-security-events" class="extension-list"></div>
        <div class="smtp-security-pagination">
          <span id="smtp-security-status" role="status" aria-live="polite" class="muted"></span>
          <button id="smtp-security-older" type="button" class="secondary-action" hidden>Older events</button>
        </div>
      </section>`,
    );
  }

  // SMTP security is inserted after the static Logs markup. Keep the
  // administration activity disclosure after both log views, not between them.
  // Moving the existing element preserves its unique audit-event target.
  if (logsPanel) {
    const logsActivityFooter = $("logs-events")?.closest("details.admin-about");
    if (logsActivityFooter?.parentElement === logsPanel)
      logsPanel.append(logsActivityFooter);
  }

  const validLogViews = ["application", "smtp-security", "port-activity"];
  const logViewTabs = [...document.querySelectorAll("[data-log-view-tab]")];

  function selectLogView(name, { focus = false } = {}) {
    const selected = validLogViews.includes(name) ? name : "application";
    for (const button of logViewTabs) {
      const active = button.dataset.logViewTab === selected;
      button.setAttribute("aria-selected", String(active));
      button.tabIndex = active ? 0 : -1;
      if (active && focus) button.focus();
    }
    for (const panel of document.querySelectorAll("[data-log-view-panel]"))
      panel.hidden = panel.dataset.logViewPanel !== selected;
  }

  function moveLogViewTab(event, current) {
    const index = validLogViews.indexOf(current);
    let next = current;
    if (event.key === "ArrowRight")
      next = validLogViews[(index + 1) % validLogViews.length];
    if (event.key === "ArrowLeft")
      next =
        validLogViews[
          (index - 1 + validLogViews.length) % validLogViews.length
        ];
    if (event.key === "Home") next = validLogViews[0];
    if (event.key === "End") next = validLogViews[validLogViews.length - 1];
    if (next === current) return;
    event.preventDefault();
    selectLogView(next, { focus: true });
    if (next === "smtp-security") void loadSmtpSecurity();
    if (next === "port-activity") void loadPortActivity();
  }

  const escapeHtml = (value) =>
    String(value ?? "").replace(
      /[&<>"']/g,
      (character) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[character],
    );
  let managedExternalAccounts = [];

  async function extensionRequest(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body) headers["Content-Type"] = "application/json";
    const response = await window.mailSandboxSession.fetch(
      url,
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

  let tenantData = { consumers: [], namespaces: [], events: [] };
  let tenantAdminCoverage = new Map();
  let deletionReviewNamespaceId = null;
  let deletionReviewSerial = 0;
  let deletionReviewBusy = false;
  let authorityReviewId = null;
  let authorityTenantName = null;
  let tenantEditorState = null;
  let tenantEditorReturnFocus = null;
  let tenantWizardState = null;

  function applicationCredentialPath(applicationId, kind) {
    const base = `/api/v1/admin/applications/${encodeURIComponent(applicationId)}`;
    if (kind === "application" || kind === "restricted") return `${base}/credentials`;
    return `${base}/${kind === "submission" ? "submission-keys" : "reconciliation-keys"}`;
  }

  async function createApplicationCredential(kind) {
    if (!tenantEditorState || tenantEditorState.draft.type !== "consumer") return;
    const application = tenantEditorState.draft;
    const canonical = kind === "application" || kind === "restricted";
    const name = window.prompt(
      kind === "application"
        ? "Name this Application credential"
        : kind === "restricted"
          ? "Name this restricted Application credential"
          : kind === "submission"
            ? "Name this legacy Application submission credential"
            : "Name this legacy Application Tenant reconciliation credential",
      `${application.slug}/staging`,
    );
    if (!name) return;

    let body = { name };
    if (kind === "restricted") {
      const available = application.capabilities || [];
      if (!available.length) {
        tenantEditorState.message =
          "Enable at least one Application capability before creating a restricted credential.";
        updateTenantEditorChrome();
        return;
      }
      const selected = window.prompt(
        `Enter a comma-separated subset of current Application capabilities:\n${available.join(", ")}`,
        available.join(","),
      );
      if (!selected) return;
      const capabilities = [...new Set(selected.split(",").map((value) => value.trim()).filter(Boolean))];
      const invalid = capabilities.filter((value) => !available.includes(value));
      if (!capabilities.length || invalid.length) {
        tenantEditorState.message = invalid.length
          ? `Unknown or unavailable capabilities: ${invalid.join(", ")}`
          : "Choose at least one capability for a restricted credential.";
        updateTenantEditorChrome();
        return;
      }
      body = { name, capabilities };
    }

    try {
      const result = await extensionRequest(
        applicationCredentialPath(application.id, kind),
        { method: "POST", body: JSON.stringify(body) },
      );
      const secret = canonical
        ? result.application_key
        : kind === "submission"
          ? result.submission_key
          : result.reconciliation_key;
      const label =
        kind === "application"
          ? "Application credential created — copy it now"
          : kind === "restricted"
            ? "Restricted Application credential created — copy it now"
            : kind === "submission"
              ? "Legacy submission credential created — copy it now"
              : "Legacy reconciliation credential created — copy it now";
      const box = $("application-credential-result");
      if (box) {
        box.hidden = false;
        box.innerHTML = `<strong>${escapeHtml(label)}</strong>
        <div class="credential-value">
          <code>${escapeHtml(secret)}</code>
          <button type="button" class="secondary-action" data-copy-application-credential>Copy credential</button>
        </div>
        <small>Mail Sandbox stores only a hash. This secret will not be shown again.</small>`;
        box
          .querySelector("[data-copy-application-credential]")
          ?.addEventListener("click", async (event) => {
            await navigator.clipboard.writeText(secret);
            event.currentTarget.textContent = "Copied";
            window.setTimeout(() => {
              event.currentTarget.textContent = "Copy credential";
            }, 1200);
          });
      }
    } catch (error) {
      tenantEditorState.message = error.message;
      updateTenantEditorChrome();
    }
  }

  async function manageApplicationCredentials(kind) {
    if (!tenantEditorState || tenantEditorState.draft.type !== "consumer") return;
    const application = tenantEditorState.draft;
    try {
      const result = await extensionRequest(
        applicationCredentialPath(application.id, kind),
      );
      const live = (result.keys || []).filter((key) => !key.revoked_at);
      if (!live.length) {
        tenantEditorState.message =
          kind === "application"
            ? "No active Application credentials. Use Create credential to issue one."
            : `No active legacy ${kind} credentials.`;
        updateTenantEditorChrome();
        return;
      }
      const choice = window.prompt(
        `Active ${kind === "application" ? "Application" : `legacy ${kind}`} credentials for ${application.name}:\n${live
          .map((key, index) => {
            if (kind !== "application") return `${index + 1}. ${key.name}`;
            const scope =
              key.scope_mode === "restricted"
                ? `restricted: ${(key.capabilities || []).join(", ")}`
                : "all current Application capabilities";
            return `${index + 1}. ${key.name} — ${scope}`;
          })
          .join("\n")}\n\nEnter a number to revoke, or Cancel to keep them.`,
      );
      if (!choice) return;
      const index = Number(choice) - 1;
      if (!Number.isInteger(index) || !live[index])
        throw new Error("Choose a valid credential number.");
      if (!window.confirm(`Revoke credential “${live[index].name}”?`)) return;
      await extensionRequest(
        `${applicationCredentialPath(application.id, kind)}/${encodeURIComponent(live[index].id)}`,
        { method: "DELETE" },
      );
      tenantEditorState.message = `Revoked ${live[index].name}.`;
      updateTenantEditorChrome();
    } catch (error) {
      tenantEditorState.message = error.message;
      updateTenantEditorChrome();
    }
  }

  const cloneTenantEditorValue = (value) =>
    JSON.parse(JSON.stringify(value));

  function tenantEditorMutable(snapshot) {
    if (!snapshot) return null;
    if (snapshot.type === "consumer")
      return {
        disabled: snapshot.disabled,
        capabilities: [...snapshot.capabilities].sort(),
      };
    if (snapshot.type === "access")
      return {
        disabled: snapshot.disabled,
        permissions: [...snapshot.permissions].sort(),
      };
    return {
      disabled: snapshot.disabled,
      domains: snapshot.domains.map((domain) => ({
        domain: domain.domain,
        disabled: domain.disabled,
        remove: Boolean(domain.remove),
      })),
      mailboxes: snapshot.mailboxes.map((mailbox) => ({
        id: mailbox.id,
        disabled: mailbox.disabled,
        remove: Boolean(mailbox.remove),
      })),
    };
  }

  function tenantEditorHasChanges() {
    if (!tenantEditorState) return false;
    return (
      JSON.stringify(tenantEditorMutable(tenantEditorState.original)) !==
      JSON.stringify(tenantEditorMutable(tenantEditorState.draft))
    );
  }

  function consumerEditorSnapshot(consumerId) {
    const consumer = tenantData.consumers.find(
      (item) => item.id === consumerId,
    );
    if (!consumer) return null;
    return {
      type: "consumer",
      id: consumer.id,
      name: consumer.name,
      slug: consumer.slug,
      disabled: Boolean(consumer.disabled_at),
      namespaceCount: Number(consumer.namespace_count || 0),
      domainCount: Number(consumer.domain_count || 0),
      mailboxCount: Number(consumer.mailbox_count || 0),
      capabilities: Array.isArray(consumer.capabilities)
        ? [...consumer.capabilities].sort()
        : [],
      capabilityCatalog: Array.isArray(tenantData.application_capabilities)
        ? tenantData.application_capabilities
        : [],
      permissionCatalog: Array.isArray(tenantData.tenant_access_permissions)
        ? tenantData.tenant_access_permissions
        : [],
      tenantAccess: tenantData.namespaces.flatMap((namespace) =>
        (namespace.bindings || [])
          .filter((binding) => binding.consumer_id === consumer.id)
          .map((binding) => ({
            tenantId: namespace.id,
            tenantName: namespace.name,
            externalRef: binding.external_ref || "",
            disabled: Boolean(binding.disabled_at),
            tenantDisabled: Boolean(namespace.disabled_at),
            permissions: Array.isArray(binding.permissions)
              ? [...binding.permissions].sort()
              : [],
          })),
      ),
    };
  }

  function namespaceEditorSnapshot(namespaceId) {
    const namespace = tenantData.namespaces.find(
      (item) => item.id === namespaceId,
    );
    if (!namespace) return null;
    return {
      type: "namespace",
      id: namespace.id,
      name: namespace.name,
      disabled: Boolean(namespace.disabled_at),
      permissionCatalog: Array.isArray(tenantData.tenant_access_permissions)
        ? tenantData.tenant_access_permissions
        : [],
      bindings: (namespace.bindings || []).map((binding) => ({
        consumerId: binding.consumer_id,
        consumerName: binding.consumer_name,
        externalRef: binding.external_ref || "",
        disabled: Boolean(binding.disabled_at),
        consumerDisabled: Boolean(binding.consumer_disabled_at),
        permissions: Array.isArray(binding.permissions)
          ? [...binding.permissions].sort()
          : [],
      })),
      domains: (tenantData.domains || [])
        .filter((domain) => domain.namespace_id === namespace.id)
        .map((domain) => ({
          domain: domain.domain,
          disabled: Boolean(domain.disabled_at),
          remove: false,
        })),
      mailboxes: (tenantData.mailboxes || [])
        .filter((mailbox) => mailbox.namespace_id === namespace.id)
        .map((mailbox) => ({
          id: mailbox.id,
          email: mailbox.email_address,
          personName: [mailbox.first_name, mailbox.last_name]
            .filter(Boolean)
            .join(" "),
          service:
            (mailbox.role || "mailbox") === "mailbox" &&
            !mailbox.first_name &&
            !mailbox.last_name,
          disabled: Boolean(mailbox.disabled_at),
          messageCount: Number(mailbox.message_count || 0),
          recipientRuleCount: Number(mailbox.recipient_rule_count || 0),
          apiKeyCount: Number(mailbox.api_key_count || 0),
          remove: false,
        })),
    };
  }

  function tenantAccessEditorSnapshot(consumerId, namespaceId) {
    const consumer = tenantData.consumers.find(
      (item) => item.id === consumerId,
    );
    const namespace = tenantData.namespaces.find(
      (item) => item.id === namespaceId,
    );
    const binding = (namespace?.bindings || []).find(
      (item) => item.consumer_id === consumerId,
    );
    if (!consumer || !namespace || !binding) return null;
    return {
      type: "access",
      id: `${consumerId}:${namespaceId}`,
      name: `${consumer.name} access to ${namespace.name}`,
      consumerId,
      namespaceId,
      applicationName: consumer.name,
      applicationSlug: consumer.slug,
      tenantName: namespace.name,
      externalRef: binding.external_ref || "",
      disabled: Boolean(binding.disabled_at),
      applicationDisabled: Boolean(consumer.disabled_at),
      tenantDisabled: Boolean(namespace.disabled_at),
      capabilities: Array.isArray(consumer.capabilities)
        ? [...consumer.capabilities].sort()
        : [],
      capabilityCatalog: Array.isArray(tenantData.application_capabilities)
        ? tenantData.application_capabilities
        : [],
      permissions: Array.isArray(binding.permissions)
        ? [...binding.permissions].sort()
        : [],
      permissionCatalog: Array.isArray(tenantData.tenant_access_permissions)
        ? tenantData.tenant_access_permissions
        : [],
    };
  }

  function tenantPermissionSummary(permissions, catalog) {
    if (!permissions?.length) return "No permissions";
    return permissions
      .map(
        (key) =>
          catalog.find((permission) => permission.key === key)?.label || key,
      )
      .join(", ");
  }

  function tenantToggleMarkup({
    kind,
    key = "",
    checked,
    disabled = false,
    label = "Enabled",
  }) {
    return `<label class="tenant-toggle">
      <span class="tenant-toggle-label">${escapeHtml(label)}</span>
      <span class="tenant-switch">
        <input type="checkbox" role="switch"
          data-editor-toggle="${escapeHtml(kind)}"
          data-key="${escapeHtml(key)}"
          ${checked ? "checked" : ""}
          ${disabled ? "disabled" : ""}>
        <span class="tenant-switch-track" aria-hidden="true"></span>
      </span>
    </label>`;
  }

  function updateTenantEditorChrome() {
    if (!tenantEditorState) return;
    const dirty = tenantEditorHasChanges();
    $("tenant-editor-dirty").hidden = !dirty;
    const update = $("tenant-editor-update");
    update.disabled = !dirty || Boolean(tenantEditorState.saving);
    update.textContent = tenantEditorState.saving ? "Updating…" : "Update";
    $("tenant-editor-message").textContent = tenantEditorState.message || "";
  }

  // Adding a mailbox applies immediately, unlike the drafted changes around it,
  // because the generated password can only be shown once.
  function tenantAddMailboxMarkup(draft) {
    const form = tenantEditorState.addMailbox || {};
    if (form.created)
      return `<div class="tenant-add-mailbox" role="status">
        <p><strong>Mailbox created.</strong> Copy these credentials now. The password will not be shown again.</p>
        <dl>
          <dt>Username</dt><dd><code>${escapeHtml(form.created.user)}</code></dd>
          <dt>Password</dt><dd><code>${escapeHtml(form.created.pass)}</code></dd>
          <dt>SMTP server</dt><dd><code>${escapeHtml(`${form.created.smtp.host}:${form.created.smtp.port}`)}</code></dd>
        </dl>
        <button type="button" class="secondary-action" data-add-mailbox-done>Done</button>
      </div>`;
    if (tenantEditorState.original.disabled)
      return '<p class="muted tenant-editor-empty">Enable this tenant and select Update before adding a mailbox.</p>';
    const domains = draft.domains.filter(
      (domain) =>
        !domain.remove &&
        tenantEditorState.original.domains.some(
          (saved) => saved.domain === domain.domain && !saved.disabled,
        ),
    );
    if (!domains.length)
      return '<p class="muted tenant-editor-empty">Add or enable a restricted domain before adding a mailbox.</p>';
    const service = form.type === "service";
    return `<form class="tenant-add-mailbox" data-add-mailbox-form novalidate>
      <div class="create-field-grid">
        <label class="create-field">
          <span class="create-field-label">Type</span>
          <select name="type">
            <option value="person"${service ? "" : " selected"}>Mailbox (a person)</option>
            <option value="service"${service ? " selected" : ""}>Service mailbox (an application)</option>
          </select>
        </label>
      </div>
      <div class="create-field-grid"${service ? " hidden" : ""}>
        <label class="create-field">
          <span class="create-field-label">First name</span>
          <input name="firstName" maxlength="100" autocomplete="off" value="${escapeHtml(form.firstName || "")}">
        </label>
        <label class="create-field">
          <span class="create-field-label">Last name</span>
          <input name="lastName" maxlength="100" autocomplete="off" value="${escapeHtml(form.lastName || "")}">
        </label>
      </div>
      <div class="create-field-grid">
        <label class="create-field">
          <span class="create-field-label">Local part</span>
          <input name="localPart" maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="${service ? "no-reply" : "jane"}" value="${escapeHtml(form.localPart || "")}">
        </label>
        <label class="create-field">
          <span class="create-field-label">Restricted domain</span>
          <select name="domain">${domains
            .map(
              (domain) =>
                `<option value="${escapeHtml(domain.domain)}"${domain.domain === form.domain ? " selected" : ""}>@${escapeHtml(domain.domain)}</option>`,
            )
            .join("")}</select>
        </label>
      </div>
      ${form.error ? `<p class="tenant-editor-warning" role="alert">${escapeHtml(form.error)}</p>` : ""}
      <button type="submit" class="secondary-action"${form.saving ? " disabled" : ""}>${form.saving ? "Adding…" : "Add mailbox"}</button>
    </form>`;
  }

  async function addTenantMailbox() {
    const state = tenantEditorState;
    const form = state?.addMailbox;
    if (!form || form.saving || state.saving) return;
    const localPart = (form.localPart || "").trim().toLowerCase();
    if (!/^[a-z0-9_'+-]+(\.[a-z0-9_'+-]+)*$/.test(localPart) || localPart.length > 64) {
      form.error =
        "Enter only the part before @, using letters, numbers, dots, hyphens, underscores or plus signs.";
      renderTenantEditor();
      return;
    }
    const person =
      form.type === "service"
        ? {}
        : {
            firstName: (form.firstName || "").trim(),
            lastName: (form.lastName || "").trim(),
          };
    const namePattern = /^[\p{L}\p{M}][\p{L}\p{M} '.-]*$/u;
    if (Object.values(person).some((value) => !namePattern.test(value))) {
      form.error =
        "Enter a first and last name, using letters, spaces, apostrophes, full stops or hyphens.";
      renderTenantEditor();
      return;
    }
    form.saving = true;
    form.error = "";
    renderTenantEditor();
    try {
      const created = await extensionRequest("/api/v1/admin/tenant-mailboxes", {
        method: "POST",
        body: JSON.stringify({
          namespaceId: state.draft.id,
          email: `${localPart}@${form.domain}`,
          ...person,
        }),
      });
      state.addMailbox = { created };
    } catch (error) {
      form.saving = false;
      form.error = error.message;
      if (tenantEditorState === state) renderTenantEditor();
      return;
    }
    try {
      await loadTenantAdmin();
      // Keep any drafted changes while showing the new mailbox.
      if (tenantEditorState === state) rebaseTenantEditor(state.draft);
      await load();
    } catch {
      if (tenantEditorState === state) renderTenantEditor();
    }
  }

  function renderTenantEditor() {
    const layer = $("tenant-editor-layer");
    const content = $("tenant-editor-content");
    if (!layer || !content || !tenantEditorState) return;

    const draft = tenantEditorState.draft;
    layer.hidden = false;
    document.body.classList.add("tenant-editor-open");

    $("tenant-editor-title").textContent = draft.name;
    $("tenant-editor-subtitle").textContent =
      draft.type === "consumer"
        ? "Application"
        : draft.type === "access"
          ? "Tenant Access"
          : "Tenant";

    if (draft.type === "consumer") {
      content.innerHTML = `
        <section class="tenant-editor-section">
          <div class="tenant-editor-section-heading">
            <div>
              <h3>Application</h3>
              <p class="muted">A system that integrates with Mail Sandbox.</p>
            </div>
          </div>
          <div class="tenant-editor-row">
            <div class="tenant-editor-row-copy">
              <strong>${escapeHtml(draft.name)}</strong>
              <small><code>${escapeHtml(draft.slug)}</code> · ${escapeHtml(draft.namespaceCount)} tenants · ${escapeHtml(draft.domainCount)} domains · ${escapeHtml(draft.mailboxCount)} mailboxes</small>
            </div>
            ${tenantToggleMarkup({
              kind: "consumer",
              checked: !draft.disabled,
            })}
          </div>
        </section>
        <section class="tenant-editor-section">
          <div class="tenant-editor-section-heading">
            <div>
              <h3>Capabilities</h3>
              <p class="muted">Capabilities belong to the Application. They describe what the software can technically support; they do not grant Tenant authority.</p>
            </div>
          </div>
          ${
            draft.capabilityCatalog.length
              ? draft.capabilityCatalog
                  .map(
                    (capability) => `<div class="tenant-editor-row">
                      <div class="tenant-editor-row-copy">
                        <span class="tenant-access-kind is-capability">Application capability</span>
                        <strong>${escapeHtml(capability.label)}</strong>
                        <small>${escapeHtml(capability.description)}</small>
                      </div>
                      ${tenantToggleMarkup({
                        kind: "application-capability",
                        key: capability.key,
                        checked: draft.capabilities.includes(capability.key),
                      })}
                    </div>`,
                  )
                  .join("")
              : '<p class="muted tenant-editor-empty">No capability catalogue is available.</p>'
          }
        </section>
        <section class="tenant-editor-section">
          <div class="tenant-editor-section-heading">
            <div>
              <h3>Application credentials</h3>
              <p class="muted">Normally use one Application credential. It identifies this Application; Mail Sandbox evaluates the Application's current capabilities and the target Tenant Access permissions on every request.</p>
            </div>
          </div>
          <div class="tenant-editor-row">
            <div class="tenant-editor-row-copy">
              <span class="tenant-access-kind is-capability">Recommended</span>
              <strong>Application credential</strong>
              <small>One credential can be used for submission, Tenant status reads and reconciliation whenever those capabilities are enabled for this Application and permitted for the target Tenant.</small>
            </div>
            <div class="tenant-access-row-actions">
              <button type="button" class="secondary-action" data-app-credential-create="application"
                ${draft.capabilities.length ? "" : "disabled"}>
                Create credential
              </button>
              <button type="button" class="secondary-action" data-app-credential-manage="application">Manage</button>
            </div>
          </div>
          <div class="tenant-editor-row">
            <div class="tenant-editor-row-copy">
              <strong>Restricted Application credential</strong>
              <small>Optional least-privilege credential limited to a subset of this Application's current capabilities. It can never expand Application or Tenant authority.</small>
            </div>
            <div class="tenant-access-row-actions">
              <button type="button" class="secondary-action" data-app-credential-create="restricted"
                ${draft.capabilities.length ? "" : "disabled"}>
                Create restricted
              </button>
            </div>
          </div>
          <details class="tenant-editor-advanced">
            <summary>Advanced / legacy compatibility credentials</summary>
            <p class="muted">Separate submission and reconciliation credentials are retained only for older integrations during migration. New integrations should use an Application credential above.</p>
            <div class="tenant-editor-row">
              <div class="tenant-editor-row-copy">
                <strong>Legacy submission credentials</strong>
                <small>Compatibility path for integrations that have not yet migrated to a canonical Application credential.</small>
              </div>
              <div class="tenant-access-row-actions">
                <button type="button" class="secondary-action" data-app-credential-create="submission"
                  ${draft.capabilities.includes("api_submission") || draft.capabilities.includes("smtp_submission") ? "" : "disabled"}>
                  Create legacy
                </button>
                <button type="button" class="secondary-action" data-app-credential-manage="submission">Manage</button>
              </div>
            </div>
            <div class="tenant-editor-row">
              <div class="tenant-editor-row-copy">
                <strong>Legacy Tenant reconciliation credentials</strong>
                <small>Compatibility path for older bounded Tenant reconciliation integrations.</small>
              </div>
              <div class="tenant-access-row-actions">
                <button type="button" class="secondary-action" data-app-credential-create="reconciliation"
                  ${draft.capabilities.includes("tenant_reconcile") ? "" : "disabled"}>
                  Create legacy
                </button>
                <button type="button" class="secondary-action" data-app-credential-manage="reconciliation">Manage</button>
              </div>
            </div>
          </details>
          <div id="application-credential-result" class="credential-result" hidden></div>
        </section>
        <section class="tenant-editor-section">
          <div class="tenant-editor-section-heading">
            <div>
              <h3>Tenant access</h3>
              <p class="muted">Each relationship has its own lifecycle and permissions. Open it to change what this Application may do in that Tenant.</p>
            </div>
          </div>
          ${
            draft.tenantAccess.length
              ? draft.tenantAccess
                  .map(
                    (access) => `<div class="tenant-editor-row">
                      <div class="tenant-editor-row-copy">
                        <strong>${escapeHtml(access.tenantName)}</strong>
                        <small>${escapeHtml(
                          tenantPermissionSummary(
                            access.permissions,
                            draft.permissionCatalog,
                          ),
                        )}</small>
                        ${
                          access.externalRef
                            ? `<small class="muted">Integration ref: <code>${escapeHtml(access.externalRef)}</code></small>`
                            : ""
                        }
                      </div>
                      <div class="tenant-access-row-actions">
                        <span class="tenant-status-pill ${
                          access.disabled || access.tenantDisabled
                            ? "is-disabled"
                            : "is-active"
                        }">
                          ${
                            access.tenantDisabled
                              ? "Tenant disabled"
                              : access.disabled
                                ? "Access disabled"
                                : "Active"
                          }
                        </span>
                        <button type="button" class="secondary-action"
                          data-edit-tenant-access
                          data-consumer-id="${escapeHtml(draft.id)}"
                          data-namespace-id="${escapeHtml(access.tenantId)}"
                          aria-label="Edit ${escapeHtml(draft.name)} access to ${escapeHtml(access.tenantName)}">
                          Manage
                        </button>
                      </div>
                    </div>`,
                  )
                  .join("")
              : '<p class="muted tenant-editor-empty">No tenant access granted.</p>'
          }
        </section>`;
    } else if (draft.type === "access") {
      const permissionRows = draft.permissionCatalog.length
        ? draft.permissionCatalog
            .map((permission) => {
              const capability = draft.capabilityCatalog.find(
                (item) => item.key === permission.capability,
              );
              const hasCapability = draft.capabilities.includes(
                permission.capability,
              );
              return `<div class="tenant-editor-row ${
                hasCapability ? "" : "tenant-permission-unavailable"
              }">
                <div class="tenant-editor-row-copy">
                  <span class="tenant-access-kind is-permission">Tenant permission</span>
                  <strong>${escapeHtml(permission.label)}</strong>
                  <small>${escapeHtml(permission.description)}</small>
                  ${
                    hasCapability
                      ? `<small class="tenant-editor-requirement is-met">Supported by Application capability: ${escapeHtml(
                          capability?.label || permission.capability,
                        )}.</small>`
                      : `<small class="tenant-editor-requirement is-missing">Unavailable because ${escapeHtml(
                          draft.applicationName,
                        )} does not declare the Application capability “${escapeHtml(
                          capability?.label || permission.capability,
                        )}”. Enable that capability in the Application editor first.</small>`
                  }
                </div>
                ${tenantToggleMarkup({
                  kind: "tenant-access-permission",
                  key: permission.key,
                  checked: draft.permissions.includes(permission.key),
                  disabled: !hasCapability,
                  label: "Allowed",
                })}
              </div>`;
            })
            .join("")
        : '<p class="muted tenant-editor-empty">No Tenant Access permissions are defined.</p>';

      const effectiveBlocker = draft.applicationDisabled
        ? `${draft.applicationName} is disabled globally.`
        : draft.tenantDisabled
          ? `${draft.tenantName} is disabled.`
          : "";

      content.innerHTML = `
        <section class="tenant-editor-section tenant-access-context">
          <div class="tenant-editor-section-heading">
            <div>
              <h3>Tenant Access</h3>
              <p class="muted">This relationship connects one Application to one Tenant. Its permissions apply only here.</p>
            </div>
          </div>
          <div class="tenant-access-relationship" aria-label="Tenant Access relationship">
            <span><small>Application</small><strong>${escapeHtml(draft.applicationName)}</strong></span>
            <span class="tenant-access-arrow" aria-hidden="true">→</span>
            <span><small>Tenant</small><strong>${escapeHtml(draft.tenantName)}</strong></span>
          </div>
          ${
            effectiveBlocker
              ? `<p class="tenant-editor-warning-box" role="note">${escapeHtml(
                  effectiveBlocker,
                )} Tenant Access cannot become effective until that is resolved.</p>`
              : ""
          }
          <div class="tenant-editor-row">
            <div class="tenant-editor-row-copy">
              <strong>Tenant Access status</strong>
              <small>Disabling this relationship fails closed for this Application and Tenant without changing either object globally.</small>
            </div>
            ${tenantToggleMarkup({
              kind: "tenant-access",
              checked: !draft.disabled,
              label: "Access",
            })}
          </div>
          <details class="tenant-access-advanced">
            <summary>Integration metadata</summary>
            <p><span>External reference</span><code>${escapeHtml(
              draft.externalRef || "Not configured",
            )}</code></p>
            <p><span>Application slug</span><code>${escapeHtml(
              draft.applicationSlug,
            )}</code></p>
          </details>
        </section>
        <section class="tenant-editor-section">
          <div class="tenant-editor-section-heading">
            <div>
              <h3>Permissions</h3>
              <p class="muted">Permissions belong to this Tenant Access. They answer what the Application may do in this Tenant and cannot exceed its Application capabilities.</p>
            </div>
          </div>
          ${permissionRows}
        </section>`;
    } else {
      const bindings = draft.bindings.length
        ? draft.bindings
            .map(
              (binding) => `<div class="tenant-editor-row">
                <div class="tenant-editor-row-copy">
                  <strong>${escapeHtml(binding.consumerName)}</strong>
                  <small>${escapeHtml(
                    tenantPermissionSummary(
                      binding.permissions,
                      draft.permissionCatalog,
                    ),
                  )}</small>
                  ${
                    binding.externalRef
                      ? `<small class="muted">Integration ref: <code>${escapeHtml(binding.externalRef)}</code></small>`
                      : ""
                  }
                  ${
                    binding.consumerDisabled
                      ? '<small class="tenant-editor-warning">Application is disabled globally.</small>'
                      : ""
                  }
                </div>
                <div class="tenant-access-row-actions">
                  <span class="tenant-status-pill ${
                    binding.disabled || binding.consumerDisabled
                      ? "is-disabled"
                      : "is-active"
                  }">
                    ${
                      binding.consumerDisabled
                        ? "Application disabled"
                        : binding.disabled
                          ? "Access disabled"
                          : "Active"
                    }
                  </span>
                  <button type="button" class="secondary-action"
                    data-edit-tenant-access
                    data-consumer-id="${escapeHtml(binding.consumerId)}"
                    data-namespace-id="${escapeHtml(draft.id)}"
                    aria-label="Edit ${escapeHtml(binding.consumerName)} access to ${escapeHtml(draft.name)}">
                    Manage
                  </button>
                </div>
              </div>`,
            )
            .join("")
        : '<p class="muted tenant-editor-empty">No applications have access to this tenant.</p>';

      const domains = draft.domains.length
        ? draft.domains
            .map((domain) => {
              const dependentMailboxes = draft.mailboxes.filter(
                (mailbox) =>
                  !mailbox.remove &&
                  mailbox.email.toLowerCase().endsWith(
                    `@${domain.domain.toLowerCase()}`,
                  ),
              );
              return `<div class="tenant-editor-row${domain.remove ? " is-pending-removal" : ""}">
                <div class="tenant-editor-row-copy">
                  <strong><code>${escapeHtml(domain.domain)}</code></strong>
                  ${domain.remove ? '<small class="tenant-pending-label">Pending removal</small>' : ""}
                  ${
                    dependentMailboxes.length
                      ? `<small class="muted">Remove the ${dependentMailboxes.length} mailbox${dependentMailboxes.length === 1 ? "" : "es"} on this domain first.</small>`
                      : ""
                  }
                </div>
                <div class="tenant-editor-row-actions">
                  ${tenantToggleMarkup({
                    kind: "domain",
                    key: domain.domain,
                    checked: !domain.disabled,
                    disabled: domain.remove,
                  })}
                  <button type="button"
                    class="secondary-action tenant-stage-danger"
                    data-stage-domain-remove="${escapeHtml(domain.domain)}"
                    ${dependentMailboxes.length && !domain.remove ? "disabled" : ""}>
                    ${domain.remove ? "Undo" : "Remove"}
                  </button>
                </div>
              </div>`;
            })
            .join("")
        : '<p class="muted tenant-editor-empty">No restricted domains.</p>';

      const mailboxes = draft.mailboxes.length
        ? draft.mailboxes
            .map((mailbox) => {
              const blockers = [];
              if (mailbox.messageCount)
                blockers.push(
                  `${mailbox.messageCount} captured message${mailbox.messageCount === 1 ? "" : "s"}`,
                );
              if (mailbox.recipientRuleCount)
                blockers.push(
                  `${mailbox.recipientRuleCount} routing rule${mailbox.recipientRuleCount === 1 ? "" : "s"}`,
                );
              if (mailbox.apiKeyCount)
                blockers.push(
                  `${mailbox.apiKeyCount} API key${mailbox.apiKeyCount === 1 ? "" : "s"}`,
                );
              return `<div class="tenant-editor-row${mailbox.remove ? " is-pending-removal" : ""}">
                <div class="tenant-editor-row-copy">
                  <strong><code>${escapeHtml(mailbox.email)}</code></strong>
                  <small class="muted">${escapeHtml(
                    mailbox.service
                      ? "Service mailbox"
                      : ["Mailbox", mailbox.personName].filter(Boolean).join(" · "),
                  )}</small>
                  ${mailbox.remove ? '<small class="tenant-pending-label">Pending deletion</small>' : ""}
                  ${
                    blockers.length
                      ? `<small class="muted">Delete unavailable: ${escapeHtml(blockers.join(", "))}.</small>`
                      : ""
                  }
                </div>
                <div class="tenant-editor-row-actions">
                  ${tenantToggleMarkup({
                    kind: "mailbox",
                    key: mailbox.id,
                    checked: !mailbox.disabled,
                    disabled: mailbox.remove,
                  })}
                  <button type="button"
                    class="secondary-action tenant-stage-danger"
                    data-stage-mailbox-delete="${escapeHtml(mailbox.id)}"
                    ${blockers.length ? "disabled" : ""}>
                    ${mailbox.remove ? "Undo" : "Delete"}
                  </button>
                </div>
              </div>`;
            })
            .join("")
        : '<p class="muted tenant-editor-empty">No mailboxes.</p>';

      content.innerHTML = `
        <section class="tenant-editor-section tenant-editor-identity">
          <div class="tenant-editor-section-heading">
            <div>
              <h3>Tenant</h3>
              <p class="muted">Mail Sandbox isolation boundary that owns domains and mailboxes.</p>
            </div>
          </div>
          <div class="tenant-editor-row">
            <div class="tenant-editor-row-copy">
              <strong>${escapeHtml(draft.name)}</strong>
              <small><code>${escapeHtml(draft.id)}</code></small>
            </div>
            ${tenantToggleMarkup({
              kind: "namespace",
              checked: !draft.disabled,
            })}
          </div>
        </section>
        <section class="tenant-editor-section">
          <div class="tenant-editor-section-heading">
            <div>
              <h3>Applications with access</h3>
              <p class="muted">Open a relationship to manage its lifecycle and per-Tenant permissions.</p>
            </div>
          </div>
          ${bindings}
        </section>
        <section class="tenant-editor-section">
          <div class="tenant-editor-section-heading"><h3>Restricted domains</h3></div>
          ${domains}
        </section>
        <section class="tenant-editor-section">
          <div class="tenant-editor-section-heading"><h3>Mailboxes</h3></div>
          ${mailboxes}
          ${tenantAddMailboxMarkup(draft)}
        </section>`;
    }

    updateTenantEditorChrome();
  }


  // A tenant is created independently. Later wizard steps unlock only when the
  // corresponding active resource is confirmed in the refreshed server data.
  function tenantWizardProgress() {
    const namespaceId = tenantWizardState?.namespaceId;
    const namespace = tenantData.namespaces.find(
      (item) => item.id === namespaceId && !item.disabled_at,
    );
    if (!namespace) return { available: 1, namespace: null, binding: null, domain: null, mailbox: null };
    const binding = (namespace.bindings || []).find((item) => !item.disabled_at && !item.consumer_disabled_at);
    const domain = binding && (tenantData.domains || []).find(
      (item) => item.namespace_id === namespaceId && !item.disabled_at && !item.namespace_disabled_at,
    );
    const mailbox = domain && (tenantData.mailboxes || []).find(
      (item) => item.namespace_id === namespaceId && !item.disabled_at &&
        item.email_address?.toLowerCase().endsWith("@" + domain.domain.toLowerCase()),
    );
    return { available: !binding ? 2 : !domain ? 3 : 4, namespace, binding, domain, mailbox };
  }

  function renderTenantWizard() {
    if (!tenantWizardState) return;
    const state = tenantWizardState;
    const progress = tenantWizardProgress();
    state.step = Math.min(state.step, progress.available);
    const complete = Boolean(progress.mailbox) || Boolean(state.credentials);
    $("tenant-editor-title").textContent = state.namespaceId
      ? `Set up ${progress.namespace?.name || state.name || "tenant"}`
      : "Create tenant";
    $("tenant-editor-subtitle").textContent = "Guided tenant setup · 4 steps";
    $("tenant-editor").querySelector(".tenant-editor-eyebrow").textContent = "Create";
    $("tenant-editor-content").hidden = true;
    $("tenant-editor-footer").hidden = true;
    $("tenant-wizard").hidden = false;
    $("tenant-wizard-context").textContent = progress.namespace
      ? `Tenant: ${progress.namespace.name} · Completed steps are saved automatically.`
      : "Start by naming the new tenant. No application access is granted automatically.";
    for (const button of $("tenant-wizard").querySelectorAll("[data-tenant-wizard-step]")) {
      const step = Number(button.dataset.tenantWizardStep);
      button.disabled = state.saving || step > progress.available;
      button.classList.toggle("is-current", step === state.step);
      button.classList.toggle("is-complete", step < progress.available || (step === 4 && complete));
      if (step === state.step) button.setAttribute("aria-current", "step");
      else button.removeAttribute("aria-current");
    }
    const done = state.step < progress.available || (state.step === 4 && complete);
    for (const form of $("tenant-wizard").querySelectorAll("[data-tenant-wizard-form]")) {
      form.hidden = Number(form.dataset.tenantWizardForm) !== state.step || done;
    }
    $("tenant-wizard-summary").hidden = !done || (state.step === 4 && Boolean(state.credentials));
    $("tenant-wizard-credentials").hidden = !(state.step === 4 && Boolean(state.credentials));
    const details = [
      ["Tenant created", progress.namespace?.name || state.name || "Saved."],
      ["Application access granted", progress.binding?.consumer_name || "Saved."],
      ["Restricted domain added", progress.domain?.domain || "Saved."],
      ["Setup complete", "A service mailbox already exists for this tenant. Its password cannot be retrieved again."],
    ];
    $("tenant-wizard-summary-title").textContent = details[state.step - 1][0];
    $("tenant-wizard-summary-detail").textContent = details[state.step - 1][1];
    $("tenant-wizard-next").textContent = state.step === 4 ? "Finish" : "Continue";
    $("tenant-wizard-status").textContent = state.message || "";
    if (progress.namespace) {
      for (const id of ["binding-namespace", "restricted-domain-namespace", "tenant-mailbox-namespace"])
        $(id).value = progress.namespace.id;
      if (progress.domain) {
        updateServiceMailboxAddress();
        const domainInput = $("tenant-mailbox-domain");
        if ([...domainInput.options].some((option) => option.value === progress.domain.domain))
          domainInput.value = progress.domain.domain;
        updateServiceMailboxAddress();
      }
    }
    if (state.step === 2 && !tenantData.consumers.some((item) => !item.disabled_at))
      $("tenant-wizard-status").textContent = "Create an Application on the Applications page, then resume this tenant's setup.";
    if (state.credentials) {
      $("tenant-wizard-created-user").textContent = state.credentials.user;
      $("tenant-wizard-created-password").textContent = state.credentials.pass;
      $("tenant-wizard-created-smtp").textContent = state.credentials.smtp;
    }
  }

  function focusTenantWizardStep() {
    requestAnimationFrame(() => {
      if (!tenantWizardState) return;
      const targets = [null, "namespace-name", "binding-consumer", "restricted-domain", "tenant-mailbox-local-part"];
      $(targets[tenantWizardState.step])?.focus();
    });
  }

  function openTenantWizard(namespaceId = null, trigger = $("create-tenant")) {
    if (tenantEditorState && !closeTenantEditor()) return;
    const namespace = tenantData.namespaces.find((item) => item.id === namespaceId);
    if (namespaceId && (!namespace || namespace.disabled_at)) return;
    tenantEditorReturnFocus = trigger;
    tenantWizardState = {
      namespaceId, name: namespace?.name || "",
      step: 1, credentials: null, saving: false, message: "",
    };
    if (!namespaceId) {
      const select = $("namespace-initial-admin");
      select.replaceChildren(new Option("Loading eligible accounts…", ""));
      select.disabled = true;
      void extensionRequest("/api/v1/admin/accounts")
        .then(({ accounts }) => {
          if (!tenantWizardState || tenantWizardState.namespaceId) return;
          const eligible = (accounts || []).filter((a) =>
            (a.role === "mailbox" || a.role === "tenant_admin") &&
            !a.disabled_at && !a.expires_at,
          );
          select.replaceChildren(new Option(
            eligible.length ? "Select initial Tenant Admin" : "No eligible accounts — create one on Accounts first", "",
          ));
          for (const account of eligible)
            select.add(new Option(account.email_address, account.id));
          select.disabled = eligible.length === 0;
        })
        .catch((error) => {
          if (!tenantWizardState) return;
          tenantWizardState.message = error.message;
          $("namespace-initial-admin").replaceChildren(new Option("Accounts unavailable", ""));
        });
    }
    for (const id of ["namespace-form", "namespace-binding-form", "restricted-domain-form", "tenant-mailbox-form"])
      $(id).reset();
    $("restricted-domain-risk").textContent = "";
    $("restricted-domain-ack-label").hidden = true;
    $("namespace-create-status").textContent = "";
    const progress = tenantWizardProgress();
    tenantWizardState.step = progress.mailbox ? 4 : progress.available;
    $("tenant-editor-layer").hidden = false;
    document.body.classList.add("tenant-editor-open");
    $("create-tenant").setAttribute("aria-expanded", "true");
    renderTenantWizard();
    $("tenant-editor-close").focus();
  }

  function closeTenantWizard() {
    if (!tenantWizardState) return true;
    if (tenantWizardState.saving) {
      tenantWizardState.message = "Please wait for the current step to finish before closing.";
      renderTenantWizard();
      return false;
    }
    tenantWizardState = null;
    for (const id of ["namespace-form", "namespace-binding-form", "restricted-domain-form", "tenant-mailbox-form"])
      $(id).reset();
    for (const id of ["tenant-wizard-created-user", "tenant-wizard-created-password", "tenant-wizard-created-smtp"])
      $(id).textContent = "";
    $("tenant-wizard").hidden = true;
    $("tenant-editor-content").hidden = false;
    $("tenant-editor-footer").hidden = false;
    $("tenant-editor").querySelector(".tenant-editor-eyebrow").textContent = "Edit";
    $("create-tenant").setAttribute("aria-expanded", "false");
    $("tenant-editor-layer").hidden = true;
    document.body.classList.remove("tenant-editor-open");
    tenantEditorReturnFocus?.focus?.();
    tenantEditorReturnFocus = null;
    return true;
  }

  function openTenantEditor(type, id, trigger) {
    $("tenant-wizard").hidden = true;
    $("tenant-editor-content").hidden = false;
    $("tenant-editor-footer").hidden = false;
    $("tenant-editor").querySelector(".tenant-editor-eyebrow").textContent = "Edit";
    const snapshot =
      type === "consumer"
        ? consumerEditorSnapshot(id)
        : namespaceEditorSnapshot(id);
    if (!snapshot) return;
    tenantEditorReturnFocus = trigger || null;
    tenantEditorState = {
      original: cloneTenantEditorValue(snapshot),
      draft: cloneTenantEditorValue(snapshot),
      saving: false,
      message: "",
    };
    renderTenantEditor();
    $("tenant-editor-close")?.focus();
  }

  function openTenantAccessEditor(consumerId, namespaceId, trigger) {
    if (tenantEditorState && tenantEditorHasChanges()) {
      tenantEditorState.message =
        "Update or discard the current draft before opening Tenant Access.";
      updateTenantEditorChrome();
      return;
    }
    const snapshot = tenantAccessEditorSnapshot(consumerId, namespaceId);
    if (!snapshot) return;
    if (!tenantEditorState) tenantEditorReturnFocus = trigger || null;
    tenantEditorState = {
      original: cloneTenantEditorValue(snapshot),
      draft: cloneTenantEditorValue(snapshot),
      saving: false,
      message: "",
    };
    renderTenantEditor();
    $("tenant-editor-close")?.focus();
  }

  function closeTenantEditor({ force = false } = {}) {
    if (tenantWizardState) return closeTenantWizard();
    if (!tenantEditorState) return true;
    if (!force && tenantEditorState.addMailbox?.saving) return false;
    if (
      !force &&
      tenantEditorState.addMailbox?.created &&
      !window.confirm(
        "The mailbox password will not be shown again. Close the editor?",
      )
    )
      return false;
    if (
      !force &&
      tenantEditorHasChanges() &&
      !window.confirm(
        "You have unsaved changes. Discard them and close the editor?",
      )
    )
      return false;
    tenantEditorState = null;
    const layer = $("tenant-editor-layer");
    if (layer) layer.hidden = true;
    document.body.classList.remove("tenant-editor-open");
    tenantEditorReturnFocus?.focus?.();
    tenantEditorReturnFocus = null;
    return true;
  }

  function freshTenantEditorSnapshot(current) {
    if (current.type === "consumer") return consumerEditorSnapshot(current.id);
    if (current.type === "access")
      return tenantAccessEditorSnapshot(
        current.consumerId,
        current.namespaceId,
      );
    return namespaceEditorSnapshot(current.id);
  }

  function syncTenantEditorAfterDataRefresh() {
    if (!tenantEditorState) return;
    if (tenantEditorHasChanges()) {
      renderTenantEditor();
      return;
    }
    const current = tenantEditorState.draft;
    const fresh = freshTenantEditorSnapshot(current);
    if (!fresh) {
      closeTenantEditor({ force: true });
      return;
    }
    const message = tenantEditorState.message;
    tenantEditorState.original = cloneTenantEditorValue(fresh);
    tenantEditorState.draft = cloneTenantEditorValue(fresh);
    tenantEditorState.message = message;
    renderTenantEditor();
  }

  function rebaseTenantEditor(desired) {
    if (!tenantEditorState) return;
    const fresh = freshTenantEditorSnapshot(desired);
    if (!fresh) {
      closeTenantEditor({ force: true });
      return;
    }
    const merged = cloneTenantEditorValue(fresh);
    if (desired.type === "consumer") {
      merged.disabled = desired.disabled;
      merged.capabilities = [...desired.capabilities].sort();
    } else if (desired.type === "access") {
      merged.disabled = desired.disabled;
      merged.permissions = [...desired.permissions].sort();
    } else {
      merged.disabled = desired.disabled;
      for (const domain of merged.domains) {
        const wanted = desired.domains.find(
          (item) => item.domain === domain.domain,
        );
        if (wanted) {
          domain.disabled = wanted.disabled;
          domain.remove = Boolean(wanted.remove);
        }
      }
      for (const mailbox of merged.mailboxes) {
        const wanted = desired.mailboxes.find((item) => item.id === mailbox.id);
        if (wanted) {
          mailbox.disabled = wanted.disabled;
          mailbox.remove = Boolean(wanted.remove);
        }
      }
    }
    const message = tenantEditorState.message;
    tenantEditorState.original = cloneTenantEditorValue(fresh);
    tenantEditorState.draft = merged;
    tenantEditorState.message = message;
    renderTenantEditor();
  }

  async function updateTenantEditor() {
    if (!tenantEditorState || !tenantEditorHasChanges()) return;
    const desired = cloneTenantEditorValue(tenantEditorState.draft);
    const original = cloneTenantEditorValue(tenantEditorState.original);
    tenantEditorState.saving = true;
    tenantEditorState.message = "Applying changes…";
    renderTenantEditor();

    try {
      if (desired.type === "consumer") {
        if (desired.disabled !== original.disabled)
          await extensionRequest(
            `/api/v1/admin/consumers/${encodeURIComponent(desired.id)}`,
            {
              method: "PATCH",
              body: JSON.stringify({ disabled: desired.disabled }),
            },
          );
        if (
          JSON.stringify([...desired.capabilities].sort()) !==
          JSON.stringify([...original.capabilities].sort())
        )
          await extensionRequest(
            `/api/v1/admin/applications/${encodeURIComponent(desired.id)}/capabilities`,
            {
              method: "PUT",
              body: JSON.stringify({
                capabilities: [...desired.capabilities].sort(),
              }),
            },
          );
      } else if (desired.type === "access") {
        if (
          JSON.stringify([...desired.permissions].sort()) !==
          JSON.stringify([...original.permissions].sort())
        )
          await extensionRequest(
            `/api/v1/admin/tenant-access/${encodeURIComponent(desired.consumerId)}/${encodeURIComponent(desired.namespaceId)}/permissions`,
            {
              method: "PUT",
              body: JSON.stringify({
                permissions: [...desired.permissions].sort(),
              }),
            },
          );
        if (desired.disabled !== original.disabled)
          await extensionRequest(
            `/api/v1/admin/namespace-bindings/${encodeURIComponent(desired.consumerId)}/${encodeURIComponent(desired.namespaceId)}`,
            {
              method: "PATCH",
              body: JSON.stringify({ disabled: desired.disabled }),
            },
          );
      } else {
        if (original.disabled && !desired.disabled)
          await extensionRequest(
            `/api/v1/admin/namespaces/${encodeURIComponent(desired.id)}`,
            {
              method: "PATCH",
              body: JSON.stringify({ disabled: false }),
            },
          );

        for (const domain of desired.domains) {
          const before = original.domains.find(
            (item) => item.domain === domain.domain,
          );
          if (
            before &&
            !domain.remove &&
            before.disabled !== domain.disabled
          )
            await extensionRequest(
              `/api/v1/admin/restricted-domains/${encodeURIComponent(domain.domain)}`,
              {
                method: "PATCH",
                body: JSON.stringify({ disabled: domain.disabled }),
              },
            );
        }

        for (const mailbox of desired.mailboxes) {
          const before = original.mailboxes.find(
            (item) => item.id === mailbox.id,
          );
          if (
            before &&
            !mailbox.remove &&
            before.disabled !== mailbox.disabled
          )
            await extensionRequest(
              `/api/v1/admin/tenant-mailboxes/${encodeURIComponent(mailbox.id)}`,
              {
                method: "PATCH",
                body: JSON.stringify({ disabled: mailbox.disabled }),
              },
            );
        }

        for (const mailbox of desired.mailboxes.filter(
          (item) => item.remove,
        ))
          await extensionRequest(
            `/api/v1/admin/tenant-mailboxes/${encodeURIComponent(mailbox.id)}`,
            { method: "DELETE" },
          );

        for (const domain of desired.domains.filter((item) => item.remove))
          await extensionRequest(
            `/api/v1/admin/restricted-domains/${encodeURIComponent(domain.domain)}`,
            { method: "DELETE" },
          );

        if (!original.disabled && desired.disabled)
          await extensionRequest(
            `/api/v1/admin/namespaces/${encodeURIComponent(desired.id)}`,
            {
              method: "PATCH",
              body: JSON.stringify({ disabled: true }),
            },
          );
      }

      tenantEditorState.original = cloneTenantEditorValue(desired);
      tenantEditorState.draft = cloneTenantEditorValue(desired);
      tenantEditorState.saving = false;
      tenantEditorState.message = "Updated.";
      await loadTenantAdmin();
      await loadRecipientRouting();
      await load();
    } catch (error) {
      tenantEditorState.saving = false;
      tenantEditorState.message = error.message;
      try {
        const latest = await extensionRequest("/api/v1/admin/namespaces");
        renderTenantAdmin(latest);
        if (tenantEditorState) {
          tenantEditorState.message = error.message;
          rebaseTenantEditor(desired);
        }
      } catch {}
    }
  }

  const tenantActivityLabels = {
    "consumer.create": "Application created",
    "consumer.update": "Application updated",
    "consumer.disable": "Application disabled",
    "consumer.enable": "Application enabled",
    "application.capabilities.update": "Application capabilities updated",
    "namespace.create": "Tenant created",
    "namespace.update": "Tenant updated",
    "namespace.disable": "Tenant disabled",
    "namespace.enable": "Tenant enabled",
    "binding.create": "Application access granted",
    "binding.update": "Tenant Access updated",
    "binding.disable": "Tenant Access disabled",
    "binding.enable": "Tenant Access enabled",
    "tenant-access.permissions.update": "Tenant Access permissions updated",
    "restricted-domain.create": "Tenant mail domain added",
    "restricted-domain.update": "Tenant mail domain updated",
    "restricted-domain.delete": "Tenant mail domain removed",
    "tenant-mailbox.create": "Service mailbox created",
    "tenant-mailbox.update": "Service mailbox updated",
    "tenant-mailbox.delete": "Service mailbox deleted",

    "account.create": "Account created",
    "account.external.create": "Local mailbox created",
    "account.password.reset": "Account password reset",
    "account.update": "Account updated",
    "account.test-session.open": "Mailbox test session opened",
    "account.test-session.revoke": "Mailbox test session revoked",
    "email.policy.update": "Email policy updated",
    "email.policy.delete": "Email policy deleted",
    "email.policy.test": "Email policy tested",
  };

  function tenantActivityLabel(action) {
    return (
      tenantActivityLabels[action] ||
      String(action || "Activity")
        .replace(/[._-]+/g, " ")
        .replace(/\b\w/g, (character) => character.toUpperCase())
    );
  }


  const administrationActivityTargets = [
    { id: "overview-events", area: "overview", empty: "No platform administration events yet." },
    { id: "accounts-events", area: "accounts", empty: "No account administration events yet." },
    { id: "application-events", area: "applications", empty: "No application administration events yet." },
    { id: "tenant-events", area: "tenants", empty: "No tenant administration events yet." },
    { id: "email-policy-events", area: "email-policies", empty: "No email policy administration events yet." },
    { id: "security-events", area: "security", empty: "No security administration events yet." },
    { id: "logs-events", area: "logs", empty: "No platform administration events yet." },
  ];

  function administrationEventMatchesArea(event, area) {
    if (area === "overview" || area === "logs") return true;
    const action = String(event.action || "");
    if (area === "accounts") return action.startsWith("account.");
    if (area === "applications")
      return (
        action.startsWith("consumer.") ||
        action.startsWith("application.") ||
        action.startsWith("consumer-read-key.") ||
        action.startsWith("binding.") ||
        action.startsWith("tenant-access.")
      );
    if (area === "tenants")
      return (
        action.startsWith("namespace.") ||
        action.startsWith("restricted-domain.") ||
        action.startsWith("tenant-mailbox.") ||
        action.startsWith("binding.") ||
        action.startsWith("tenant-access.")
      );
    if (area === "email-policies") return action.startsWith("email.policy.");
    if (area === "security") return action.startsWith("security.");
    return false;
  }

  function administrationEventContext(event) {
    const metadata =
      event.metadata && typeof event.metadata === "object" ? event.metadata : {};
    const parts = [];
    for (const value of [
      event.consumer_name,
      event.namespace_name,
      metadata.email,
      metadata.address,
    ]) {
      if (value && !parts.includes(String(value))) parts.push(String(value));
    }
    if (!parts.length && event.object_type)
      parts.push(tenantActivityLabel(event.object_type));
    return parts.join(" · ") || "Platform";
  }

  function renderAdministrationActivity() {
    for (const target of administrationActivityTargets) {
      const element = $(target.id);
      if (!element) continue;
      const events = administrationEvents.filter((event) =>
        administrationEventMatchesArea(event, target.area),
      );
      element.innerHTML = events.length
        ? `<table><thead><tr><th>Time</th><th>Actor</th><th>Context</th><th>Action</th><th>Result</th></tr></thead><tbody>${events
            .map(
              (event) => `<tr>
                <td>${escapeHtml(formatDate(event.created_at))}</td>
                <td>${escapeHtml(event.actor_email || "system")}</td>
                <td>${escapeHtml(administrationEventContext(event))}</td>
                <td><span title="${escapeHtml(event.action)}">${escapeHtml(
                  tenantActivityLabel(event.action),
                )}</span></td>
                <td>${escapeHtml(event.result)}</td>
              </tr>`,
            )
            .join("")}</tbody></table>`
        : `<p class="muted">${escapeHtml(target.empty)}</p>`;
    }
  }

  loadAdministrationActivity = async function loadAdministrationActivityImpl() {
    try {
      const result = await request("/admin/administration-activity");
      administrationEvents = Array.isArray(result.events) ? result.events : [];
      renderAdministrationActivity();
    } catch (error) {
      for (const target of administrationActivityTargets) {
        const element = $(target.id);
        if (element)
          element.innerHTML = `<p class="muted" role="status">${escapeHtml(
            error instanceof Error ? error.message : String(error),
          )}</p>`;
      }
    }
  }

  function optionMarkup(value, label) {
    return `<option value="${escapeHtml(value)}">${escapeHtml(label)}</option>`;
  }

  function selectPromptMarkup(label) {
    return `<option value="" disabled selected>${escapeHtml(label)}</option>`;
  }

  function updateServiceMailboxAddress() {
    const namespaceSelect = $("tenant-mailbox-namespace");
    const domainSelect = $("tenant-mailbox-domain");
    const localPartInput = $("tenant-mailbox-local-part");
    const preview = $("tenant-mailbox-preview");
    const submit = $("tenant-mailbox-submit");
    if (
      !namespaceSelect ||
      !domainSelect ||
      !localPartInput ||
      !preview ||
      !submit
    )
      return;

    const namespaceId = namespaceSelect.value;
    const previousDomain = domainSelect.value;
    const domains = (tenantData.domains || []).filter(
      (domain) =>
        domain.namespace_id === namespaceId &&
        !domain.disabled_at &&
        !domain.namespace_disabled_at,
    );

    if (!namespaceId) {
      domainSelect.innerHTML = selectPromptMarkup("Select a tenant first");
      domainSelect.disabled = true;
    } else if (domains.length) {
      domainSelect.innerHTML =
        selectPromptMarkup("Select a restricted domain") +
        domains
          .map((domain) => optionMarkup(domain.domain, domain.domain))
          .join("");
      domainSelect.disabled = false;
      if (domains.some((domain) => domain.domain === previousDomain))
        domainSelect.value = previousDomain;
    } else {
      domainSelect.innerHTML = selectPromptMarkup(
        "No active restricted domains",
      );
      domainSelect.disabled = true;
    }

    const localPart = localPartInput.value.trim().toLowerCase();
    const domain = domainSelect.value;
    preview.textContent =
      localPart && domain
        ? `${localPart}@${domain}`
        : "Choose a tenant, local part and domain";
    submit.disabled = !localPart || !domain || localPart.includes("@");
  }

  function renderTenantAdmin(data) {
    tenantData = data;
    const activeConsumers = data.consumers.filter(
      (consumer) => !consumer.disabled_at,
    );
    const activeNamespaces = data.namespaces.filter(
      (namespace) => !namespace.disabled_at,
    );

    const consumerOptions = activeConsumers
      .map((consumer) => optionMarkup(consumer.id, consumer.name))
      .join("");
    const namespaceOptions = activeNamespaces
      .map((namespace) => optionMarkup(namespace.id, namespace.name))
      .join("");

    const bindingConsumer = $("binding-consumer");
    const previousBindingConsumer = bindingConsumer?.value || "";
    if (bindingConsumer) {
      bindingConsumer.innerHTML = activeConsumers.length
        ? selectPromptMarkup("Select an application") + consumerOptions
        : selectPromptMarkup("No active applications");
      bindingConsumer.disabled = activeConsumers.length === 0;
      if (
        activeConsumers.some(
          (consumer) => consumer.id === previousBindingConsumer,
        )
      )
        bindingConsumer.value = previousBindingConsumer;
    }

    const bindingNamespace = $("binding-namespace");
    const previousBindingNamespace = bindingNamespace?.value || "";
    if (bindingNamespace) {
      bindingNamespace.innerHTML = activeNamespaces.length
        ? selectPromptMarkup("Select a tenant") + namespaceOptions
        : selectPromptMarkup("No active tenants");
      bindingNamespace.disabled = activeNamespaces.length === 0;
      if (
        activeNamespaces.some(
          (namespace) => namespace.id === previousBindingNamespace,
        )
      )
        bindingNamespace.value = previousBindingNamespace;
    }

    const restrictedDomainNamespace = $("restricted-domain-namespace");
    const previousRestrictedNamespace =
      restrictedDomainNamespace?.value || "";
    if (restrictedDomainNamespace) {
      restrictedDomainNamespace.innerHTML = activeNamespaces.length
        ? selectPromptMarkup("Select a tenant") + namespaceOptions
        : selectPromptMarkup("No active tenants");
      restrictedDomainNamespace.disabled = activeNamespaces.length === 0;
      if (
        activeNamespaces.some(
          (namespace) => namespace.id === previousRestrictedNamespace,
        )
      )
        restrictedDomainNamespace.value = previousRestrictedNamespace;
    }

    const serviceNamespace = $("tenant-mailbox-namespace");
    const previousServiceNamespace = serviceNamespace?.value || "";
    serviceNamespace.innerHTML = activeNamespaces.length
      ? selectPromptMarkup("Select a tenant") + namespaceOptions
      : selectPromptMarkup("No active tenants");
    serviceNamespace.disabled = activeNamespaces.length === 0;
    if (
      activeNamespaces.some(
        (namespace) => namespace.id === previousServiceNamespace,
      )
    )
      serviceNamespace.value = previousServiceNamespace;
    updateServiceMailboxAddress();

    const filter = $("tenant-namespace-filter");
    const previousFilter = filter?.value || "";
    if (filter) {
      filter.innerHTML =
        '<option value="">All tenants</option>' +
        data.namespaces
          .map((namespace) => optionMarkup(namespace.id, namespace.name))
          .join("");
      if (data.namespaces.some((namespace) => namespace.id === previousFilter))
        filter.value = previousFilter;
    }
    const selectedNamespaceId = filter?.value || "";
    const visibleNamespaces = selectedNamespaceId
      ? data.namespaces.filter(
          (namespace) => namespace.id === selectedNamespaceId,
        )
      : data.namespaces;

    const applications = data.consumers.length
      ? `<h3>Applications</h3>
        <table class="tenant-overview-table tenant-consumers-table">
          <thead><tr>
            <th>Application</th>
            <th>Tenant access</th>
            <th>Capabilities</th>
            <th>Status</th>
            <th><span class="sr-only">Edit</span></th>
          </tr></thead>
          <tbody>${data.consumers
            .map(
              (consumer) => `<tr>
                <td><strong>${escapeHtml(consumer.name)}</strong><small>${escapeHtml(consumer.slug)}</small></td>
                <td>${escapeHtml(String(consumer.namespace_count))}</td>
                <td>${
                  (consumer.capabilities || []).length
                    ? escapeHtml(
                        (consumer.capabilities || [])
                          .map(
                            (key) =>
                              (data.application_capabilities || []).find(
                                (item) => item.key === key,
                              )?.label || key,
                          )
                          .join(", "),
                      )
                    : '<span class="muted">None declared</span>'
                }</td>
                <td><span class="tenant-status-pill ${consumer.disabled_at ? "is-disabled" : "is-active"}">${consumer.disabled_at ? "Disabled" : "Active"}</span></td>
                <td class="tenant-overview-action"><button type="button" class="secondary-action" data-edit-application="${escapeHtml(consumer.id)}">Edit</button></td>
              </tr>`,
            )
            .join("")}</tbody>
        </table>`
      : '<p class="muted">No Applications yet. Create an Application first, then create a Tenant and grant Tenant Access.</p>';

    const coverageRows = data.namespaces.map((tenant) =>
      tenantAdminCoverage.get(tenant.id),
    ).filter(Boolean);
    const coverageMissing = coverageRows.filter((row) => row.requires_admin).length;
    const coverageInactive = coverageRows.filter((row) => row.disabled_at && !row.effective_admins).length;
    $("tenant-admin-coverage").classList.toggle("is-clear", !coverageMissing);
    $("tenant-admin-coverage").innerHTML = `
      <span class="tenant-coverage-icon" aria-hidden="true">!</span>
      <div class="tenant-coverage-copy">
        <strong>Administrator coverage</strong>
        <p>${coverageInactive} inactive tenants without an administrator. Assignments require explicit Platform Admin review; no automatic promotion.</p>
      </div>
      <span class="tenant-coverage-count ${coverageMissing ? "is-attention" : "is-clear"}">
        ${coverageMissing
          ? `${coverageMissing} active tenant${coverageMissing === 1 ? "" : "s"} need${coverageMissing === 1 ? "s" : ""} an administrator`
          : "All active tenants have an administrator"}
      </span>`;

    const namespaces = visibleNamespaces.length
      ? `<h3>Tenants</h3>
        <table class="tenant-overview-table tenant-namespaces-table">
          <thead><tr>
            <th>Tenant</th>
            <th>Applications</th>
            <th>Domains</th>
            <th>Mailboxes</th>
            <th>Tenant Admins</th>
            <th>Status</th>
            <th><span class="sr-only">Tenant actions</span></th>
          </tr></thead>
          <tbody>${visibleNamespaces
            .map((namespace) => {
              const bindingCount = (namespace.bindings || []).length;
              const domains = (data.domains || []).filter(
                (domain) => domain.namespace_id === namespace.id,
              ).length;
              const mailboxes = (data.mailboxes || []).filter(
                (mailbox) => mailbox.namespace_id === namespace.id,
              ).length;
              const coverage = tenantAdminCoverage.get(namespace.id);
              const count = Number(coverage?.effective_admins ?? 0);
              const coverageLabel = !coverage ? "Unavailable" : count
                ? `${count} effective` : namespace.disabled_at ? "Pending assignment" : "Needs administrator";
              const incomplete = !namespace.disabled_at && (
                !(namespace.bindings || []).some((binding) => !binding.disabled_at && !binding.consumer_disabled_at) ||
                !(data.domains || []).some((domain) => domain.namespace_id === namespace.id && !domain.disabled_at) ||
                !(data.mailboxes || []).some((mailbox) => mailbox.namespace_id === namespace.id && !mailbox.disabled_at)
              );
              return `<tr>
                <td>
                  <span class="tenant-name-cell">
                    <span class="tenant-initial" aria-hidden="true">${escapeHtml(namespace.name.trim().charAt(0).toUpperCase() || "T")}</span>
                    <strong title="${escapeHtml(namespace.name)}">${escapeHtml(namespace.name)}</strong>
                  </span>
                </td>
                <td>${escapeHtml(String(bindingCount))}</td>
                <td>${escapeHtml(String(domains))}</td>
                <td>${escapeHtml(String(mailboxes))}</td>
                <td><span class="tenant-admin-badge ${count ? "is-covered" : "is-missing"}">${escapeHtml(coverageLabel)}</span></td>
                <td><span class="tenant-status-pill ${namespace.disabled_at ? "is-disabled" : "is-active"}">${namespace.disabled_at ? "Disabled" : "Active"}</span></td>
                <td class="tenant-overview-action">
                  <span class="tenant-row-actions">
                    <details class="tenant-row-more">
                      <summary aria-label="More actions for ${escapeHtml(namespace.name)}">More actions</summary>
                      <span class="tenant-row-action-menu">
                        <button type="button" data-edit-namespace="${escapeHtml(namespace.id)}">Manage</button>
                        <button type="button" data-deletion-preflight="${escapeHtml(namespace.id)}">Review dependencies</button>
                        ${coverage && !count ? `<button type="button" data-backfill-tenant-admin="${escapeHtml(namespace.id)}">Assign administrator</button>` : ""}
                        ${incomplete ? `<button type="button" data-setup-namespace="${escapeHtml(namespace.id)}">Continue setup</button>` : ""}
                      </span>
                    </details>
                  </span>
                </td>
              </tr>`;
            })
            .join("")}</tbody>
        </table>`
      : '<p class="muted">No Tenants match this view. Create a Tenant independently, then grant an Application access.</p>';

    $("application-list").innerHTML = applications;
    $("tenant-list").innerHTML = namespaces;
    syncTenantEditorAfterDataRefresh();
    if (tenantWizardState) renderTenantWizard();

  }

  async function loadTenantAdmin() {
    const status = $("tenant-status");
    if (!status) return;
    try {
      const [data, coverage] = await Promise.all([
        extensionRequest("/api/v1/admin/namespaces"),
        extensionRequest("/api/v1/admin/tenant-admin-coverage"),
      ]);
      tenantAdminCoverage = new Map(
        (coverage.tenants || []).map((row) => [row.namespace_id, row]),
      );
      renderTenantAdmin(data);
      await loadAdministrationActivity();
      status.textContent = "Tenant data is current.";
      const applicationStatus = $("application-status");
      if (applicationStatus) applicationStatus.textContent = "Application data is current.";
    } catch (error) {
      status.textContent = error.message;
      const applicationStatus = $("application-status");
      if (applicationStatus) applicationStatus.textContent = error.message;
    }
  }

  async function openTenantDeletionReview(namespaceId, trigger) {
    if (tenantEditorState) {
      showError(new Error("Close the Tenant editor before reviewing deletion dependencies."));
      return;
    }
    const tenant = tenantData.namespaces.find((item) => item.id === namespaceId);
    if (!tenant || !trigger || deletionReviewBusy) return;
    if (activeCreationFlyout && !closeCreationFlyout()) return;
    const serial = ++deletionReviewSerial;
    const dialog = $("tenant-deletion-review-dialog");
    deletionReviewNamespaceId = namespaceId;
    authorityReviewId = null;
    authorityTenantName = tenant.name;
    $("tenant-deletion-review-tenant").textContent = tenant.name;
    $("tenant-deletion-authority-request").disabled = true;
    $("tenant-deletion-authority-confirm").disabled = true;
    $("tenant-deletion-review-record").disabled = true;
    $("tenant-deletion-review-details").textContent = "Loading dependencies…";
    $("tenant-deletion-review-status").textContent = "";
    creationFlyouts.tenantDeletionReview = {
      panel: dialog, trigger, focus: $("tenant-deletion-review-close"),
      status: $("tenant-deletion-review-status"),
      beforeClose: () => !deletionReviewBusy,
      onClose: () => {
        ++deletionReviewSerial;
        deletionReviewNamespaceId = null;
        authorityReviewId = null;
        authorityTenantName = null;
        $("tenant-deletion-review-record").disabled = true;
        $("tenant-deletion-authority-request").disabled = true;
        $("tenant-deletion-authority-confirm").disabled = true;
      },
    };
    openCreationFlyout("tenantDeletionReview");
    creationFlyouts.tenantDeletionReview.returnFocus = trigger;
    try {
      const preview = await extensionRequest(
        `/api/v1/admin/namespaces/${encodeURIComponent(namespaceId)}/deletion-preflight`,
      );
      if (dialog.hidden || serial !== deletionReviewSerial || deletionReviewNamespaceId !== namespaceId) return;
      const counts = Object.entries(preview.counts || {})
        .map(([kind, count]) => `<tr><th>${escapeHtml(kind.replaceAll("_", " "))}</th><td>${escapeHtml(Number(count))}</td></tr>`).join("");
      const applications = (preview.application_dependencies || [])
        .map((link) => `<li>${escapeHtml(link.application_name)} (${link.active ? "active" : "inactive"} access)</li>`).join("");
      const blockers = (preview.blockers || [])
        .map((message) => `<li>${escapeHtml(message)}</li>`).join("");
      $("tenant-deletion-review-details").innerHTML =
        `<p><strong>Tenant:</strong> ${escapeHtml(preview.tenant.name)} (${preview.tenant.active ? "active" : "inactive"})</p>
           <p><strong>Status:</strong> <span class="tenant-status-pill is-disabled">Deletion is not authorised · incomplete manifest</span></p>
           <h3>Observed resource counts</h3>
           <div class="table-wrap"><table><thead><tr><th>Resource</th><th>Count</th></tr></thead><tbody>${counts}</tbody></table></div>
           <h3>Blob ownership — database references only</h3>
           <p>Exclusive keys: ${escapeHtml(preview.blob_ownership?.exclusively_referenced ?? "Unknown")}.
           Shared with other Tenants: ${escapeHtml(preview.blob_ownership?.shared_with_other_tenants ?? "Unknown")}.
           Queued but still referenced: ${escapeHtml(preview.blob_ownership?.queued_but_still_referenced ?? "Unknown")}.
           Shared keys already queued: ${escapeHtml(preview.blob_ownership?.queued_shared_keys ?? "Unknown")}.</p>
           <p class="muted">Physical files not verified. This inventory never permits deletion.</p>
           <h3>Row ownership — partial review inventory</h3>
           <p>Mapped resource families: ${escapeHtml(preview.row_ownership?.sampled_families?.length ?? "Unknown")}.
           External dependencies: ${escapeHtml(Object.values(preview.row_ownership?.external_dependencies || {})
             .reduce((sum, count) => sum + Number(count), 0))}.
           Bounded inventory: ${preview.row_ownership?.bounded_complete ? "Complete within per-family bounds" : "Incomplete or unavailable"}.</p>
           <p class="muted">Scoped rows are review candidates only. Shared platform records and audit history must be preserved.</p>
           <h3>Database dependency contract</h3>
           <p><strong>Schema:</strong> ${preview.schema_dependencies?.schema_contract_matched
             ? "Known relationship contract matched"
             : "Unrecognised or changed dependencies — review required"}.
           Reachable tables: ${escapeHtml(preview.schema_dependencies?.reachable_tables?.length ?? "Unknown")}.
           Unrecognised constraints: ${escapeHtml(preview.schema_dependencies?.unknown_constraints?.length ?? "Unknown")}.
           Missing expected constraints: ${escapeHtml(preview.schema_dependencies?.missing_expected_constraints?.length ?? "Unknown")}.</p>
           <p class="muted">Matching schema does not establish row ownership or authorise deletion.</p>
           <h3>Application dependencies</h3>
           ${applications ? `<ul>${applications}</ul>` : "<p>No Application bindings recorded.</p>"}
           <h3>Blocking conditions</h3><ul>${blockers}</ul>
           <p class="muted">Foreign-key constraints: ${escapeHtml(preview.foreign_key_dependencies?.length ?? 0)}.
           Independent external transmission copies: ${escapeHtml(preview.independent_external_transmission_copies ?? 0)}.
           No deletion capability is provided.</p>`;
      $("tenant-deletion-review-record").disabled = false;
    } catch (error) {
      if (dialog.hidden || serial !== deletionReviewSerial) return;
      $("tenant-deletion-review-details").textContent =
        error instanceof Error ? error.message : "Preflight unavailable";
    }
  }

  $("tenant-deletion-review-close").addEventListener("click", () => closeCreationFlyout());
  $("tenant-deletion-review-record").addEventListener("click", async () => {
    const id = deletionReviewNamespaceId;
    if (!id || deletionReviewBusy) return;
    const button = $("tenant-deletion-review-record");
    button.disabled = true;
    deletionReviewBusy = true;
    $("tenant-deletion-review-status").textContent = "Recording blocked review…";
    try {
      const review = await extensionRequest(
        `/api/v1/admin/namespaces/${encodeURIComponent(id)}/deletion-reviews`,
        { method: "POST", body: "{}" },
      );
      if (deletionReviewNamespaceId === id) {
        authorityReviewId = review.id;
        $("tenant-deletion-authority-request").disabled = false;
        $("tenant-deletion-authority-confirm").disabled = true;
        const outcome = review.freshness?.outcome || "unverifiable";
        const label = outcome === "fingerprint_match" ? "bounded inventory sample matches"
          : outcome === "fingerprint_stale" ? "inventory changed; fresh review needed"
          : "inventory cannot be verified";
        $("tenant-deletion-review-status").textContent =
          `Recorded blocked review ${review.id}. ${Number(review.checkpoints?.completed_review_steps ?? 0)}/3 review checkpoints stored; ${label}. safety gate remains blocked. Nothing was deleted or scheduled for deletion.`;
      }
    } catch (error) {
      $("tenant-deletion-review-status").textContent =
        error instanceof Error ? error.message : "Review could not be recorded";
      if (deletionReviewNamespaceId === id) button.disabled = false;
    } finally { deletionReviewBusy = false; }
  });

  async function refreshAuthority() {
    const ns = deletionReviewNamespaceId, review = authorityReviewId;
    if (!ns || !review) return;
    const state = await extensionRequest(
      "/api/v1/admin/namespaces/" + encodeURIComponent(ns) +
      "/deletion-reviews/" + encodeURIComponent(review) + "/authority",
    );
    if (deletionReviewNamespaceId !== ns) return;
    $("tenant-deletion-authority-request").disabled = state.stage !== "expired_or_not_requested";
    $("tenant-deletion-authority-confirm").disabled = state.stage !== "owner_consent_recorded";
    $("tenant-deletion-review-status").textContent = "Review " + review + ": " +
      state.stage.replaceAll("_", " ") + ". This is not deletion approval.";
  }
  $("tenant-deletion-authority-load").addEventListener("click", async () => {
    const ns = deletionReviewNamespaceId;
    if (!ns || deletionReviewBusy) return;
    deletionReviewBusy = true;
    const button = $("tenant-deletion-authority-load");
    button.disabled = true;
    $("tenant-deletion-review-status").textContent = "Loading latest consent request…";
    try {
      const previous = await extensionRequest(
        "/api/v1/admin/namespaces/" + encodeURIComponent(ns) + "/deletion-reviews",
      );
      const review = (previous.reviews || []).find(item => item.state === "blocked");
      if (!review) throw new Error("No blocked review recorded");
      authorityReviewId = review.id;
      await refreshAuthority();
    } catch (error) { $("tenant-deletion-review-status").textContent = error.message || "Consent request unavailable"; }
    finally { deletionReviewBusy = false; button.disabled = false; }
  });
  for (const [buttonId,step] of [
    ["tenant-deletion-authority-request","authority-request"],
    ["tenant-deletion-authority-confirm","authority-confirm"],
  ]) {
    $(buttonId).addEventListener("click", async () => {
      const ns = deletionReviewNamespaceId, review = authorityReviewId;
      if (!ns || !review || deletionReviewBusy) return;
      const typedName = window.prompt(
        "Type the exact Tenant name to record consent evidence only (no deletion).", "",
      );
      if (typedName === null) return;
      if (typedName !== authorityTenantName) {
        showError(new Error("Exact Tenant name required")); return;
      }
      $(buttonId).disabled = true;
      deletionReviewBusy = true;
      $("tenant-deletion-review-status").textContent = "Recording consent evidence…";
      try {
        await extensionRequest(
          "/api/v1/admin/namespaces/" + encodeURIComponent(ns) +
          "/deletion-reviews/" + encodeURIComponent(review) + "/" + step,
          {method:"POST",body:JSON.stringify({typedName})},
        );
        await refreshAuthority();
      } catch (error) { $("tenant-deletion-review-status").textContent = error.message || "Consent evidence could not be recorded"; if (deletionReviewNamespaceId === ns) $(buttonId).disabled = false; }
      finally { deletionReviewBusy = false; }
    });
  }

  let tenantAdminAssignment = null;
  let tenantAdminSearchSerial = 0;
  let tenantAdminSearchTimer;
  let tenantAdminOptions = [];
  let tenantAdminActiveIndex = -1;
  const assignmentForm = $("tenant-admin-assignment-form");
  const assignmentSearch = $("tenant-admin-account-search");
  const assignmentPicker = $("tenant-admin-account-picker");
  const assignmentToggle = $("tenant-admin-account-toggle");
  const assignmentPopup = $("tenant-admin-account-popup");
  const assignmentList = $("tenant-admin-account-list");
  const assignmentConfirmed = $("tenant-admin-authority-confirmed");
  const assignmentSubmit = $("tenant-admin-assignment-submit");
  const assignmentResults = $("tenant-admin-account-results");
  const assignmentStatus = $("tenant-admin-assignment-status");

  function updateTenantAdminAssignmentSubmit() {
    assignmentSubmit.disabled = !tenantAdminAssignment || tenantAdminAssignment.saving ||
      !tenantAdminAssignment.selected || !assignmentConfirmed.checked;
  }

  function highlightTenantAdminOption(index) {
    tenantAdminActiveIndex = index;
    for (const [i, option] of [...assignmentList.children].entries()) {
      option.classList.toggle("active", i === index);
      option.setAttribute("aria-selected", String(i === index));
    }
    if (index >= 0 && assignmentList.children[index]) {
      const option = assignmentList.children[index];
      assignmentSearch.setAttribute("aria-activedescendant", option.id);
      option.scrollIntoView?.({ block: "nearest" });
    } else assignmentSearch.removeAttribute("aria-activedescendant");
  }

  function closeTenantAdminOptions() {
    clearTimeout(tenantAdminSearchTimer);
    ++tenantAdminSearchSerial;
    assignmentPopup.hidden = true;
    assignmentSearch.setAttribute("aria-expanded", "false");
    assignmentToggle.setAttribute("aria-expanded", "false");
    highlightTenantAdminOption(-1);
  }

  function selectTenantAdminAccount(index) {
    const account = tenantAdminOptions[index];
    if (!account || !tenantAdminAssignment || tenantAdminAssignment.saving || assignmentPopup.hidden) return;
    if (tenantAdminAssignment.selected?.id !== account.id) assignmentConfirmed.checked = false;
    tenantAdminAssignment.selected = account;
    assignmentSearch.value = account.email_address;
    assignmentStatus.textContent = "";
    assignmentSearch.focus();
    closeTenantAdminOptions();
    updateTenantAdminAssignmentSubmit();
  }

  async function searchTenantAdminAccounts(serial, query) {
    const state = tenantAdminAssignment;
    if (!state || state.saving || serial !== tenantAdminSearchSerial) return;
    try {
      const result = await request("/admin/accounts?" + new URLSearchParams({ q: query }));
      if (state !== tenantAdminAssignment || serial !== tenantAdminSearchSerial) return;
      tenantAdminOptions = (result.accounts || []).filter((account) =>
        (account.role === "mailbox" || account.role === "tenant_admin") &&
        !account.disabled_at && !account.expires_at &&
        String(account.email_address).toLowerCase().includes(query.toLowerCase()),
      );
      assignmentList.replaceChildren();
      for (const [i, account] of tenantAdminOptions.entries()) {
        const option = document.createElement("div");
        option.id = "tenant-admin-account-option-" + i;
        option.setAttribute("role", "option");
        option.setAttribute("aria-selected", "false");
        option.dataset.accountIndex = String(i);
        option.textContent = account.email_address;
        assignmentList.append(option);
      }
      assignmentResults.textContent = tenantAdminOptions.length
        ? ""
        : "No matching eligible accounts. Refine your search or create an account in Accounts.";
      highlightTenantAdminOption(-1);
    } catch (error) {
      if (state !== tenantAdminAssignment || serial !== tenantAdminSearchSerial) return;
      assignmentResults.textContent = "Accounts unavailable. Change the search or reopen the list to retry.";
    }
  }

  function queueTenantAdminAccountSearch(query, immediate = false) {
    if (!tenantAdminAssignment || tenantAdminAssignment.saving) return;
    clearTimeout(tenantAdminSearchTimer);
    const serial = ++tenantAdminSearchSerial;
    assignmentPopup.hidden = false;
    assignmentSearch.setAttribute("aria-expanded", "true");
    assignmentToggle.setAttribute("aria-expanded", "true");
    tenantAdminOptions = [];
    assignmentList.replaceChildren();
    highlightTenantAdminOption(-1);
    assignmentResults.textContent = "Loading accounts…";
    if (immediate) void searchTenantAdminAccounts(serial, query);
    else tenantAdminSearchTimer = setTimeout(() => void searchTenantAdminAccounts(serial, query), 200);
  }

  function openTenantAdminOptions() {
    if (!tenantAdminAssignment || tenantAdminAssignment.saving || !assignmentPopup.hidden) return;
    queueTenantAdminAccountSearch(tenantAdminAssignment.selected ? "" : assignmentSearch.value.trim(), true);
  }

  function assignMissingTenantAdmin(namespaceId, trigger) {
    const tenant = tenantData.namespaces.find((item) => item.id === namespaceId);
    if (!tenant || !trigger) return;
    if (activeCreationFlyout && !closeCreationFlyout()) return;
    assignmentForm.reset();
    tenantAdminAssignment = { tenant, saving: false, selected: null };
    closeTenantAdminOptions();
    updateTenantAdminAssignmentSubmit();
    $("tenant-admin-assignment-tenant").textContent = "Tenant: " + tenant.name;
    creationFlyouts.tenantAdminAssignment = {
      panel: assignmentForm, form: assignmentForm, trigger,
      focus: assignmentSearch, status: assignmentStatus,
      beforeClose: () => !tenantAdminAssignment?.saving,
      onClose: () => {
        closeTenantAdminOptions();
        tenantAdminAssignment = null;
      },
    };
    openCreationFlyout("tenantAdminAssignment");
    openTenantAdminOptions();
  }

  assignmentSearch.addEventListener("focus", openTenantAdminOptions);
  assignmentSearch.addEventListener("click", openTenantAdminOptions);
  assignmentSearch.addEventListener("input", () => {
    if (!tenantAdminAssignment || tenantAdminAssignment.saving) return;
    tenantAdminAssignment.selected = null;
    assignmentConfirmed.checked = false;
    assignmentStatus.textContent = "";
    updateTenantAdminAssignmentSubmit();
    queueTenantAdminAccountSearch(assignmentSearch.value.trim());
  });
  assignmentToggle.addEventListener("mousedown", event => event.preventDefault());
  assignmentToggle.addEventListener("click", () => {
    if (!tenantAdminAssignment || tenantAdminAssignment.saving) return;
    if (!assignmentPopup.hidden) closeTenantAdminOptions();
    else {
      assignmentSearch.focus();
      openTenantAdminOptions();
    }
  });
  assignmentSearch.addEventListener("keydown", event => {
    if (!tenantAdminAssignment || tenantAdminAssignment.saving || event.isComposing) return;
    if (event.key === "Escape" && !assignmentPopup.hidden) {
      event.preventDefault();
      event.stopPropagation();
      closeTenantAdminOptions();
    } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      openTenantAdminOptions();
      if (!tenantAdminOptions.length) return;
      const direction = event.key === "ArrowDown" ? 1 : -1;
      const next = tenantAdminActiveIndex < 0
        ? (direction > 0 ? 0 : tenantAdminOptions.length - 1)
        : Math.max(0, Math.min(tenantAdminOptions.length - 1, tenantAdminActiveIndex + direction));
      highlightTenantAdminOption(next);
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (!assignmentPopup.hidden && tenantAdminActiveIndex >= 0)
        selectTenantAdminAccount(tenantAdminActiveIndex);
      else openTenantAdminOptions();
    } else if (event.key === "Tab") closeTenantAdminOptions();
  });
  assignmentList.addEventListener("mousedown", event => event.preventDefault());
  assignmentList.addEventListener("click", event => {
    const option = event.target.closest("[data-account-index]");
    if (option) selectTenantAdminAccount(Number(option.dataset.accountIndex));
  });
  assignmentPicker.addEventListener("focusout", event => {
    if (!assignmentPicker.contains(event.relatedTarget)) closeTenantAdminOptions();
  });
  document.addEventListener("pointerdown", event => {
    if (!assignmentPicker.contains(event.target)) closeTenantAdminOptions();
  });
  assignmentConfirmed.addEventListener("change", updateTenantAdminAssignmentSubmit);
  for (const id of ["tenant-admin-assignment-close", "tenant-admin-assignment-cancel"])
    $(id).addEventListener("click", () => closeCreationFlyout({ reset: true }));

  assignmentForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const state = tenantAdminAssignment;
    if (!state || state.saving || !state.selected || !assignmentConfirmed.checked) return;
    const { id: accountId, email_address: email } = state.selected;
    state.saving = true;
    closeTenantAdminOptions();
    assignmentSearch.disabled = assignmentToggle.disabled = assignmentConfirmed.disabled = true;
    updateTenantAdminAssignmentSubmit();
    assignmentStatus.textContent = "Assigning administrator…";
    try {
      await extensionRequest(
        "/api/v1/admin/tenant-admins/" + encodeURIComponent(accountId) + "/assignments",
        { method: "POST", body: JSON.stringify({ namespaceId: state.tenant.id }) },
      );
    } catch (error) {
      assignmentStatus.textContent = "Assignment failed: " + error.message;
      state.saving = false;
      assignmentSearch.disabled = assignmentToggle.disabled = assignmentConfirmed.disabled = false;
      updateTenantAdminAssignmentSubmit();
      return;
    }
    state.saving = false;
    assignmentSearch.disabled = assignmentToggle.disabled = assignmentConfirmed.disabled = false;
    closeCreationFlyout({ reset: true });
    const message = "Granted Tenant Admin access to " + email + " for " + state.tenant.name + ".";
    $("tenant-status").textContent = message;
    try {
      await loadTenantAdmin();
      $("tenant-status").textContent = message;
    } catch (error) {
      $("tenant-status").textContent = message + " Refresh the tenant list to see updated coverage.";
    }
  });

  async function submitTenantForm(
    path,
    payload,
    success,
    statusId = "tenant-status",
  ) {
    const result = await extensionRequest(path, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    const status = $(statusId);
    if (status) status.textContent = success;
    await loadTenantAdmin();
    if (status) status.textContent = success;
    return result;
  }

  async function loadRecipientRouting() {
    const target = $("recipient-rule-target");
    const list = $("recipient-rules-list");
    if (!target || !list) return;
    try {
      const [accounts, rules] = await Promise.all([
        extensionRequest("/api/v1/admin/accounts"),
        extensionRequest("/api/v1/admin/recipient-rules"),
      ]);
      const selectedTarget = target.value;
      managedExternalAccounts = accounts.accounts.filter(
        (account) =>
          account.managed_external_identity &&
          !account.namespace_id &&
          !account.disabled_at,
      );
      target.innerHTML = managedExternalAccounts.length
        ? managedExternalAccounts
            .map(
              (account) =>
                `<option value="${escapeHtml(account.id)}">${escapeHtml(account.email_address)}</option>`,
            )
            .join("")
        : `<option value="">Create a local mailbox first</option>`;
      if (
        managedExternalAccounts.some((account) => account.id === selectedTarget)
      )
        target.value = selectedTarget;
      target.disabled = managedExternalAccounts.length === 0;
      const addRuleButton = $("recipient-rule-submit");
      if (addRuleButton)
        addRuleButton.disabled = managedExternalAccounts.length === 0;

      const identityList = $("external-identities-list");
      if (identityList)
        identityList.innerHTML = managedExternalAccounts.length
          ? managedExternalAccounts
              .map(
                (account) =>
                  `<span class="identity-chip">${escapeHtml(account.email_address)}</span>`,
              )
              .join("")
          : `<span class="muted">None yet</span>`;

      const activeRules = rules.rules.filter((rule) => !rule.disabled_at);
      list.innerHTML = activeRules.length
        ? `<table><thead><tr><th>Incoming recipient</th><th aria-hidden="true"></th><th>Delivered locally to</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${activeRules
            .map(
              (rule) =>
                `<tr><td><code>${escapeHtml(rule.pattern)}</code></td>
                 <td class="routing-arrow-cell" aria-hidden="true">→</td>
                 <td><strong>${escapeHtml(rule.target_email)}</strong></td>
                 <td class="routing-rule-action"><button class="danger subtle" type="button"
                   data-delete-recipient-rule="${escapeHtml(rule.id)}">Remove</button></td></tr>`,
            )
            .join("")}</tbody></table>`
        : `<div class="routing-empty-state"><strong>No routing rules yet</strong><span>Create a local mailbox above, then add an explicit recipient match.</span></div>`;
      updateExternalIdentityState();
    } catch (error) {
      list.innerHTML = `<p role="alert">${escapeHtml(error.message)}</p>`;
    }
  }

  function updateExternalIdentityState() {
    const input = $("external-identity-email");
    const status = $("external-identity-status");
    const submit = $("external-identity-submit");
    if (!input || !status || !submit) return;
    const email = input.value.trim().toLowerCase();
    const existing = managedExternalAccounts.find(
      (account) => account.email_address.toLowerCase() === email,
    );
    status.textContent = existing ? "This local mailbox already exists." : "";
    submit.disabled = Boolean(existing);
  }

  creationFlyouts.routing = {
    panel: $("recipient-routing-surface"),
    trigger: $("open-recipient-routing"),
    focus: $("external-identity-email"),
    form: null,
    status: null,
    beforeClose: () => {
      const result = $("external-identity-result");
      const copied = result?.querySelector("[data-copy-created-password]")?.textContent === "Copied";
      return !result?.querySelector(".credential-value") || copied ||
        window.confirm("The new mailbox password is shown only once. Close without copying it?");
    },
    onClose: () => {
      const result = $("external-identity-result");
      result.replaceChildren();
      result.hidden = true;
    },
  };
  $("open-recipient-routing")?.addEventListener("click", () => {
    openCreationFlyout("routing");
    if (activeCreationFlyout === creationFlyouts.routing) void loadRecipientRouting();
  });
  $("recipient-routing-close")?.addEventListener("click", () => closeCreationFlyout());

  $("external-identity-email")?.addEventListener(
    "input",
    updateExternalIdentityState,
  );

  $("external-identity-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const result = $("external-identity-result");
    try {
      const created = await extensionRequest(
        "/api/v1/admin/external-mailboxes",
        {
          method: "POST",
          body: JSON.stringify({ email: $("external-identity-email").value }),
        },
      );
      result.hidden = false;
      result.innerHTML = `<strong>${escapeHtml(created.user)} is ready</strong>
         <span>Mailbox password — copy it now. It is shown only once.</span>
         <div class="credential-value"><code>${escapeHtml(created.pass)}</code>
         <button type="button" class="secondary-action" data-copy-created-password>Copy password</button></div>`;
      result
        .querySelector("[data-copy-created-password]")
        ?.addEventListener("click", async (event) => {
          await navigator.clipboard.writeText(created.pass);
          event.currentTarget.textContent = "Copied";
        });
      $("external-identity-email").value = "";
      await loadRecipientRouting();
      $("recipient-rule-target").value = created.id;
    } catch (error) {
      result.hidden = false;
      result.textContent = error.message;
    }
  });

  $("recipient-rule-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      await extensionRequest("/api/v1/admin/recipient-rules", {
        method: "POST",
        body: JSON.stringify({
          pattern: $("recipient-rule-pattern").value,
          targetMailboxId: $("recipient-rule-target").value,
        }),
      });
      $("recipient-rule-status").textContent = "Rule added.";
      $("recipient-rule-pattern").value = "";
      await loadRecipientRouting();
    } catch (error) {
      window.alert(error.message);
    }
  });

  $("recipient-rules-list")?.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-delete-recipient-rule]");
    if (!button) return;
    try {
      await extensionRequest(
        `/api/v1/admin/recipient-rules/${encodeURIComponent(button.dataset.deleteRecipientRule)}`,
        { method: "DELETE" },
      );
      await loadRecipientRouting();
    } catch (error) {
      window.alert(error.message);
    }
  });

  $("tab-applications")?.addEventListener("click", () => void loadTenantAdmin());
  $("tab-tenants")?.addEventListener("click", () => void loadTenantAdmin());
  $("refresh-applications")?.addEventListener("click", () => void loadTenantAdmin());
  $("refresh-tenants")?.addEventListener("click", () => void loadTenantAdmin());


  $("create-tenant").addEventListener("click", () => openTenantWizard());
  $("tenant-list").addEventListener("click", (event) => {
    const preflight = event.target.closest("[data-deletion-preflight]");
    if (preflight) {
      const menu = preflight.closest("details");
      if (menu) menu.open = false;
      void openTenantDeletionReview(preflight.dataset.deletionPreflight, menu?.querySelector("summary") || preflight);
      return;
    }
    const backfill = event.target.closest("[data-backfill-tenant-admin]");
    if (backfill) {
      assignMissingTenantAdmin(backfill.dataset.backfillTenantAdmin, backfill);
      return;
    }
    const resume = event.target.closest("[data-setup-namespace]");
    if (resume) openTenantWizard(resume.dataset.setupNamespace, resume);
  });
  $("tenant-wizard").addEventListener("click", (event) => {
    const choice = event.target.closest("[data-tenant-wizard-step]");
    if (choice && tenantWizardState && !tenantWizardState.saving && !choice.disabled) {
      tenantWizardState.step = Number(choice.dataset.tenantWizardStep);
      tenantWizardState.message = "";
      renderTenantWizard();
    }
  });
  $("tenant-wizard-next").addEventListener("click", () => {
    if (!tenantWizardState || tenantWizardState.saving) return;
    if (tenantWizardState.step === 4) { closeTenantWizard(); return; }
    tenantWizardState.step += 1;
    tenantWizardState.message = "";
    renderTenantWizard();
    focusTenantWizardStep();
  });
  $("tenant-wizard-finish").addEventListener("click", closeTenantWizard);
  $("tenant-wizard-copy").addEventListener("click", async () => {
    const credentials = tenantWizardState?.credentials;
    if (!credentials) return;
    try {
      await navigator.clipboard.writeText(
        `Username: ${credentials.user}\nPassword: ${credentials.pass}\nSMTP: ${credentials.smtp}`,
      );
      $("tenant-wizard-copy").textContent = "Copied";
    } catch {
      $("tenant-wizard-status").textContent = "Clipboard unavailable. Copy the password directly before finishing.";
    }
  });

  $("consumer-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      await submitTenantForm(
        "/api/v1/admin/consumers",
        {
          name: $("consumer-name").value,
          slug: $("consumer-slug").value,
        },
        "Application created. Next: create a Tenant, then grant Application access.",
        "application-status",
      );
      closeCreationFlyout({ reset: true });
    } catch (error) {
      $("consumer-create-status").textContent = error.message;
    }
  });

  $("namespace-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!tenantWizardState || tenantWizardState.saving || tenantWizardState.namespaceId) return;
    const submit = event.currentTarget.querySelector('[type="submit"]');
    submit.disabled = true;
    tenantWizardState.saving = true;
    try {
      const created = await submitTenantForm(
        "/api/v1/admin/namespaces",
        {
          name: $("namespace-name").value.trim(),
          initialAdminAccountId: $("namespace-initial-admin").value,
        },
        "Tenant created with an initial administrator. Next: grant an Application access.",
      );
      tenantWizardState.namespaceId = created.id;
      tenantWizardState.name = created.name;
      tenantWizardState.step = 2;
      tenantWizardState.message = "Tenant created. Choose an Application to grant access.";
      renderTenantWizard();
      focusTenantWizardStep();
    } catch (error) {
      $("namespace-create-status").textContent = error.message;
    } finally {
      submit.disabled = false;
      if (tenantWizardState) { tenantWizardState.saving = false; renderTenantWizard(); }
    }
  });

  $("namespace-binding-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!tenantWizardState || tenantWizardState.saving || tenantWizardProgress().binding) return;
    const submit = event.currentTarget.querySelector('[type="submit"]');
    submit.disabled = true;
    tenantWizardState.saving = true;
    try {
      const consumerId = $("binding-consumer").value;
      const namespaceId = tenantWizardState.namespaceId;
      if (!consumerId || !namespaceId) throw new Error("Select an application.");
      await submitTenantForm(
        "/api/v1/admin/namespace-bindings",
        { consumerId, namespaceId, externalRef: $("binding-external-ref").value || null },
        "Application access granted. Next: configure the Tenant mail domain and service mailbox.",
      );
      tenantWizardState.step = 3;
      tenantWizardState.message = "Application access granted. Reserve a domain.";
      renderTenantWizard();
      focusTenantWizardStep();
    } catch (error) {
      tenantWizardState.message = error.message;
      renderTenantWizard();
    } finally {
      submit.disabled = false;
      if (tenantWizardState) { tenantWizardState.saving = false; renderTenantWizard(); }
    }
  });

  // The server is authoritative: visual warnings are only a preview of
  // the acknowledgement required by the final domain-create transaction.
  async function inspectDomainRisk(prefix) {
    const input = $(prefix);
    const note = $(prefix + "-risk");
    const ack = $(prefix + "-ack");
    const label = $(prefix + "-ack-label");
    const value = input.value.trim();
    ack.checked = false;
    label.hidden = true;
    if (!value) {
      note.textContent = "";
      return;
    }
    try {
      const risk = await request(
        "/admin/domain-risk?" + new URLSearchParams({ domain: value }),
      );
      note.textContent = risk.requiresAcknowledgement
        ? (risk.riskClass === "delegated"
          ? "." + risk.tld + " is a public internet TLD. This domain may exist outside Mail Sandbox; registering it here does not establish ownership."
          : "." + risk.tld + " is not reserved for testing and could become publicly delegated.")
        : "Reserved test/private-use domain suffix — no acknowledgement required.";
      label.hidden = !risk.requiresAcknowledgement;
    } catch (error) {
      note.textContent = error.message;
    }
  }

  for (const prefix of ["internal-domain", "restricted-domain"]) {
    $(prefix)?.addEventListener("input", () => {
      $(prefix + "-ack").checked = false;
      $(prefix + "-ack-label").hidden = true;
      $(prefix + "-risk").textContent = "";
    });
    $(prefix)?.addEventListener("change", () => void inspectDomainRisk(prefix));
  }

  $("internal-domain-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const status = $("internal-domain-status");
    status.textContent = "";
    try {
      const domain = $("internal-domain").value.trim();
      const risk = await request(
        "/admin/domain-risk?" + new URLSearchParams({ domain }),
      );
      if (risk.requiresAcknowledgement && !$("internal-domain-ack").checked) {
        await inspectDomainRisk("internal-domain");
        throw new Error("Review and acknowledge this domain's public/unknown TLD risk.");
      }
      await request("/admin/internal-domains", {
        method: "POST",
        body: JSON.stringify({
          domain, riskAcknowledged: $("internal-domain-ack").checked,
        }),
      });
      $("internal-domain-form").reset();
      $("internal-domain-risk").textContent = "";
      $("internal-domain-ack-label").hidden = true;
      await load();
      status.textContent = "Internal domain added.";
    } catch (error) {
      status.textContent = error.message;
    }
  });

  $("restricted-domain-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!tenantWizardState || tenantWizardState.saving) return;
    tenantWizardState.saving = true;
    const submit = event.currentTarget.querySelector('[type="submit"]');
    submit.disabled = true;
    try {
      const namespaceId = tenantWizardState?.namespaceId;
      if (!namespaceId || !tenantWizardProgress().binding || tenantWizardProgress().domain)
        throw new Error("Grant application access before adding a domain.");
      const candidate = $("restricted-domain").value.trim();
      const risk = await request(
        "/admin/domain-risk?" + new URLSearchParams({ domain: candidate }),
      );
      if (risk.requiresAcknowledgement && !$("restricted-domain-ack").checked) {
        await inspectDomainRisk("restricted-domain");
        throw new Error("Review and acknowledge this domain's public/unknown TLD risk.");
      }
      await submitTenantForm(
        "/api/v1/admin/restricted-domains",
        {
          namespaceId,
          domain: candidate,
          riskAcknowledged: $("restricted-domain-ack").checked,
        },
        "Restricted domain added.",
      );
      $("restricted-domain").value = "";
      $("restricted-domain-risk").textContent = "";
      $("restricted-domain-ack").checked = false;
      $("restricted-domain-ack-label").hidden = true;
      tenantWizardState.step = 4;
      tenantWizardState.message = "Restricted domain added. Create a service mailbox.";
      renderTenantWizard();
      focusTenantWizardStep();
    } catch (error) {
      if (tenantWizardState) {
        tenantWizardState.message = error.message;
        renderTenantWizard();
      }
    } finally {
      submit.disabled = false;
      if (tenantWizardState) { tenantWizardState.saving = false; renderTenantWizard(); }
    }
  });

  $("tenant-mailbox-namespace")?.addEventListener(
    "change",
    updateServiceMailboxAddress,
  );
  $("tenant-mailbox-domain")?.addEventListener(
    "change",
    updateServiceMailboxAddress,
  );
  $("tenant-mailbox-local-part")?.addEventListener(
    "input",
    updateServiceMailboxAddress,
  );

  $("tenant-mailbox-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!tenantWizardState || tenantWizardState.saving) return;
    tenantWizardState.saving = true;
    const submit = $("tenant-mailbox-submit");
    submit.disabled = true;
    try {
      const localPart = $("tenant-mailbox-local-part")
        .value.trim()
        .toLowerCase();
      const domain = $("tenant-mailbox-domain").value;
      if (!localPart || !domain || localPart.includes("@"))
        throw new Error(
          "Enter a local part and choose an active restricted domain.",
        );
      if (!tenantWizardState?.namespaceId || !tenantWizardProgress().domain)
        throw new Error("Add a restricted domain before creating a mailbox.");
      const created = await submitTenantForm(
        "/api/v1/admin/tenant-mailboxes",
        {
          namespaceId: tenantWizardState.namespaceId,
          email: `${localPart}@${domain}`,
          requestor: $("tenant-mailbox-requestor").value || undefined,
        },
        "Service mailbox created.",
      );
      $("tenant-mailbox-local-part").value = "";
      $("tenant-mailbox-requestor").value = "";
      updateServiceMailboxAddress();
      tenantWizardState.credentials = {
        user: created.user, pass: created.pass,
        smtp: `${created.smtp.host}:${created.smtp.port}`,
      };
      tenantWizardState.message = "Setup complete. Copy the one-time password before finishing.";
      renderTenantWizard();
      requestAnimationFrame(() => $("tenant-wizard-copy")?.focus());
    } catch (error) {
      if (tenantWizardState) {
        tenantWizardState.message = error.message;
        renderTenantWizard();
      }
    } finally {
      if (tenantWizardState) { tenantWizardState.saving = false; renderTenantWizard(); }
    }
  });

  $("tenant-namespace-filter")?.addEventListener("change", () =>
    renderTenantAdmin(tenantData),
  );

  $("application-list")?.addEventListener("click", (event) => {
    const application = event.target.closest("[data-edit-application]");
    if (!application) return;
    openTenantEditor(
      "consumer",
      application.dataset.editApplication,
      application,
    );
  });

  $("tenant-list")?.addEventListener("click", (event) => {
    const namespace = event.target.closest("[data-edit-namespace]");
    if (!namespace) return;
    const menu = namespace.closest("details");
    if (menu) menu.open = false;
    openTenantEditor(
      "namespace",
      namespace.dataset.editNamespace,
      menu?.querySelector("summary") || namespace,
    );
  });

  $("tenant-editor-content")?.addEventListener("change", (event) => {
    if (!tenantEditorState) return;
    const toggle = event.target.closest("[data-editor-toggle]");
    if (!toggle) return;
    const checked = Boolean(toggle.checked);
    const kind = toggle.dataset.editorToggle;
    const key = toggle.dataset.key || "";
    const draft = tenantEditorState.draft;

    if (draft.type === "consumer") {
      if (kind === "consumer") draft.disabled = !checked;
      if (kind === "application-capability") {
        const capabilities = new Set(draft.capabilities);
        if (checked) capabilities.add(key);
        else capabilities.delete(key);
        draft.capabilities = [...capabilities].sort();
      }
    } else if (draft.type === "access") {
      if (kind === "tenant-access") draft.disabled = !checked;
      if (kind === "tenant-access-permission") {
        const permissions = new Set(draft.permissions);
        if (checked) permissions.add(key);
        else permissions.delete(key);
        draft.permissions = [...permissions].sort();
      }
    } else if (draft.type === "namespace") {
      if (kind === "namespace") draft.disabled = !checked;
      if (kind === "domain") {
        const domain = draft.domains.find((item) => item.domain === key);
        if (domain) domain.disabled = !checked;
      }
      if (kind === "mailbox") {
        const mailbox = draft.mailboxes.find((item) => item.id === key);
        if (mailbox) mailbox.disabled = !checked;
      }
    }
    tenantEditorState.message = "";
    updateTenantEditorChrome();
  });

  const rememberAddMailbox = (form) => {
    tenantEditorState.addMailbox = {
      ...tenantEditorState.addMailbox,
      type: form.elements.type.value,
      firstName: form.elements.firstName.value,
      lastName: form.elements.lastName.value,
      localPart: form.elements.localPart.value,
      domain: form.elements.domain.value,
    };
  };

  for (const type of ["input", "change"])
    $("tenant-editor-content")?.addEventListener(type, (event) => {
      const form = event.target.closest("[data-add-mailbox-form]");
      if (!form || !tenantEditorState) return;
      rememberAddMailbox(form);
      // The name fields follow the chosen type.
      if (type === "change" && event.target.name === "type") {
        renderTenantEditor();
        $("tenant-editor-content").querySelector('select[name="type"]')?.focus();
      }
    });

  $("tenant-editor-content")?.addEventListener("submit", (event) => {
    const form = event.target.closest("[data-add-mailbox-form]");
    if (!form) return;
    event.preventDefault();
    if (!tenantEditorState) return;
    rememberAddMailbox(form);
    void addTenantMailbox();
  });

  $("tenant-editor-content")?.addEventListener("click", (event) => {
    if (!tenantEditorState) return;

    if (event.target.closest("[data-add-mailbox-done]")) {
      delete tenantEditorState.addMailbox;
      renderTenantEditor();
      return;
    }

    const credentialCreate = event.target.closest("[data-app-credential-create]");
    if (credentialCreate) {
      void createApplicationCredential(credentialCreate.dataset.appCredentialCreate);
      return;
    }
    const credentialManage = event.target.closest("[data-app-credential-manage]");
    if (credentialManage) {
      void manageApplicationCredentials(credentialManage.dataset.appCredentialManage);
      return;
    }

    const access = event.target.closest("[data-edit-tenant-access]");
    if (access) {
      openTenantAccessEditor(
        access.dataset.consumerId,
        access.dataset.namespaceId,
        access,
      );
      return;
    }

    if (tenantEditorState.draft.type !== "namespace") return;
    const domainRemove = event.target.closest("[data-stage-domain-remove]");
    const mailboxDelete = event.target.closest("[data-stage-mailbox-delete]");
    if (domainRemove) {
      const domain = tenantEditorState.draft.domains.find(
        (item) => item.domain === domainRemove.dataset.stageDomainRemove,
      );
      if (domain) domain.remove = !domain.remove;
    } else if (mailboxDelete) {
      const mailbox = tenantEditorState.draft.mailboxes.find(
        (item) => item.id === mailboxDelete.dataset.stageMailboxDelete,
      );
      if (mailbox) {
        mailbox.remove = !mailbox.remove;
        if (!mailbox.remove) {
          const restoredDomain = mailbox.email
            .toLowerCase()
            .split("@")
            .pop();
          const domain = tenantEditorState.draft.domains.find(
            (item) => item.domain.toLowerCase() === restoredDomain,
          );
          if (domain?.remove) domain.remove = false;
        }
      }
    } else {
      return;
    }
    tenantEditorState.message = "";
    renderTenantEditor();
  });

  $("tenant-editor-close")?.addEventListener("click", () =>
    closeTenantEditor(),
  );
  $("tenant-editor-backdrop")?.addEventListener("click", () =>
    closeTenantEditor(),
  );
  $("tenant-editor-update")?.addEventListener("click", updateTenantEditor);

  document.addEventListener("keydown", (event) => {
    if ((!tenantEditorState && !tenantWizardState) || $("tenant-editor-layer")?.hidden) return;
    if (event.key === "Escape") {
      event.preventDefault();
      closeTenantEditor();
      return;
    }
    if (event.key !== "Tab") return;
    const focusable = [...$("tenant-editor").querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])',
    )].filter((element) => element.getClientRects().length > 0 && !element.closest("[hidden]"));
    const first = focusable[0], last = focusable[focusable.length - 1];
    if (!first || !last) return;
    if (event.shiftKey && (document.activeElement === first || !$("tenant-editor").contains(document.activeElement))) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (document.activeElement === last || !$("tenant-editor").contains(document.activeElement))) {
      event.preventDefault();
      first.focus();
    }
  });

  window.addEventListener("beforeunload", (event) => {
    if (!tenantEditorHasChanges()) return;
    event.preventDefault();
    event.returnValue = "";
  });

  if (["applications", "tenants"].includes(tabFromHash()))
    void loadTenantAdmin();

  let smtpSecurityCursor = null;
  let smtpSecurityItems = [];
  let smtpSecuritySerial = 0;

  async function loadSmtpSecurity(older = false) {
    const counters = $("smtp-security-counters");
    const events = $("smtp-security-events");
    const status = $("smtp-security-status");
    const olderButton = $("smtp-security-older");
    if (!counters || !events) return;
    if (older && !smtpSecurityCursor) return;
    const serial = ++smtpSecuritySerial;
    const q = new URLSearchParams({ lines: "100" });
    const sourceIp = $("smtp-security-ip").value.trim();
    const day = $("smtp-security-day").value;
    if (sourceIp) q.set("sourceIp", sourceIp);
    if (day) q.set("day", day);
    if (older) q.set("before", String(smtpSecurityCursor));
    olderButton.disabled = true;
    status.textContent = "Searching retained SMTP events…";
    try {
      const data = await extensionRequest("/api/v1/admin/smtp-security?" + q);
      if (serial !== smtpSecuritySerial) return;
      if (!older) smtpSecurityItems = [];
      smtpSecurityItems.push(...[...data.events].reverse());
      smtpSecurityCursor = data.nextBefore;
      const items = smtpSecurityItems;
      const counts = {
        connections: items.filter((item) => item.event === "smtp_connection").length,
        auth_success: items.filter((item) => item.event === "smtp_auth_success").length,
        auth_failure: items.filter((item) => item.event === "smtp_auth_failure").length,
        rate_limited: items.filter((item) => item.event.endsWith("_rate_limited")).length,
        accepted: items.filter((item) => item.event === "smtp_message_accepted").length,
        rejected: items.filter((item) => item.event === "smtp_message_rejected").length,
      };
      const labels = [
        ["connections", "Connections", counts.connections],
        ["auth-success", "Auth success", counts.auth_success],
        ["auth-failure", "Auth failures", counts.auth_failure],
        ["rate-limited", "Rate limited", counts.rate_limited],
        ["accepted", "Accepted", counts.accepted],
        ["rejected", "Rejected", counts.rejected],
      ];
      counters.innerHTML = labels.map(([iconName, label, value]) =>
        '<article class="summary-card security-counter">' + metricIconMarkup(iconName) +
        '<div class="summary-copy"><strong>' + escapeHtml(value) +
        '</strong><small>' + escapeHtml(label) + '</small></div></article>'
      ).join("");
      if (!data.available) {
        events.replaceChildren(node("p", data.message || "SMTP security log unavailable.", "muted"));
      } else if (items.length) {
        populateSecurityTable(events,
          ["Time", "Source IP", "Event", "Code", "Reason"],
          items.map((item) => [
            formatDate(item.timestamp), node("code", item.sourceIp || ""),
            item.event, item.code ?? "", item.reason || "",
          ]));
      } else {
        events.replaceChildren(node("p",
          smtpSecurityCursor ? "No matching events in this section. Select Older events to continue." : "No matching SMTP security events in the retained log.",
          "muted"));
      }
      olderButton.hidden = !data.available || !smtpSecurityCursor;
      status.textContent = data.available
        ? "Showing " + items.length + " matching event(s)" + (smtpSecurityCursor ? " · Older log data available" : " · Start of retained log reached")
        : "Log unavailable";
    } catch (error) {
      if (serial !== smtpSecuritySerial) return;
      if (!older) {
        smtpSecurityItems = [];
        smtpSecurityCursor = null;
        events.replaceChildren(node("p", error.message, "muted"));
      }
      status.textContent = "Unable to load SMTP security events: " + error.message;
    } finally {
      if (serial === smtpSecuritySerial) olderButton.disabled = false;
    }
  }

  $("smtp-security-filters")?.addEventListener("submit", (event) => {
    event.preventDefault();
    void loadSmtpSecurity();
  });
  $("smtp-security-clear")?.addEventListener("click", () => {
    $("smtp-security-filters").reset();
    void loadSmtpSecurity();
  });
  $("smtp-security-older")?.addEventListener("click", () => void loadSmtpSecurity(true));
  document.addEventListener("smtp-security:inspect-source", (event) => {
    const source = event.detail || {};
    $("smtp-security-ip").value = source.sourceIp || "";
    $("smtp-security-day").value = source.day || "";
    selectAdminTab("logs");
    selectLogView("smtp-security");
    void loadSmtpSecurity();
    $("smtp-security-ip").focus();
  });

  // Port observer metadata is separate from the durable SMTP connection history.
  const portNames = { 2525: "SMTP", 993: "IMAPS", 18080: "API" };
  let portActivityOffset = 0;
  let portActivityItems = [];
  let portActivitySerial = 0;
  let portSecuritySerial = 0;

  function renderPortCards(target, summary) {
    if (!target) return;
    target.replaceChildren(...summary.map((item) => {
      const card = node("article", "", "summary-card security-counter");
      const copy = node("div", "", "summary-copy");
      copy.append(
        node("strong", Number(item.sampledEvents || 0).toLocaleString("en-AU")),
        node("small", (portNames[item.port] || item.service) + " · " + item.port + " · " + (item.available ? "logged events" : "unavailable")),
      );
      card.append(copy);
      return card;
    }));
  }

  function portSourceLink(item) {
    if (!item.sourceIp) return node("span", "—", "muted");
    const inspect = node("button", item.sourceIp, "security-ip-link");
    inspect.type = "button";
    inspect.title = "Investigate this source in Logs → Port activity";
    inspect.addEventListener("click", () => {
      document.dispatchEvent(new CustomEvent("port-activity:inspect-source", {
        detail: { sourceIp: item.sourceIp, port: item.port, day: item.timestamp.slice(0, 10) },
      }));
    });
    return inspect;
  }

  function renderPortRows(target, items) {
    if (!items.length) {
      target.replaceChildren(node("p", "No matching port events in the recent retained sample.", "security-empty-state"));
      return;
    }
    populateSecurityTable(target,
      ["Time", "Port", "Source IP", "Event", "Status", "TLS"],
      items.map((item) => [
        formatDate(item.timestamp),
        (portNames[item.port] || item.service) + " · " + item.port,
        portSourceLink(item),
        node("code", item.event),
        item.status ?? "—",
        item.tls === true ? "Yes" : (item.tls === false ? "No" : "—"),
      ]));
  }

  async function loadPortSecurity() {
    const target = $("security-port-list");
    const summary = $("security-port-summary");
    const status = $("security-port-status");
    if (!target || !summary || !status || !csrf) return;
    const serial = ++portSecuritySerial;
    status.textContent = "Loading current port events…";
    try {
      const data = await extensionRequest("/api/v1/admin/port-activity?limit=20");
      if (serial !== portSecuritySerial) return;
      renderPortCards(summary, data.summary || []);
      renderPortRows(target, (data.events || []).slice(0, 12));
      status.textContent = data.available
        ? "Showing " + Math.min(12, data.events.length) + " recent events across the monitored ports. Inspect a source for more."
        : (data.message || "Port observer data unavailable.");
    } catch (error) {
      if (serial !== portSecuritySerial) return;
      target.replaceChildren(node("p", error.message, "security-empty-state"));
      status.textContent = "Could not load port activity.";
    }
  }

  async function loadPortActivity(older = false) {
    const target = $("port-activity-events");
    const status = $("port-activity-status");
    const olderButton = $("port-activity-older");
    if (!target || !status || !olderButton || !csrf) return;
    const serial = ++portActivitySerial;
    if (!older) {
      portActivityOffset = 0;
      portActivityItems = [];
    }
    const q = new URLSearchParams({ limit: "100", offset: String(portActivityOffset) });
    const port = $("port-activity-port").value;
    const ip = $("port-activity-ip").value.trim();
    const event = $("port-activity-event").value.trim().toLowerCase();
    const day = $("port-activity-day").value;
    if (port) q.set("port", port);
    if (ip) q.set("sourceIp", ip);
    if (event) q.set("event", event);
    if (day) q.set("day", day);
    olderButton.disabled = true;
    status.textContent = "Searching port activity…";
    try {
      const data = await extensionRequest("/api/v1/admin/port-activity?" + q);
      if (serial !== portActivitySerial) return;
      portActivityItems.push(...data.events);
      portActivityOffset = data.nextOffset ?? 0;
      renderPortCards($("port-activity-counters"), data.summary || []);
      renderPortRows(target, portActivityItems);
      olderButton.hidden = !data.hasMore;
      status.textContent = data.available
        ? "Showing " + portActivityItems.length + " of " + data.totalMatching + " matching events in the recent retained sample" +
          (data.sampleLimited ? " (older log data may be outside the sampled window)." : ".")
        : (data.message || "Port observer data unavailable.");
    } catch (error) {
      if (serial !== portActivitySerial) return;
      if (!older) target.replaceChildren(node("p", error.message, "security-empty-state"));
      status.textContent = "Unable to load port events: " + error.message;
    } finally {
      if (serial === portActivitySerial) olderButton.disabled = false;
    }
  }

  $("port-activity-filters")?.addEventListener("submit", (event) => {
    event.preventDefault();
    void loadPortActivity();
  });
  $("port-activity-clear")?.addEventListener("click", () => {
    $("port-activity-filters").reset();
    void loadPortActivity();
  });
  $("port-activity-refresh")?.addEventListener("click", () => void loadPortActivity());
  $("port-activity-older")?.addEventListener("click", () => void loadPortActivity(true));
  $("security-port-refresh")?.addEventListener("click", () => void loadPortSecurity());
  document.addEventListener("port-activity:refresh", () => void loadPortSecurity());
  document.addEventListener("port-activity:inspect-source", (event) => {
    const source = event.detail || {};
    $("port-activity-port").value = String(source.port || "");
    $("port-activity-ip").value = source.sourceIp || "";
    $("port-activity-event").value = "";
    $("port-activity-day").value = source.day || "";
    selectAdminTab("logs");
    selectLogView("port-activity");
    void loadPortActivity();
    $("port-activity-ip").focus();
  });

  for (const button of logViewTabs) {
    button.addEventListener("click", () => {
      const view = button.dataset.logViewTab;
      selectLogView(view);
      if (view === "smtp-security") void loadSmtpSecurity();
      if (view === "port-activity") void loadPortActivity();
    });
    button.addEventListener("keydown", (event) =>
      moveLogViewTab(event, button.dataset.logViewTab),
    );
  }
  selectLogView("application");

  $("smtp-security-refresh")?.addEventListener("click", loadSmtpSecurity);
  void loadRecipientRouting();
})();


// HLP-160: all edits use the existing authenticated/CSRF-protected request path.
let emailPolicies = [], emailPolicySelection = null;
$("email-policy-form").setAttribute("role", "dialog");
$("email-policy-form").setAttribute("aria-modal", "true");
$("email-policy-form").setAttribute("aria-labelledby", "email-policy-heading");
const emailPolicyBackdrop = document.createElement("div");
emailPolicyBackdrop.className = "email-policy-flyout-backdrop";
emailPolicyBackdrop.hidden = true;
document.body.append(emailPolicyBackdrop);
let emailPolicyReturnFocus = null;
function closeEmailPolicyEditor() {
  const form = $("email-policy-form");
  if (form.hidden) return;
  form.hidden = true;
  emailPolicyBackdrop.hidden = true;
  document.body.classList.remove("email-policy-flyout-open");
  emailPolicySelection = null;
  const focusTarget = emailPolicyReturnFocus?.isConnected ? emailPolicyReturnFocus : $("email-policy-new");
  focusTarget?.focus();
  emailPolicyReturnFocus = null;
}
emailPolicyBackdrop.addEventListener("click", closeEmailPolicyEditor);
document.addEventListener("keydown", (event) => {
  if ($("email-policy-form").hidden) return;
  if (event.key === "Escape") { event.preventDefault(); closeEmailPolicyEditor(); }
  if (event.key === "Tab") {
    const controls = [...$("email-policy-form").querySelectorAll('button:not([disabled]):not([hidden]), input:not([disabled]), select:not([disabled])')].filter(el => el.getClientRects().length);
    const first = controls[0], last = controls[controls.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); }
  }
});
function syncEmailPolicyMode() {
  const blocked = $("email-policy-mode").value === "not_accepted";
  $("email-policy-destination-label").hidden = blocked;
  $("email-policy-destination").required = !blocked;
  $("email-policy-fallback").disabled = blocked;
  $("email-policy-contact").required = blocked;
  if (blocked) { $("email-policy-fallback").checked = false; $("email-policy-destination").value = ""; }
}
function editEmailPolicy(p = null) {
  const wasHidden = $("email-policy-form").hidden;
  if (wasHidden) emailPolicyReturnFocus = document.activeElement;
  $("email-policy-form").hidden = false;
  emailPolicyBackdrop.hidden = false;
  document.body.classList.add("email-policy-flyout-open");
  if (wasHidden) $("email-policy-close").focus();
  emailPolicySelection = p;
  $("email-policy-heading").textContent = p ? `Edit ${p.address} · revision ${p.revision}` : "Create policy";
  $("email-policy-address").value = p?.address || "";
  $("email-policy-address").readOnly = Boolean(p);
  $("email-policy-submitter").value = p?.submission_mailbox_id || "";
  $("email-policy-mode").value = p?.reply_mode || "";
  $("email-policy-destination").value = p?.reply_destination || "";
  $("email-policy-fallback").checked = Boolean(p?.submission_origin_fallback);
  $("email-policy-owner").value = p?.owner_ref || "";
  $("email-policy-contact").value = p?.alternative_contact || "";
  $("email-policy-lifecycle").value = p?.lifecycle || "";
  $("email-policy-test-reply").disabled = !p || p.lifecycle !== "active";
  $("email-policy-test-smtp").disabled = !p || p.lifecycle !== "active";
  $("email-policy-delete").hidden = !p;
  $("email-policy-delete").disabled = !p;
  $("email-policy-feedback").textContent = "";
  $("email-policy-test-result").textContent = "";
  syncEmailPolicyMode();
}
async function loadEmailPolicies() {
  if (!$("email-policy-list")) return;
  try {
    const [result, accounts] = await Promise.all([request("/admin/email-policies"), request("/admin/accounts")]); emailPolicies = result.policies;
    const list = $("email-policy-list");
    list.replaceChildren();
    const explanation = document.createElement("p");
    explanation.className = "muted email-policy-list-note";
    explanation.textContent = "All mail remains capture-only. Bounce verification is pending.";
    list.append(explanation);
    if (!emailPolicies.length) {
      const emptyMessage = document.createElement("p");
      emptyMessage.textContent = "No explicit policies. Existing messages retain legacy reply behaviour.";
      list.append(emptyMessage);
    } else {
      const wrapper = document.createElement("div");
      wrapper.className = "table-wrap email-policy-table-wrap";
      const table = document.createElement("table");
      table.className = "email-policy-table";
      table.setAttribute("aria-label", "Saved email policies");
      const thead = document.createElement("thead");
      const headings = document.createElement("tr");
      for (const label of ["Sender", "Tenant", "Reply policy", "Status", "Owner", "Destination", ""]) {
        const th = document.createElement("th");
        th.scope = "col";
        th.textContent = label || "Action";
        headings.append(th);
      }
      thead.append(headings);
      const tbody = document.createElement("tbody");
      const modeNames = { monitored: "Replies monitored", redirected: "Replies redirected", not_accepted: "Replies not accepted" };
      for (const p of emailPolicies) {
        const row = document.createElement("tr");
        const cell = (value) => {
          const td = document.createElement("td");
          td.textContent = value;
          row.append(td);
          return td;
        };
        const sender = document.createElement("td");
        sender.className = "email-policy-sender";
        sender.textContent = p.address;
        row.append(sender);
        cell(p.tenant_name || "Platform");
        const mode = cell(modeNames[p.reply_mode] || p.reply_mode.replaceAll("_", " "));
        mode.className = "email-policy-mode-cell";
        const status = document.createElement("td");
        const badge = document.createElement("span");
        badge.className = p.lifecycle === "active" ? "email-policy-status email-policy-status-active" : "email-policy-status";
        badge.textContent = p.lifecycle === "active" ? "Active" : "Retired";
        status.append(badge);
        row.append(status);
        cell(p.owner_ref || "—");
        const destination = cell(p.reply_destination || "—");
        destination.className = "email-policy-destination";
        const action = document.createElement("td");
        action.className = "email-policy-action";
        const edit = document.createElement("button");
        edit.type = "button";
        edit.className = "secondary-action";
        edit.textContent = "Edit";
        edit.setAttribute("aria-label", `Edit policy for ${p.address}`);
        edit.addEventListener("click", () => {
          editEmailPolicy(p);
          $("email-policy-heading").scrollIntoView({ block: "nearest" });
        });
        action.append(edit);
        row.append(action);
        tbody.append(row);
      }
      table.append(thead, tbody);
      wrapper.append(table);
      list.append(wrapper);
    }
    for (const id of ["email-policy-submitter", "email-policy-destination"]) {
      const select = $(id), value = select.value;
      const prompt = new Option("Select an active mailbox", "");
      prompt.disabled = true;
      prompt.selected = true;
      select.replaceChildren(prompt);
      for (const a of accounts.accounts.filter(a => !a.disabled_at && (!a.expires_at || Date.parse(a.expires_at) > Date.now()))) select.add(new Option(a.email_address, a.id && id === "email-policy-submitter" ? a.id : a.email_address));
      select.value = value;
    }
    if (emailPolicySelection) editEmailPolicy(emailPolicies.find(p => p.id === emailPolicySelection.id) || null);
    else syncEmailPolicyMode();
  } catch (error) { $("email-policy-feedback").textContent = error.message; }
}
$("email-policy-new")?.addEventListener("click", () => editEmailPolicy());
$("email-policies-refresh")?.addEventListener("click", loadEmailPolicies);
$("email-policy-mode")?.addEventListener("change", syncEmailPolicyMode);
$("email-policy-close")?.addEventListener("click", closeEmailPolicyEditor);
$("email-policy-address")?.addEventListener("change", () => {
  if (!emailPolicySelection) {
    const local = $("email-policy-address").value.split("@")[0];
    if (/^(?:no[-_.]?reply|do[-_.]?not[-_.]?reply)$/i.test(local)) $("email-policy-mode").value = "not_accepted";
    syncEmailPolicyMode();
  }
});
$("email-policy-delete")?.addEventListener("click", async () => {
  if (!emailPolicySelection) return;
  const selected = emailPolicySelection;
  if (!window.confirm(`Delete ${selected.address}? This removes the live policy configuration. Existing captured messages keep their policy snapshots.`)) return;
  const button = $("email-policy-delete");
  button.disabled = true;
  try {
    await request(`/admin/email-policies/${selected.id}`, {
      method: "DELETE",
      body: JSON.stringify({ expectedRevision: selected.revision }),
    });
    emailPolicySelection = null;
    await loadEmailPolicies();
    await loadAdministrationActivity();
    editEmailPolicy();
    $("email-policy-feedback").textContent = `Deleted ${selected.address}. Existing captured message snapshots were retained.`;
  } catch (error) {
    $("email-policy-feedback").textContent = error.message;
    button.disabled = false;
  }
});
$("email-policy-form")?.addEventListener("submit", async event => {
  event.preventDefault(); const button = event.submitter; if (button) button.disabled = true;
  try {
    const saved = await request("/admin/email-policies", {method:"PUT", body:JSON.stringify({
      address:$("email-policy-address").value, submissionMailboxId:$("email-policy-submitter").value,
      replyMode:$("email-policy-mode").value, replyDestination:$("email-policy-destination").value || null,
      fallback:$("email-policy-fallback").checked, owner:$("email-policy-owner").value,
      alternativeContact:$("email-policy-contact").value, lifecycle:$("email-policy-lifecycle").value,
      expectedRevision:emailPolicySelection?.revision || 0,
    })}); emailPolicySelection = saved; await loadEmailPolicies(); await loadAdministrationActivity(); $("email-policy-feedback").textContent = "Email policy saved and audited.";
  } catch (error) { $("email-policy-feedback").textContent = error.message; }
  finally { if (button) button.disabled = false; }
});
for (const [id,operation] of [["email-policy-test-reply","reply"],["email-policy-test-smtp","smtp_recipient"]]) $(id)?.addEventListener("click", async () => {
  if (!emailPolicySelection) return;
  try {
    const result = await request(`/admin/email-policies/${emailPolicySelection.id}/test`,{method:"POST",body:JSON.stringify({operation})});
    await loadAdministrationActivity();
    $("email-policy-test-result").textContent = `${result.reason}${result.smtpResponseCode ? ` · simulated SMTP ${result.smtpResponseCode}` : ""}. No mail sent or captured. Normal inbound behaviour remains capture only.`;
  } catch (error) { $("email-policy-test-result").textContent = error.message; }
});

void loadServiceVersion();
void bootstrap();


// HLP-129: Explicit, isolated simulator enablement is never a property of
// normal mailbox login or API-key access. All values are inserted as text.
const simulatorDialog = document.createElement("dialog");
simulatorDialog.className = "platform-simulator-dialog";
simulatorDialog.setAttribute("aria-labelledby", "platform-simulator-title");
simulatorDialog.innerHTML = `
  <div class="toolbar">
    <div><span class="eyebrow">TEST FAILURE INJECTION</span><h2 id="platform-simulator-title">Provider simulation</h2></div>
    <div class="spacer"></div><button id="platform-simulator-close" class="flyout-close-button" type="button" aria-label="Close provider simulation"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M5 5 19 19 M19 5 5 19"></path></svg></button>
  </div>
  <p class="muted" id="platform-simulator-mailbox"></p>
  <p>Simulation does not send externally. Disabled transports block all previously issued simulator credentials, without changing normal passwords or API keys.</p>
  <form id="platform-simulator-form">
    <label class="simulator-switch-label"><span>Enable API simulation</span><input id="platform-simulator-api" type="checkbox" class="simulator-switch" role="switch"></label>
    <label class="simulator-switch-label"><span>Enable SMTP simulation</span><input id="platform-simulator-smtp" type="checkbox" class="simulator-switch" role="switch"></label>
    <button type="submit" id="platform-simulator-save">Save simulator settings</button>
  </form>
  <p id="platform-simulator-status" role="status" aria-live="polite"></p>
  <h3>Recent synthetic outcomes</h3>
  <p class="muted">Read-only simulation metadata, separate from real security incidents and Sent mail.</p>
  <div id="platform-simulator-activity" class="platform-simulator-activity"></div>
  <button id="platform-simulator-older" type="button" hidden>Older simulation events</button>
`;
document.body.append(simulatorDialog);
let activeSimulatorMailbox = null;
let simulatorCursor = null;
$("platform-simulator-close").addEventListener("click", () => simulatorDialog.close());
simulatorDialog.addEventListener("close", () => { activeSimulatorMailbox = null; simulatorCursor = null; });

async function refreshSimulatorAccountIndicators() {
  try {
    const { mailboxes } = await request("/admin/provider-simulator");
    simulatorMailboxSettings = new Map(mailboxes.map((item) => [item.mailbox_id, item]));
    renderAccounts(loadedAccounts);
  } catch (error) {
    // Do not suggest 'Off' when the settings lookup itself failed.
    simulatorMailboxSettings.clear();
    showError(error);
  }
}

function appendSimulatorEvent(item) {
  const row = node("div", undefined, "platform-simulator-event");
  const summary = [new Date(item.created_at).toLocaleString("en-AU"),
    item.transport.toUpperCase(), item.mode.replaceAll("_", " "),
    `Simulated: ${item.outcome.replaceAll("_", " ")}`].join(" · ");
  row.append(node("span", summary));
  if (item.captured_message_id) row.append(node("code", `Capture: ${item.captured_message_id}`));
  $("platform-simulator-activity").append(row);
}

async function refreshSimulatorAdminEvents(append = false) {
  const id = activeSimulatorMailbox?.id;
  if (!id) return;
  const q = new URLSearchParams({ limit: "25" });
  if (append && simulatorCursor) q.set("before", simulatorCursor);
  const result = await request(`/admin/provider-simulator/${encodeURIComponent(id)}/events?${q}`);
  if (activeSimulatorMailbox?.id !== id) return;
  if (!append) $("platform-simulator-activity").replaceChildren();
  for (const item of result.events) appendSimulatorEvent(item);
  if (!result.events.length && !append)
    $("platform-simulator-activity").append(node("p", "No synthetic activity yet.", "muted"));
  simulatorCursor = result.nextBefore;
  $("platform-simulator-older").hidden = !simulatorCursor;
}

async function openSimulatorAdmin(account) {
  activeSimulatorMailbox = account;
  $("platform-simulator-mailbox").textContent = account.email_address;
  $("platform-simulator-status").textContent = "Loading simulator settings…";
  $("platform-simulator-save").disabled = true;
  $("platform-simulator-activity").replaceChildren();
  simulatorDialog.showModal();
  try {
    const settings = await request(`/admin/provider-simulator/${encodeURIComponent(account.id)}`);
    if (activeSimulatorMailbox?.id !== account.id) return;
    $("platform-simulator-api").checked = settings.api_enabled;
    $("platform-simulator-smtp").checked = settings.smtp_enabled;
    $("platform-simulator-save").disabled = false;
    $("platform-simulator-status").textContent = "Simulation is opt-in per transport.";
    await refreshSimulatorAdminEvents();
  } catch (error) { $("platform-simulator-status").textContent = error.message; }
}

$("platform-simulator-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const id = activeSimulatorMailbox?.id;
  if (!id) return;
  $("platform-simulator-save").disabled = true;
  try {
    const settings = await request(`/admin/provider-simulator/${encodeURIComponent(id)}`, {
      method: "PATCH", body: JSON.stringify({
        apiEnabled: $("platform-simulator-api").checked,
        smtpEnabled: $("platform-simulator-smtp").checked,
      }),
    });
    if (activeSimulatorMailbox?.id !== id) return;
    simulatorMailboxSettings.set(id, settings);
    renderAccounts(loadedAccounts);
    $("platform-simulator-status").textContent = "Simulation settings saved. Disabled transports deny existing simulator credentials immediately.";
  } catch (error) {
    $("platform-simulator-status").textContent = error.message;
  } finally { $("platform-simulator-save").disabled = false; }
});
$("platform-simulator-older").addEventListener("click", () => {
  void refreshSimulatorAdminEvents(true).catch((error) => {
    $("platform-simulator-status").textContent = error.message;
  });
});

// Security activity tabs keep both tables mounted, but only one visible.
const securityActivityViews = ["ports", "foreign"];
const securityActivityTabs = [...document.querySelectorAll("[data-security-activity-tab]")];
function selectSecurityActivity(view, { focus = false } = {}) {
  const selected = securityActivityViews.includes(view) ? view : "ports";
  for (const button of securityActivityTabs) {
    const active = button.dataset.securityActivityTab === selected;
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
    if (active && focus) button.focus();
  }
  for (const panel of document.querySelectorAll("[data-security-activity-panel]"))
    panel.hidden = panel.dataset.securityActivityPanel !== selected;
}
for (const button of securityActivityTabs) {
  button.addEventListener("click", () => selectSecurityActivity(button.dataset.securityActivityTab));
  button.addEventListener("keydown", (event) => {
    const index = securityActivityViews.indexOf(button.dataset.securityActivityTab);
    let next = index;
    if (event.key === "ArrowRight") next = (index + 1) % securityActivityViews.length;
    else if (event.key === "ArrowLeft") next = (index - 1 + securityActivityViews.length) % securityActivityViews.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = securityActivityViews.length - 1;
    else return;
    event.preventDefault();
    selectSecurityActivity(securityActivityViews[next], { focus: true });
  });
}
selectSecurityActivity("ports");

const securityKnownDialog = $("security-known-dialog");
const securityKnownForm = $("security-known-form");
const securityKnownFeedback = $("security-known-feedback");
const securityKnownOpen = $("security-known-open");
securityKnownOpen?.addEventListener("click", () => {
  securityKnownForm.reset();
  securityKnownFeedback.hidden = true;
  securityKnownFeedback.textContent = "";
  securityKnownDialog.showModal();
  $("security-known-network").focus();
});
$("security-known-close")?.addEventListener("click", () => securityKnownDialog.close());
securityKnownDialog?.addEventListener("click", (event) => {
  if (event.target === securityKnownDialog) securityKnownDialog.close();
});
securityKnownDialog?.addEventListener("close", () => {
  securityKnownForm.reset();
  securityKnownOpen.focus();
});

// Durable SMTP source review. This is monitoring, not a firewall or allowlist.
let securityHistoryOffset = 0;
let securityLoadSerial = 0;
const securityHistoryPageSize = 100;

function populateSecurityTable(target, headings, rows) {
  const table = document.createElement("table");
  table.className = "security-table";
  const head = document.createElement("thead");
  const tr = document.createElement("tr");
  for (const title of headings) {
    const heading = node("th", title);
    heading.scope = "col";
    tr.append(heading);
  }
  head.append(tr);
  table.append(head);
  const body = document.createElement("tbody");
  for (const cells of rows) {
    const row = document.createElement("tr");
    for (const value of cells) {
      const cell = document.createElement("td");
      if (value instanceof Node) cell.append(value);
      else cell.textContent = String(value);
      row.append(cell);
    }
    body.append(row);
  }
  table.append(body);
  target.replaceChildren(table);
}

async function loadConnectionSecurity() {
  const knownTarget = $("security-known-list");
  const historyTarget = $("security-history-list");
  if (!knownTarget || !historyTarget || !csrf) return;
  const requestSerial = ++securityLoadSerial;
  document.dispatchEvent(new Event("port-activity:refresh"));
  try {
    const q = new URLSearchParams({
      days: $("security-history-days").value,
      offset: String(securityHistoryOffset),
    });
    const [known, history] = await Promise.all([
      request("/admin/security/known-ips"),
      request(`/admin/security/foreign-connections?${q}`),
    ]);
    if (requestSerial !== securityLoadSerial) return;
    if (!known.knownIps.length) {
      knownTarget.replaceChildren(node("p", "No known addresses yet. Select Add known IP to recognise a source.", "security-empty-state"));
    } else {
      populateSecurityTable(knownTarget, ["Network", "Description", "Added", "Action"],
        known.knownIps.map((item) => {
          const remove = node("button", "Remove", "secondary-action");
          remove.type = "button";
          remove.addEventListener("click", () => void removeKnownIp(item.network));
          return [node("code", item.network), item.label, formatDate(item.created_at), remove];
        }));
    }
    if (!history.rows.length) {
      historyTarget.replaceChildren(node("p",
        "No foreign SMTP connections in this period.", "security-empty-state"));
    } else {
      populateSecurityTable(historyTarget,
        ["UTC day", "Source IP", "Result", "Connections", "First seen", "Last seen"],
        history.rows.map((item) => [
          item.day, (() => {
            const inspect = node("button", item.source_ip, "security-ip-link");
            inspect.type = "button";
            inspect.title = "Inspect SMTP security events for this address and UTC day";
            inspect.addEventListener("click", () => document.dispatchEvent(
              new CustomEvent("smtp-security:inspect-source", {
                detail: { sourceIp: item.source_ip, day: item.day },
              })
            ));
            return inspect;
          })(), item.outcome.replaceAll("_", " "),
          Number(item.connections).toLocaleString("en-AU"),
          formatDate(item.first_seen), formatDate(item.last_seen),
        ]));
    }
    $("security-history-previous").disabled = securityHistoryOffset === 0;
    $("security-history-next").disabled = !history.hasMore;
    $("security-pagination-controls").hidden = securityHistoryOffset === 0 && !history.hasMore;
    const count = history.rows.length;
    $("security-history-status").textContent =
      `${count} ${count === 1 ? "record" : "records"}${securityHistoryOffset || history.hasMore ? ` · page ${Math.floor(securityHistoryOffset / securityHistoryPageSize) + 1}` : ""}`;
  } catch (error) {
    if (requestSerial !== securityLoadSerial) return;
    historyTarget.replaceChildren(node("p", error.message, "security-empty-state"));
    $("security-history-status").textContent = "Unable to load security records.";
  }
}

async function removeKnownIp(network) {
  if (!window.confirm(`Remove ${network} from known IP addresses? Past connections will remain stored and become visible as foreign.`)) return;
  try {
    await request("/admin/security/known-ips", {
      method: "DELETE", body: JSON.stringify({ network }),
    });
    $("security-known-status").textContent = `Removed ${network}.`;
    $("security-known-status").hidden = false;
    securityHistoryOffset = 0;
    await loadConnectionSecurity();
  } catch (error) {
    $("security-known-status").textContent = error.message;
    $("security-known-status").hidden = false;
  }
}

$("security-known-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("security-known-save");
  button.disabled = true;
  try {
    const added = await request("/admin/security/known-ips", {
      method: "POST", body: JSON.stringify({
        network: $("security-known-network").value,
        label: $("security-known-label").value,
      }),
    });
    $("security-known-status").textContent = `Added ${added.network} to known addresses.`;
    $("security-known-status").hidden = false;
    securityHistoryOffset = 0;
    securityKnownDialog.close();
    await loadConnectionSecurity();
  } catch (error) {
    securityKnownFeedback.textContent = error.message;
    securityKnownFeedback.hidden = false;
  } finally {
    button.disabled = false;
  }
});
$("security-refresh")?.addEventListener("click", () => void loadConnectionSecurity());
$("security-history-days")?.addEventListener("change", () => {
  securityHistoryOffset = 0;
  void loadConnectionSecurity();
});
$("security-history-previous")?.addEventListener("click", () => {
  securityHistoryOffset = Math.max(0, securityHistoryOffset - securityHistoryPageSize);
  void loadConnectionSecurity();
});
$("security-history-next")?.addEventListener("click", () => {
  securityHistoryOffset += securityHistoryPageSize;
  void loadConnectionSecurity();
});
