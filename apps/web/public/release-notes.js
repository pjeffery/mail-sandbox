const validThemes = new Set([
  "forest",
  "midnight",
  "parchment",
  "studio",
  "control",
]);
const themeButtons = [...document.querySelectorAll("[data-theme-option]")];

function selectTheme(next) {
  if (!validThemes.has(next)) return;
  document.documentElement.dataset.theme = next;
  for (const button of themeButtons) {
    const selected = button.dataset.themeOption === next;
    button.classList.toggle("selected", selected);
    button.setAttribute("aria-pressed", String(selected));
  }
  try {
    localStorage.setItem("sandbox_theme", next);
  } catch {}
}

const currentTheme = validThemes.has(document.documentElement.dataset.theme)
  ? document.documentElement.dataset.theme
  : "forest";
selectTheme(currentTheme);
for (const button of themeButtons) {
  button.addEventListener("click", () =>
    selectTheme(button.dataset.themeOption),
  );
}

const releaseDate = (value) =>
  new Date(`${value}T00:00:00Z`).toLocaleDateString("en-AU", {
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });

function element(tag, text, className) {
  const value = document.createElement(tag);
  if (text !== undefined) value.textContent = text;
  if (className) value.className = className;
  return value;
}

function renderRelease(product, release) {
  document.getElementById("release-product").textContent = `${product} ${release.version}`;
  const date = document.getElementById("release-date");
  date.dateTime = release.date;
  date.textContent = releaseDate(release.date);
  document.getElementById("release-summary").textContent = release.summary;

  const changes = document.getElementById("release-changes");
  changes.replaceChildren(...release.changes.map((change) => element("li", change)));

  const deployment = document.getElementById("release-deployment");
  const notes = document.getElementById("release-deployment-notes");
  const deploymentNotes = Array.isArray(release.deploymentNotes) ? release.deploymentNotes : [];
  notes.replaceChildren(...deploymentNotes.map((note) => element("p", note)));
  deployment.hidden = deploymentNotes.length === 0;

  const technical = document.getElementById("release-technical");
  const details = document.getElementById("release-technical-changes");
  const deploymentChanges = Array.isArray(release.deploymentChanges) ? release.deploymentChanges : [];
  details.replaceChildren(...deploymentChanges.map((change) => element("li", change)));
  technical.hidden = deploymentChanges.length === 0;
  technical.open = false;
}

async function loadReleaseNotes() {
  const loading = document.getElementById("release-loading");
  const error = document.getElementById("release-error");
  const content = document.getElementById("release-content");
  const selector = document.getElementById("release-version");
  try {
    const [response, info] = await Promise.all([
      fetch("/release-notes.json"),
      fetch("/api/v1/info").then((result) => result.ok ? result.json() : null).catch(() => null),
    ]);
    if (!response.ok) throw new Error("Release notes are unavailable.");
    const data = await response.json();
    const releases = Array.isArray(data.releases) ? data.releases : [];
    if (!releases.length) throw new Error("No releases are available.");
    const byVersion = new Map(releases.map((release) => [release.version, release]));
    const current = byVersion.has(info?.version) ? info.version : releases[0].version;
    const product = data.product || "Mail Sandbox";
    selector.replaceChildren(...releases.map((release) => {
      const option = element("option", release.version);
      option.value = release.version;
      return option;
    }));
    selector.value = current;
    selector.addEventListener("change", () => {
      const selected = byVersion.get(selector.value);
      if (selected) renderRelease(product, selected);
    });
    renderRelease(product, byVersion.get(current));
    loading.hidden = true;
    content.hidden = false;
    selector.disabled = false;
  } catch (failure) {
    loading.hidden = true;
    error.textContent = failure instanceof Error ? failure.message : String(failure);
    error.hidden = false;
  }
}

void loadReleaseNotes();
