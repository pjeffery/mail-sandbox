(() => {
  const key = "sandbox_theme";
  const themes = new Set([
    "forest",
    "midnight",
    "parchment",
    "studio",
    "control",
  ]);
  let saved = null;
  try {
    saved = localStorage.getItem(key);
  } catch {
    // Storage may be unavailable; Studio remains the safe default.
  }
  document.documentElement.dataset.theme = themes.has(saved) ? saved : "studio";
})();
