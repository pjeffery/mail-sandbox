/**
 * Browser-only presentation preference. Theme names select CSS variables on <html>.
 * Only this non-secret choice goes into localStorage; account credentials do not.
 */
import { useState } from "react";

const themes = [
  { id: "forest", label: "Forest" },
  { id: "midnight", label: "Midnight" },
  { id: "parchment", label: "Parchment" },
  { id: "studio", label: "Studio" },
  { id: "control", label: "Control" },
] as const;
type Theme = (typeof themes)[number]["id"];
const storageKey = "sandbox_theme";

/** Validate saved data and fall back to Studio if storage is unavailable or the value is unknown. */
export function restoreTheme(): Theme {
  let saved: string | null = null;
  try {
    saved = localStorage.getItem(storageKey);
  } catch {
    /* Storage may be disabled. */
  }
  const theme = themes.find((t) => t.id === saved)?.id ?? "studio";
  document.documentElement.dataset.theme = theme;
  return theme;
}

/** ShortLink-style floating segmented theme picker. */
export function ThemePicker() {
  const [theme, setTheme] = useState(restoreTheme);

  function select(next: Theme) {
    document.documentElement.dataset.theme = next;
    setTheme(next);
    try {
      localStorage.setItem(storageKey, next);
    } catch {
      /* Keep switching usable when persistent storage is unavailable. */
    }
  }

  return (
    <aside className="ui-picker" aria-label="Theme selector">
      <span className="ui-picker-label">Theme</span>
      <div className="ui-picker-options" role="group" aria-label="Choose theme">
        {themes.map((item) => (
          <button
            key={item.id}
            type="button"
            className={theme === item.id ? "selected" : undefined}
            aria-pressed={theme === item.id}
            onClick={() => select(item.id)}
          >
            {item.label}
          </button>
        ))}
      </div>
    </aside>
  );
}
