export type ThemeChoice = 'system' | 'light' | 'dark';

const STORAGE_KEY = 'fk-theme';

export function readInitialTheme(): ThemeChoice {
  if (typeof window === 'undefined') return 'system';
  const params = new URLSearchParams(window.location.search);
  const urlTheme = params.get('theme');
  if (urlTheme === 'light' || urlTheme === 'dark') return urlTheme;
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore restricted storage contexts
  }
  return 'system';
}

export function syncThemeChoice(choice: ThemeChoice, persist = false): void {
  if (typeof document === 'undefined') return;
  if (choice === 'system') {
    delete document.documentElement.dataset.theme;
  } else {
    document.documentElement.dataset.theme = choice;
  }

  if (persist && typeof window !== 'undefined') {
    try {
      if (choice === 'system') {
        window.localStorage.removeItem(STORAGE_KEY);
      } else {
        window.localStorage.setItem(STORAGE_KEY, choice);
      }
    } catch {
      // ignore restricted storage contexts
    }
  }

  const btn = document.getElementById('btn-theme-toggle');
  if (btn) {
    btn.textContent = `Theme: ${choice}`;
    btn.setAttribute('aria-label', `Color theme: ${choice}. Activate to switch theme.`);
  }
}
