export type ThemeOverride = "light" | "dark" | null

const STORAGE_KEY = "color-scheme"

// In-memory fallback so toggling still flips cleanly when localStorage is blocked/throws.
let memoryOverride: ThemeOverride | undefined

function getMeta(): HTMLMetaElement | null {
  return document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')
}

export function getSystemPreference(): "light" | "dark" {
  if (typeof window === "undefined" || !window.matchMedia) {
    return "light"
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"
}

export function readStoredOverride(): ThemeOverride {
  try {
    const val = window.localStorage.getItem(STORAGE_KEY)
    if (val === "light" || val === "dark") {
      memoryOverride = val
      return val
    }
    memoryOverride = null
    return null
  } catch {
    // Storage access blocked (e.g. private browsing / blocked site data):
    // fall back to in-memory state or the current <meta name="color-scheme"> content.
    if (memoryOverride !== undefined) {
      return memoryOverride
    }
    const metaVal = getMeta()?.content
    if (metaVal === "light" || metaVal === "dark") {
      return metaVal
    }
    return null
  }
}

export function applyColorScheme(override: ThemeOverride): void {
  memoryOverride = override
  const meta = getMeta()
  if (meta) {
    meta.content = override ?? "light dark"
  }
  // Keep legacy .dark class synchronized for any third-party components reading it.
  const effective = override ?? getSystemPreference()
  document.documentElement.classList.toggle("dark", effective === "dark")
}

/**
 * Two-state system-aware color-scheme toggle per modern-web-guidance `dark-mode-toggle`:
 * - Target scheme is the opposite of what is currently rendered.
 * - If target differs from system preference, persist literally ("light" | "dark").
 * - If target matches system preference, remove stored value so the site returns to "light dark".
 */
export function toggleColorScheme(): ThemeOverride {
  const currentStored = readStoredOverride()
  const system = getSystemPreference()
  const rendered = currentStored ?? system
  const target: "light" | "dark" = rendered === "dark" ? "light" : "dark"

  let next: ThemeOverride
  if (target === system) {
    next = null
    try {
      window.localStorage.removeItem(STORAGE_KEY)
    } catch {
      // Theme still applies even when storage is blocked.
    }
  } else {
    next = target
    try {
      window.localStorage.setItem(STORAGE_KEY, target)
    } catch {
      // Theme still applies even when storage is blocked.
    }
  }

  applyColorScheme(next)
  return next
}

/**
 * Syncs color-scheme across tabs (`storage` event) and OS changes (`matchMedia` change)
 * WITHOUT ever removing a stored override when the OS later changes to match it.
 */
export function subscribeColorSchemeSync(): () => void {
  applyColorScheme(readStoredOverride())

  const onStorage = (event: StorageEvent) => {
    if (event.key === STORAGE_KEY) {
      applyColorScheme(readStoredOverride())
    }
  }

  const mql = window.matchMedia?.("(prefers-color-scheme: dark)")
  const onMediaChange = () => {
    // Never delete stored override on OS change; simply re-apply current override/system.
    applyColorScheme(readStoredOverride())
  }

  window.addEventListener("storage", onStorage)
  mql?.addEventListener?.("change", onMediaChange)

  return () => {
    window.removeEventListener("storage", onStorage)
    mql?.removeEventListener?.("change", onMediaChange)
  }
}
