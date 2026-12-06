let supportsDisplayTransition: boolean | undefined

/**
 * Probes actual discrete `display` transition support rather than trusting
 * CSS.supports('transition-behavior', 'allow-discrete') alone (Firefox bug 1882408).
 */
export function canTransitionDisplay(): boolean {
  if (supportsDisplayTransition !== undefined) {
    return supportsDisplayTransition
  }
  if (typeof window === "undefined" || !window.CSS?.supports?.("transition-behavior", "allow-discrete") || !document.body) {
    return false
  }
  const probe = document.createElement("div")
  probe.style.cssText = "transition: display 1s allow-discrete !important; display: block;"
  document.body.appendChild(probe)
  void getComputedStyle(probe).display
  probe.style.display = "none"
  supportsDisplayTransition = getComputedStyle(probe).display === "block"
  probe.remove()
  return supportsDisplayTransition
}

export function supportsTopLayerExit(): boolean {
  return Boolean(typeof window !== "undefined" && window.CSS?.supports?.("overlay", "auto") && canTransitionDisplay())
}

/**
 * Closes a top-layer <dialog> cleanly with animated exit fallback when `overlay`
 * or discrete `display` transitions are unsupported (Firefox, Safari).
 */
export async function closeDialogSmoothly(dialog: HTMLDialogElement): Promise<void> {
  if (!dialog.open) return

  if (!supportsTopLayerExit()) {
    if (dialog.hasAttribute("data-closing")) return
    dialog.setAttribute("data-closing", "")
    const animations = dialog.getAnimations({ subtree: true })
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((a) => a.finished)),
        new Promise((resolve) => window.setTimeout(resolve, 600)),
      ])
    }
    if (!dialog.hasAttribute("data-closing")) return
    dialog.removeAttribute("data-closing")
  }

  if (dialog.open) {
    dialog.close()
  }
}

// ============================================================================
// Copy Command Handler (modern-web-guidance `copy-button`)
// ============================================================================
const copyTimers = new WeakMap<HTMLElement, number>()
let lastAnnouncement = ""
let copyHandlerInstalled = false

function legacyCopy(text: string): boolean {
  const previousFocus = document.activeElement as HTMLElement | null
  const field = Object.assign(document.createElement("textarea"), { value: text })
  field.setAttribute("readonly", "")
  field.style.cssText = "position:fixed;inset-block-start:0;opacity:0"
  document.body.append(field)
  field.select()
  try {
    return document.execCommand("copy")
  } finally {
    field.remove()
    previousFocus?.focus?.({ preventScroll: true })
  }
}

function reportCopyResult(button: HTMLElement, ok: boolean): void {
  const tip = button.nextElementSibling as HTMLElement | null
  const existing = copyTimers.get(button)
  if (existing !== undefined) {
    window.clearTimeout(existing)
  }

  button.removeAttribute("data-copied")
  button.removeAttribute("data-failed")

  let message = ok ? "Copied" : "Copy failed"
  // Append non-breaking space when repeating so VoiceOver re-announces the live region.
  if (message === lastAnnouncement) {
    message += "\u00A0"
  }
  lastAnnouncement = message

  if (tip) {
    tip.textContent = ""
  }
  void button.offsetWidth
  button.setAttribute(ok ? "data-copied" : "data-failed", "")
  if (tip) {
    window.requestAnimationFrame(() => {
      tip.textContent = message
    })
  }

  copyTimers.set(
    button,
    window.setTimeout(() => {
      button.removeAttribute("data-copied")
      button.removeAttribute("data-failed")
      if (tip) {
        tip.textContent = ""
      }
    }, 1800)
  )
}

async function runCopy(button: HTMLElement, target: HTMLElement): Promise<void> {
  const text =
    target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement
      ? target.value
      : target.innerText.trim()
  if (!text) return

  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
    } else if (!legacyCopy(text)) {
      throw new Error("Copy failed")
    }
    reportCopyResult(button, true)
  } catch {
    // Fallback for plain HTTP LAN access where navigator.clipboard is unavailable/rejected.
    if (legacyCopy(text)) {
      reportCopyResult(button, true)
    } else {
      reportCopyResult(button, false)
    }
  }
}

/**
 * Registers the document-level Invoker Commands `--copy` listener (with feature-detected
 * click fallback for browsers without CommandEvent so clicks never double-fire).
 */
export function ensureCopyCommandHandler(): void {
  if (copyHandlerInstalled || typeof window === "undefined") {
    return
  }
  copyHandlerInstalled = true

  if ("CommandEvent" in window) {
    document.addEventListener(
      "command",
      (event: Event) => {
        const cmdEvent = event as Event & { command?: string; source?: HTMLElement | null }
        if (cmdEvent.command === "--copy" && cmdEvent.source && event.target instanceof HTMLElement) {
          void runCopy(cmdEvent.source, event.target)
        }
      },
      true
    )
  } else {
    document.addEventListener("click", (event: MouseEvent) => {
      if (event.defaultPrevented) return
      const targetEl = event.target instanceof Element ? event.target : null
      const button = targetEl?.closest<HTMLButtonElement>('button[command="--copy"]')
      if (!button) return
      const targetId = button.getAttribute("commandfor")
      if (!targetId) return
      const target = document.getElementById(targetId)
      if (target) {
        void runCopy(button, target)
      }
    })
  }
}
