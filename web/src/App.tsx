import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { flushSync } from "react-dom"
import { Activity, Moon, Sun, Wifi, WifiOff } from "lucide-react"

import { cn } from "@/lib/utils"
import { subscribeColorSchemeSync, toggleColorScheme } from "@/lib/theme"
import { ensureCopyCommandHandler } from "@/lib/top-layer"
import { useWebSocket } from "@/hooks/use-websocket"
import { ConnectionsView, type ConnectionsPreset } from "@/components/connections/connections-view"
import { ContainersView } from "@/components/containers/containers-view"
import { DashboardView } from "@/components/dashboard/dashboard-view"

const NAV_ITEMS = [
  {
    id: "dashboard",
    label: "Overview",
    title: "Network Overview",
    description: "Real-time throughput, protocol distribution, and top talkers.",
  },
  {
    id: "connections",
    label: "Connections",
    title: "Active Connections",
    description: "Filterable live flows enriched with passive DNS and container labels.",
  },
  {
    id: "containers",
    label: "Containers",
    title: "Containers",
    description: "Per-container traffic totals and top remote peers.",
  },
] as const

type TabId = (typeof NAV_ITEMS)[number]["id"]

const App = () => {
  const [range, setRange] = useState("24h")
  const [activeTab, setActiveTab] = useState<TabId>("dashboard")
  const [connectionsPreset, setConnectionsPreset] = useState<ConnectionsPreset | null>(null)
  const navTokenRef = useRef(0)
  const headingRef = useRef<HTMLHeadingElement | null>(null)

  const { summary, connected } = useWebSocket()

  useEffect(() => {
    ensureCopyCommandHandler()
    return subscribeColorSchemeSync()
  }, [])

  // Primitive string keys prevent 1 Hz WebSocket updates from triggering
  // unnecessary re-renders in ConnectionsView when dropdown options are unchanged.
  const interfaceKey = summary?.perInterface
    ? Object.keys(summary.perInterface).sort().join("\0")
    : ""

  const interfaces = useMemo(
    () => (interfaceKey ? interfaceKey.split("\0") : []),
    [interfaceKey]
  )

  const containerKey = (() => {
    const entries = new Map<string, string>()
    if (summary?.perContainer) {
      for (const [key, container] of Object.entries(summary.perContainer)) {
        const id = container.id || key
        const label = container.name || (id === "host" ? "Host" : id)
        entries.set(id, label)
      }
    }
    if (!entries.has("host")) {
      entries.set("host", "Host")
    }
    return Array.from(entries.entries())
      .sort(([aId, aName], [bId, bName]) => {
        if (aId === "host") return -1
        if (bId === "host") return 1
        return aName.localeCompare(bName)
      })
      .map(([id, name]) => `${id}\x1f${name}`)
      .join("\0")
  })()

  const containers = useMemo<[string, string][]>(
    () =>
      containerKey
        ? containerKey.split("\0").map((pair) => {
            const sep = pair.indexOf("\x1f")
            return [pair.slice(0, sep), pair.slice(sep + 1)] as [string, string]
          })
        : [["host", "Host"]],
    [containerKey]
  )

  // Wrap SPA tab switches in View Transitions API (with progressive fallback + focus routing).
  const navigateToTab = useCallback(
    (nextTab: TabId, preset: Omit<ConnectionsPreset, "token"> | null = null) => {
      const transitionToken = ++navTokenRef.current
      const nextPreset = preset ? { ...preset, token: transitionToken } : null
      const applyUpdate = () => {
        setConnectionsPreset(nextPreset)
        setActiveTab(nextTab)
      }

      const focusHeading = () => {
        if (transitionToken === navTokenRef.current) {
          headingRef.current?.focus({ preventScroll: true })
        }
      }

      const doc = document as Document & {
        startViewTransition?: (cb: () => void) => { finished: Promise<void> }
      }

      if (typeof doc.startViewTransition !== "function") {
        applyUpdate()
        window.requestAnimationFrame(focusHeading)
        return
      }

      const transition = doc.startViewTransition(() => {
        flushSync(applyUpdate)
      })
      // Swallow AbortError/InvalidStateError rejections when overlapping navigations skip
      // an in-flight transition, and route focus only for the latest navigation token.
      void transition.finished.catch(() => undefined).finally(focusHeading)
    },
    []
  )

  const handleTabSelect = useCallback(
    (tabId: TabId) => {
      if (tabId === activeTab && connectionsPreset === null) return
      navigateToTab(tabId, null)
    },
    [activeTab, connectionsPreset, navigateToTab]
  )

  const handleContainerSelect = useCallback(
    (id: string) => {
      navigateToTab("connections", { container: id, iface: "all", search: "" })
    },
    [navigateToTab]
  )

  const handleInterfaceSelect = useCallback(
    (iface: string) => {
      navigateToTab("connections", { container: "all", iface, search: "" })
    },
    [navigateToTab]
  )

  const handleTalkerSelect = useCallback(
    (addr: string) => {
      navigateToTab("connections", { container: "all", iface: "all", search: addr })
    },
    [navigateToTab]
  )

  const handleRangeChange = useCallback((value: string) => {
    setRange(value)
  }, [])

  const handleThemeToggle = useCallback(() => {
    toggleColorScheme()
  }, [])

  const activeNav = NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0]

  return (
    <div className="min-h-dvh bg-background text-foreground flex flex-col">
      <header className="app-header">
        <div className="mx-auto flex min-h-14 max-w-7xl flex-wrap items-center justify-between gap-x-6 gap-y-2 px-4 py-2 sm:px-6">
          <div className="flex items-center gap-2.5">
            <span
              className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-border bg-card text-[var(--accent-brand)]"
              aria-hidden="true"
            >
              <Activity className="h-4 w-4" />
            </span>
            <span className="text-sm font-semibold tracking-tight text-foreground">
              Home Network Tracker
            </span>
          </div>

          <nav aria-label="Primary" className="order-3 w-full sm:order-2 sm:w-auto">
            <ul className="nav-tabs">
              {NAV_ITEMS.map((item) => {
                const isActive = activeTab === item.id
                return (
                  <li key={item.id} className="nav-tab-item" data-active={isActive ? "true" : "false"}>
                    <button
                      type="button"
                      aria-current={isActive ? "page" : undefined}
                      onClick={() => handleTabSelect(item.id)}
                      className={cn(
                        "pressable min-h-9 rounded-md px-3 py-1.5 text-sm font-medium transition-colors cursor-pointer",
                        isActive
                          ? "text-foreground"
                          : "text-muted-foreground hover:text-foreground hover:bg-accent/60"
                      )}
                    >
                      {item.label}
                    </button>
                  </li>
                )
              })}
            </ul>
          </nav>

          <div className="order-2 flex items-center gap-2 sm:order-3">
            <div
              role="status"
              aria-live="polite"
              className="inline-flex items-center gap-1.5 rounded-full border border-border bg-card px-2.5 py-1 text-xs font-medium"
              style={
                connected
                  ? {
                      color: "var(--status-live)",
                      backgroundColor: "var(--status-live-bg)",
                      borderColor: "transparent",
                    }
                  : undefined
              }
            >
              {connected ? (
                <Wifi className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <WifiOff className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
              )}
              <span>{connected ? "Live" : "Offline"}</span>
            </div>

            <button
              type="button"
              onClick={handleThemeToggle}
              className="theme-toggle pressable inline-flex min-h-8 min-w-8 items-center justify-center rounded-lg border border-border bg-card px-2 py-1.5 text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
            >
              <span className="icon-to-light items-center gap-1.5">
                <Sun className="h-4 w-4" aria-hidden="true" />
                <span className="sr-only">Switch to light theme</span>
              </span>
              <span className="icon-to-dark items-center gap-1.5">
                <Moon className="h-4 w-4" aria-hidden="true" />
                <span className="sr-only">Switch to dark theme</span>
              </span>
            </button>
          </div>
        </div>
      </header>

      <main className="view-stage mx-auto w-full max-w-7xl flex-1 space-y-6 px-4 py-6 sm:px-6">
        <div className="flex flex-col gap-1">
          <h1
            ref={headingRef}
            tabIndex={-1}
            className="text-xl font-semibold tracking-tight text-foreground outline-none"
          >
            {activeNav.title}
          </h1>
          <p className="text-sm text-muted-foreground">{activeNav.description}</p>
        </div>

        {activeTab === "dashboard" ? (
          <DashboardView
            summary={summary}
            range={range}
            onRangeChange={handleRangeChange}
            onSelectContainer={handleContainerSelect}
            onSelectInterface={handleInterfaceSelect}
            onSelectTalker={handleTalkerSelect}
          />
        ) : null}
        {activeTab === "connections" ? (
          <ConnectionsView
            interfaces={interfaces}
            containers={containers}
            preset={connectionsPreset}
          />
        ) : null}
        {activeTab === "containers" ? (
          <ContainersView summary={summary} onSelectContainer={handleContainerSelect} />
        ) : null}
      </main>
    </div>
  )
}

export default App
