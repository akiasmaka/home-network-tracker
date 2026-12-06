import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react"
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  Box,
  ChevronRight,
  Globe,
  Network,
  Server,
} from "lucide-react"
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, XAxis, YAxis } from "recharts"

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart"
import type { HistorySummary, InterfaceContainer } from "@/types/connection"
import { useHistory } from "@/hooks/use-history"
import {
  formatAxisTimestamp,
  formatBytes,
  formatBytesPerSec,
  formatCount,
  formatTooltipTimestamp,
} from "@/lib/format"
import { cn } from "@/lib/utils"

const RANGES = [
  { value: "1h", label: "1h" },
  { value: "6h", label: "6h" },
  { value: "24h", label: "24h" },
  { value: "7d", label: "7d" },
] as const

const PRIMARY_INTERFACE_LIMIT = 8
const INLINE_CONTAINER_LIMIT = 6

const EMPTY_SUMMARY: HistorySummary = {
  totalConnections: 0,
  bytesIn: 0,
  bytesOut: 0,
  packetsIn: 0,
  packetsOut: 0,
  uniqueIps: 0,
  uniqueSrcIps: 0,
  uniqueDstIps: 0,
  perInterface: {},
  perProtocol: {},
  perContainer: {},
  topTalkers: [],
}

const trafficConfig = {
  bytesInPerSec: { label: "Ingress", color: "var(--chart-ingress)" },
  bytesOutPerSec: { label: "Egress", color: "var(--chart-egress)" },
} satisfies ChartConfig

const protocolConfig = {
  value: { label: "Connections", color: "var(--chart-tcp)" },
  tcp: { label: "TCP", color: "var(--chart-tcp)" },
  udp: { label: "UDP", color: "var(--chart-udp)" },
  other: { label: "Other", color: "var(--chart-other)" },
} satisfies ChartConfig

const PROTOCOL_SWATCH: Record<string, string> = {
  tcp: "var(--chart-tcp)",
  udp: "var(--chart-udp)",
  other: "var(--chart-other)",
}

type TooltipEntry = {
  dataKey?: string | number
  color?: string
  payload?: Record<string, unknown>
}

function makeValueFormatter(config: ChartConfig, formatValue: (v: number) => string) {
  return (value: unknown, name: unknown, item: TooltipEntry) => {
    const key = String(item?.dataKey ?? name ?? "")
    const label = String(config[key]?.label ?? name ?? "")
    return (
      <div className="flex flex-1 items-center gap-2 leading-none">
        <span
          className="h-2 w-2 shrink-0 rounded-full"
          style={{ backgroundColor: item?.color }}
          aria-hidden="true"
        />
        <span className="text-muted-foreground">{label}</span>
        <span className="ml-auto font-mono font-medium tabular-nums text-foreground">
          {formatValue(Number(value))}
        </span>
      </div>
    )
  }
}

const trafficRateFormatter = makeValueFormatter(trafficConfig, formatBytesPerSec)

function cleanHostname(host?: string): string {
  return host ? host.trim().replace(/\.$/, "") : ""
}

function formatSharePct(value: number, total: number): string {
  if (total <= 0 || value <= 0) {
    return "0%"
  }
  const pct = (value / total) * 100
  if (pct < 0.1) {
    return "<0.1%"
  }
  if (pct < 10) {
    return `${pct.toFixed(1)}%`
  }
  return `${Math.round(pct)}%`
}

type ContentVisibilityEvent = Event & { skipped?: boolean }

type TrafficHistoryCardProps = {
  range: string
  onRangeChange: (value: string) => void
}

// Isolated from the 1 Hz WebSocket summary prop so the history chart only
// re-renders when range changes or the 30s history poll returns new points.
// Pauses polling when skipped by `content-visibility: auto` (with IntersectionObserver fallback).
const TrafficHistoryCard = memo(({ range, onRangeChange }: TrafficHistoryCardProps) => {
  const panelRef = useRef<HTMLDivElement | null>(null)
  const [isOffscreen, setIsOffscreen] = useState(false)

  useEffect(() => {
    const el = panelRef.current
    if (!el) return

    const supportsContentVisibility = "contentVisibility" in document.documentElement.style
    if (supportsContentVisibility) {
      const handleStateChange = (event: ContentVisibilityEvent) => {
        setIsOffscreen(Boolean(event.skipped))
      }
      el.addEventListener("contentvisibilityautostatechange", handleStateChange)
      return () => el.removeEventListener("contentvisibilityautostatechange", handleStateChange)
    }

    if (typeof IntersectionObserver !== "undefined") {
      const observer = new IntersectionObserver(
        (entries) => {
          const entry = entries[0]
          if (entry) {
            setIsOffscreen(!entry.isIntersecting)
          }
        },
        { rootMargin: "200px" }
      )
      observer.observe(el)
      return () => observer.disconnect()
    }
  }, [])

  const { points, loading } = useHistory(range, isOffscreen)
  const latest = points.length > 0 ? points[points.length - 1] : null

  const tickFormatter = useCallback(
    (value: number) => formatAxisTimestamp(value, range),
    [range]
  )

  const tooltipLabelFormatter = useCallback(
    (_value: unknown, payload: TooltipEntry[]) => {
      const ts = payload?.[0]?.payload?.timestamp
      return ts ? formatTooltipTimestamp(Number(ts), range) : ""
    },
    [range]
  )

  return (
    <div ref={panelRef} className="cv-panel h-full">
      <Card className="h-full">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <CardTitle>Traffic Throughput</CardTitle>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <ArrowDownLeft className="h-3.5 w-3.5" style={{ color: "var(--chart-ingress)" }} aria-hidden="true" />
                <span>Ingress</span>
                <span className="font-mono font-medium tabular-nums text-foreground">
                  {latest ? formatBytesPerSec(latest.bytesInPerSec) : "—"}
                </span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <ArrowUpRight className="h-3.5 w-3.5" style={{ color: "var(--chart-egress)" }} aria-hidden="true" />
                <span>Egress</span>
                <span className="font-mono font-medium tabular-nums text-foreground">
                  {latest ? formatBytesPerSec(latest.bytesOutPerSec) : "—"}
                </span>
              </span>
            </div>
          </div>

          <div
            role="group"
            aria-label="History time range"
            className="inline-flex items-center rounded-lg border border-border bg-secondary p-0.5 self-start sm:self-auto"
          >
            {RANGES.map((item) => {
              const active = range === item.value
              return (
                <button
                  key={item.value}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onRangeChange(item.value)}
                  className={cn(
                    "pressable min-h-7 rounded-md px-2.5 py-1 text-xs font-medium tabular-nums transition-colors cursor-pointer",
                    active
                      ? "bg-card text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground"
                  )}
                >
                  {item.label}
                </button>
              )
            })}
          </div>
        </CardHeader>

        <CardContent className="h-[280px]">
          {points.length > 0 ? (
            <ChartContainer config={trafficConfig} className="aspect-auto h-full w-full">
              <AreaChart data={points} margin={{ top: 12, left: 4, right: 12, bottom: 4 }}>
                <defs>
                  <linearGradient id="ingressFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--chart-ingress)" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="var(--chart-ingress)" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="egressFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--chart-egress)" stopOpacity={0.24} />
                    <stop offset="95%" stopColor="var(--chart-egress)" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} stroke="var(--border-subtle)" strokeDasharray="3 3" />
                <XAxis
                  dataKey="timestamp"
                  type="number"
                  scale="time"
                  domain={["dataMin", "dataMax"]}
                  fontSize={11}
                  height={24}
                  tick={{ fill: "var(--ink-muted)" }}
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={tickFormatter}
                />
                <YAxis
                  fontSize={11}
                  width={74}
                  tick={{ fill: "var(--ink-muted)" }}
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={formatBytesPerSec}
                />
                <ChartTooltip
                  content={
                    <ChartTooltipContent
                      labelFormatter={tooltipLabelFormatter}
                      formatter={trafficRateFormatter}
                    />
                  }
                />
                <Area
                  type="monotone"
                  dataKey="bytesInPerSec"
                  stroke="var(--chart-ingress)"
                  strokeWidth={2}
                  fill="url(#ingressFill)"
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="bytesOutPerSec"
                  stroke="var(--chart-egress)"
                  strokeWidth={2}
                  fill="url(#egressFill)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ChartContainer>
          ) : (
            <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-border text-sm text-muted-foreground">
              {loading ? "Loading throughput history..." : "No throughput samples recorded for this window yet."}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
})
TrafficHistoryCard.displayName = "TrafficHistoryCard"

type InterfaceRow = {
  name: string
  connections: number
  bytesIn: number
  bytesOut: number
  totalBytes: number
  barPct: number
  inSharePct: number
  outSharePct: number
  shareLabel: string
  containers: InterfaceContainer[]
}

type ContainerChipProps = {
  container: InterfaceContainer
  prominent?: boolean
  onSelectContainer?: (id: string) => void
}

const ContainerChip = memo(({ container, prominent = false, onSelectContainer }: ContainerChipProps) => {
  const chipClasses = cn(
    "inline-flex max-w-[16rem] items-center gap-1.5 rounded-full border text-xs transition-colors",
    prominent
      ? "border-border bg-card px-2.5 py-0.5 font-medium text-foreground"
      : "border-border/80 bg-card/80 px-2 py-0.5 font-medium text-foreground/90",
    onSelectContainer &&
      "pressable cursor-pointer hover:border-[var(--accent-brand)] hover:bg-accent/70 hover:text-foreground"
  )

  const content = (
    <>
      <Box
        className="h-3 w-3 shrink-0"
        style={{ color: prominent ? "var(--status-egress)" : "var(--ink-muted)" }}
        aria-hidden="true"
      />
      <span className="cell-truncate">{container.name}</span>
    </>
  )

  if (onSelectContainer) {
    return (
      <button
        type="button"
        onClick={() => onSelectContainer(container.id)}
        className={chipClasses}
        aria-label={`Inspect live connections for container ${container.name}`}
      >
        {content}
      </button>
    )
  }

  return <span className={chipClasses}>{content}</span>
})
ContainerChip.displayName = "ContainerChip"

type InterfaceBreakdownItemProps = {
  entry: InterfaceRow
  onSelectContainer?: (id: string) => void
  onSelectInterface?: (iface: string) => void
}

const InterfaceBreakdownItem = memo(
  ({ entry, onSelectContainer, onSelectInterface }: InterfaceBreakdownItemProps) => {
    const singleContainer = entry.containers.length === 1 ? entry.containers[0] : null
    const multiContainers = entry.containers.length > 1
    const visibleContainers = multiContainers
      ? entry.containers.slice(0, INLINE_CONTAINER_LIMIT)
      : []
    const hiddenContainers = multiContainers
      ? entry.containers.slice(INLINE_CONTAINER_LIMIT)
      : []

    return (
      <article className="iface-card space-y-2.5 rounded-lg border border-border/70 bg-secondary/35 p-3.5 transition-colors hover:border-border">
        <div className="iface-card-head">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
            {onSelectInterface ? (
              <button
                type="button"
                onClick={() => onSelectInterface(entry.name)}
                className="pressable inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2 py-0.5 font-mono text-xs font-semibold text-foreground transition-colors hover:border-[var(--accent-brand)] hover:bg-accent/70 cursor-pointer"
                aria-label={`Inspect live connections on interface ${entry.name}`}
              >
                <Network className="h-3.5 w-3.5 shrink-0 text-[var(--accent-brand)]" aria-hidden="true" />
                <span>{entry.name}</span>
              </button>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2 py-0.5 font-mono text-xs font-semibold text-foreground">
                <Network className="h-3.5 w-3.5 shrink-0 text-[var(--accent-brand)]" aria-hidden="true" />
                <span>{entry.name}</span>
              </span>
            )}

            {singleContainer ? (
              <ContainerChip
                container={singleContainer}
                prominent
                onSelectContainer={onSelectContainer}
              />
            ) : multiContainers ? (
              <span
                className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium tabular-nums"
                style={{
                  color: "var(--status-egress)",
                  backgroundColor: "var(--status-egress-bg)",
                }}
              >
                <Box className="h-3 w-3 shrink-0" aria-hidden="true" />
                {entry.containers.length} containers
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 rounded-full border border-border/70 bg-secondary px-2 py-0.5 text-xs font-medium text-muted-foreground">
                <Server className="h-3 w-3 shrink-0" aria-hidden="true" />
                Host
              </span>
            )}

            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {formatCount(entry.connections)} {entry.connections === 1 ? "flow" : "flows"}
            </span>
          </div>

          <div className="iface-card-metrics">
            <div className="flex items-center gap-2">
              <span className="font-mono text-sm font-semibold tabular-nums text-foreground">
                {formatBytes(entry.totalBytes)}
              </span>
              <span className="rounded-full border border-border/70 bg-card px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums text-muted-foreground">
                {entry.shareLabel}
              </span>
            </div>
            <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums text-muted-foreground">
              <span className="inline-flex items-center gap-0.5">
                <ArrowDownLeft className="h-3 w-3 shrink-0" style={{ color: "var(--status-ingress)" }} aria-hidden="true" />
                {formatBytes(entry.bytesIn)}
              </span>
              <span className="inline-flex items-center gap-0.5">
                <ArrowUpRight className="h-3 w-3 shrink-0" style={{ color: "var(--status-egress)" }} aria-hidden="true" />
                {formatBytes(entry.bytesOut)}
              </span>
            </div>
          </div>
        </div>

        <div
          className="iface-bar-track"
          role="img"
          aria-label={`${entry.name}: ${formatBytes(entry.bytesIn)} ingress, ${formatBytes(entry.bytesOut)} egress (${entry.shareLabel} of interface traffic)`}
        >
          {entry.barPct > 0 ? (
            <div className="iface-bar-fill" style={{ width: `${entry.barPct}%` }}>
              {entry.bytesIn > 0 ? (
                <div
                  className="iface-bar-in h-full"
                  style={{
                    width: `${entry.inSharePct}%`,
                    minWidth: "2px",
                    backgroundColor: "var(--chart-ingress)",
                  }}
                />
              ) : null}
              {entry.bytesOut > 0 ? (
                <div
                  className="iface-bar-out h-full"
                  style={{
                    width: `${entry.outSharePct}%`,
                    minWidth: "2px",
                    backgroundColor: "var(--chart-egress)",
                  }}
                />
              ) : null}
            </div>
          ) : null}
        </div>

        {multiContainers ? (
          <div className="space-y-1.5 pt-0.5">
            <ul
              aria-label={`Containers attached to ${entry.name}`}
              className="flex flex-wrap items-center gap-1.5"
            >
              {visibleContainers.map((ctr) => (
                <li key={ctr.id} className="max-w-full">
                  <ContainerChip container={ctr} onSelectContainer={onSelectContainer} />
                </li>
              ))}
            </ul>

            {hiddenContainers.length > 0 ? (
              <details className="iface-disclosure">
                <summary>
                  <span className="disclosure-label-closed">
                    Show {hiddenContainers.length} more{" "}
                    {hiddenContainers.length === 1 ? "container" : "containers"}
                  </span>
                  <span className="disclosure-label-open">
                    Hide {hiddenContainers.length} extra{" "}
                    {hiddenContainers.length === 1 ? "container" : "containers"}
                  </span>
                </summary>
                <ul
                  aria-label={`Additional containers attached to ${entry.name}`}
                  className="flex flex-wrap items-center gap-1.5 pt-1.5"
                >
                  {hiddenContainers.map((ctr) => (
                    <li key={ctr.id} className="max-w-full">
                      <ContainerChip container={ctr} onSelectContainer={onSelectContainer} />
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
          </div>
        ) : null}
      </article>
    )
  }
)
InterfaceBreakdownItem.displayName = "InterfaceBreakdownItem"

type DashboardViewProps = {
  summary: HistorySummary | null
  range: string
  onRangeChange: (value: string) => void
  onSelectContainer?: (id: string) => void
  onSelectInterface?: (iface: string) => void
  onSelectTalker?: (addr: string) => void
}

export const DashboardView = memo(
  ({
    summary,
    range,
    onRangeChange,
    onSelectContainer,
    onSelectInterface,
    onSelectTalker,
  }: DashboardViewProps) => {
    const summaryData = summary ?? EMPTY_SUMMARY
    const talkersListRef = useRef<HTMLOListElement | null>(null)

    const talkers = useMemo(() => {
      const items = (summaryData.topTalkers ?? []).slice(0, 8)
      const maxBytes = items.reduce((max, item) => Math.max(max, item.bytes), 0)
      const totalBytes = items.reduce((sum, item) => sum + item.bytes, 0)
      return items.map((entry) => ({
        addr: entry.addr,
        host: cleanHostname(entry.host),
        bytes: entry.bytes,
        barPct: maxBytes > 0 ? Math.max((entry.bytes / maxBytes) * 100, 3) : 0,
        sharePct: totalBytes > 0 ? Math.round((entry.bytes / totalBytes) * 100) : 0,
      }))
    }, [summaryData.topTalkers])

    // Primitive key so 1 Hz byte updates do not re-bind ResizeObserver unless DNS names change.
    const talkerHostsKey = talkers.map((entry) => `${entry.addr}:${entry.host}`).join("\0")

    // Baseline fallback for scroll-driven truncation detection + container style queries.
    useEffect(() => {
      const list = talkersListRef.current
      if (!list) return

      const updateTruncation = () => {
        const nodes = list.querySelectorAll<HTMLElement>(".truncate-reveal")
        for (const node of nodes) {
          node.classList.toggle("is-truncated", node.scrollWidth > node.clientWidth)
        }
      }

      updateTruncation()

      if (typeof ResizeObserver === "undefined") {
        return
      }
      const observer = new ResizeObserver(updateTruncation)
      observer.observe(list)
      for (const node of list.querySelectorAll<HTMLElement>(".truncate-reveal")) {
        observer.observe(node)
      }
      return () => observer.disconnect()
    }, [talkerHostsKey])

    const containerTalkers = useMemo(() => {
      const items = Object.entries(summaryData.perContainer ?? {})
        .map(([key, entry]) => {
          const id = entry.id || key
          return {
            id,
            name: entry.name || (id === "host" ? "Host" : id),
            bytes: entry.bytesIn + entry.bytesOut,
            connections: entry.connections,
          }
        })
        .sort((a, b) => b.bytes - a.bytes)
        .slice(0, 8)

      const maxBytes = items.reduce((max, item) => Math.max(max, item.bytes), 0)
      const totalBytes = items.reduce((sum, item) => sum + item.bytes, 0)
      return items.map((entry) => ({
        ...entry,
        barPct: maxBytes > 0 ? Math.max((entry.bytes / maxBytes) * 100, 3) : 0,
        sharePct: totalBytes > 0 ? Math.round((entry.bytes / totalBytes) * 100) : 0,
      }))
    }, [summaryData.perContainer])

    const protocolData = useMemo(() => {
      const entries = Object.entries(summaryData.perProtocol ?? {})
        .filter(([, value]) => value > 0)
        .sort(([, a], [, b]) => b - a)
      const total = entries.reduce((sum, [, value]) => sum + value, 0)
      return entries.map(([name, value]) => ({
        name,
        label: name.toUpperCase(),
        value,
        pct: total > 0 ? Math.round((value / total) * 100) : 0,
        color: PROTOCOL_SWATCH[name.toLowerCase()] ?? "var(--chart-other)",
      }))
    }, [summaryData.perProtocol])

    const protocolTotal = useMemo(
      () => protocolData.reduce((sum, entry) => sum + entry.value, 0),
      [protocolData]
    )

    const interfaceData = useMemo<InterfaceRow[]>(() => {
      const raw = Object.entries(summaryData.perInterface ?? {})
        .map(([name, ifaceSummary]) => ({
          name,
          connections: ifaceSummary.connections,
          bytesIn: ifaceSummary.bytesIn,
          bytesOut: ifaceSummary.bytesOut,
          totalBytes: ifaceSummary.bytesIn + ifaceSummary.bytesOut,
          containers: ifaceSummary.containers ?? [],
        }))
        .sort((a, b) => {
          if (b.totalBytes !== a.totalBytes) return b.totalBytes - a.totalBytes
          if (b.connections !== a.connections) return b.connections - a.connections
          return a.name.localeCompare(b.name)
        })

      const maxBytes = raw.reduce((max, item) => Math.max(max, item.totalBytes), 0)
      const grandTotal = raw.reduce((sum, item) => sum + item.totalBytes, 0)

      return raw.map((item) => {
        const inSharePct = item.totalBytes > 0 ? (item.bytesIn / item.totalBytes) * 100 : 0
        const outSharePct = item.totalBytes > 0 ? (item.bytesOut / item.totalBytes) * 100 : 0
        return {
          ...item,
          barPct: item.totalBytes > 0 && maxBytes > 0 ? Math.max((item.totalBytes / maxBytes) * 100, 3) : 0,
          inSharePct,
          outSharePct,
          shareLabel: formatSharePct(item.totalBytes, grandTotal),
        }
      })
    }, [summaryData.perInterface])

    const primaryInterfaces = interfaceData.slice(0, PRIMARY_INTERFACE_LIMIT)
    const extraInterfaces = interfaceData.slice(PRIMARY_INTERFACE_LIMIT)

    const uniqueIPCount = summaryData.uniqueIps ?? summaryData.uniqueSrcIps + summaryData.uniqueDstIps
    const tcpCount = summaryData.perProtocol?.tcp ?? summaryData.perProtocol?.TCP ?? 0
    const udpCount = summaryData.perProtocol?.udp ?? summaryData.perProtocol?.UDP ?? 0

    return (
      <div className="flex flex-col gap-5">
        {/* KPI Metric Strip */}
        <section aria-label="Key metrics" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Card className="metric-card">
            <CardHeader className="flex flex-row items-center justify-between gap-2 pb-2">
              <CardTitle className="text-xs font-medium text-muted-foreground">
                Active Flows
              </CardTitle>
              <Activity className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
            </CardHeader>
            <CardContent className="space-y-1">
              <div className="text-2xl font-semibold tracking-tight tabular-nums text-foreground">
                {formatCount(summaryData.totalConnections)}
              </div>
              <p className="text-xs tabular-nums text-muted-foreground">
                TCP {formatCount(tcpCount)} · UDP {formatCount(udpCount)}
              </p>
            </CardContent>
          </Card>

          <Card className="metric-card">
            <CardHeader className="flex flex-row items-center justify-between gap-2 pb-2">
              <CardTitle className="text-xs font-medium text-muted-foreground">
                Ingress
              </CardTitle>
              <ArrowDownLeft className="h-4 w-4" style={{ color: "var(--status-ingress)" }} aria-hidden="true" />
            </CardHeader>
            <CardContent className="space-y-1">
              <div className="text-2xl font-semibold tracking-tight tabular-nums text-foreground">
                {formatBytes(summaryData.bytesIn)}
              </div>
              <p className="text-xs tabular-nums text-muted-foreground">
                {formatCount(summaryData.packetsIn)} packets received
              </p>
            </CardContent>
          </Card>

          <Card className="metric-card">
            <CardHeader className="flex flex-row items-center justify-between gap-2 pb-2">
              <CardTitle className="text-xs font-medium text-muted-foreground">
                Egress
              </CardTitle>
              <ArrowUpRight className="h-4 w-4" style={{ color: "var(--status-egress)" }} aria-hidden="true" />
            </CardHeader>
            <CardContent className="space-y-1">
              <div className="text-2xl font-semibold tracking-tight tabular-nums text-foreground">
                {formatBytes(summaryData.bytesOut)}
              </div>
              <p className="text-xs tabular-nums text-muted-foreground">
                {formatCount(summaryData.packetsOut)} packets sent
              </p>
            </CardContent>
          </Card>

          <Card className="metric-card">
            <CardHeader className="flex flex-row items-center justify-between gap-2 pb-2">
              <CardTitle className="text-xs font-medium text-muted-foreground">
                Unique Endpoints
              </CardTitle>
              <Globe className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
            </CardHeader>
            <CardContent className="space-y-1">
              <div className="text-2xl font-semibold tracking-tight tabular-nums text-foreground">
                {formatCount(uniqueIPCount)}
              </div>
              <p className="text-xs tabular-nums text-muted-foreground">
                {formatCount(summaryData.uniqueSrcIps)} src · {formatCount(summaryData.uniqueDstIps)} dst
              </p>
            </CardContent>
          </Card>
        </section>

        {/* Primary Throughput + Protocol Split */}
        <section className="grid gap-4 lg:grid-cols-[2fr_1fr]">
          <TrafficHistoryCard range={range} onRangeChange={onRangeChange} />

          <div className="cv-panel h-full">
            <Card className="flex h-full flex-col">
              <CardHeader>
                <CardTitle>Protocol Split</CardTitle>
                <CardDescription>Share of active tracked connections by L4 protocol</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-1 flex-col justify-between gap-4">
                {protocolData.length > 0 ? (
                  <>
                    <div className="relative h-[180px] w-full">
                      <ChartContainer config={protocolConfig} className="aspect-auto h-full w-full">
                        <PieChart>
                          <Pie
                            data={protocolData}
                            dataKey="value"
                            nameKey="label"
                            innerRadius={54}
                            outerRadius={80}
                            paddingAngle={2}
                            cornerRadius={4}
                            stroke="none"
                            isAnimationActive={false}
                          >
                            {protocolData.map((entry) => (
                              <Cell key={entry.name} fill={entry.color} />
                            ))}
                          </Pie>
                          <ChartTooltip content={<ChartTooltipContent />} />
                        </PieChart>
                      </ChartContainer>
                      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                        <span className="text-xl font-semibold tabular-nums text-foreground">
                          {formatCount(protocolTotal)}
                        </span>
                        <span className="text-[11px] text-muted-foreground">flows</span>
                      </div>
                    </div>

                    <ul className="space-y-2 border-t border-border pt-3">
                      {protocolData.map((entry) => (
                        <li key={entry.name} className="flex items-center justify-between gap-2 text-xs">
                          <span className="inline-flex items-center gap-2 font-medium text-foreground">
                            <span
                              className="h-2.5 w-2.5 shrink-0 rounded-xs"
                              style={{ backgroundColor: entry.color }}
                              aria-hidden="true"
                            />
                            <span className="font-mono">{entry.label}</span>
                          </span>
                          <span className="font-mono tabular-nums text-muted-foreground">
                            {formatCount(entry.value)} ({entry.pct}%)
                          </span>
                        </li>
                      ))}
                    </ul>
                  </>
                ) : (
                  <div className="flex h-[240px] items-center justify-center rounded-lg border border-dashed border-border text-sm text-muted-foreground">
                    Waiting for protocol data...
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </section>

        {/* Ranked Talkers */}
        <section className="grid gap-4 lg:grid-cols-2">
          <div className="cv-panel">
            <Card className="h-full">
              <CardHeader>
                <CardTitle>Top Remote Talkers</CardTitle>
                <CardDescription>
                  Highest-volume remote peers with resolved DNS names and transferred bytes
                </CardDescription>
              </CardHeader>
              <CardContent>
                {talkers.length > 0 ? (
                  <ol ref={talkersListRef} className="space-y-2">
                    {talkers.map((entry, idx) => {
                      const rowContent = (
                        <>
                          <div
                            className="pointer-events-none absolute inset-y-0 start-0 rounded-lg"
                            style={{
                              width: `${entry.barPct}%`,
                              backgroundColor: "var(--status-ingress-bg)",
                            }}
                            aria-hidden="true"
                          />
                          <div className="relative flex min-w-0 flex-1 items-center gap-2.5">
                            <span className="w-5 shrink-0 font-mono text-xs tabular-nums text-muted-foreground">
                              {idx + 1}
                            </span>
                            <div className="min-w-0 flex-1">
                              {entry.host ? (
                                <>
                                  <span className="truncate-reveal text-xs sm:text-sm font-medium text-foreground">
                                    <span>{entry.host}</span>
                                  </span>
                                  <span className="cell-truncate font-mono text-[11px] tabular-nums text-muted-foreground">
                                    {entry.addr}
                                  </span>
                                </>
                              ) : (
                                <span className="cell-truncate font-mono text-xs sm:text-sm font-medium tabular-nums text-foreground">
                                  {entry.addr}
                                </span>
                              )}
                            </div>
                          </div>
                          <div className="relative flex shrink-0 items-center gap-2">
                            <span className="font-mono text-xs font-medium tabular-nums text-foreground">
                              {formatBytes(entry.bytes)}
                            </span>
                            {onSelectTalker ? (
                              <ChevronRight
                                className="h-3.5 w-3.5 text-muted-foreground transition-transform group-hover:translate-x-0.5"
                                aria-hidden="true"
                              />
                            ) : null}
                          </div>
                        </>
                      )

                      return (
                        <li key={entry.addr}>
                          {onSelectTalker ? (
                            <button
                              type="button"
                              onClick={() => onSelectTalker(entry.addr)}
                              aria-label={
                                entry.host
                                  ? `Inspect connections for ${entry.host} (${entry.addr})`
                                  : `Inspect connections for ${entry.addr}`
                              }
                              className="talker-row pressable group relative flex min-h-11 w-full items-center justify-between gap-3 overflow-hidden rounded-lg border border-border/70 bg-secondary/40 px-3 py-2 text-start text-sm transition-colors hover:border-border hover:bg-accent/60 cursor-pointer"
                            >
                              {rowContent}
                            </button>
                          ) : (
                            <div className="talker-row relative flex min-h-11 items-center justify-between gap-3 overflow-hidden rounded-lg border border-border/70 bg-secondary/40 px-3 py-2 text-sm">
                              {rowContent}
                            </div>
                          )}
                        </li>
                      )
                    })}
                  </ol>
                ) : (
                  <div className="flex h-[200px] items-center justify-center rounded-lg border border-dashed border-border text-sm text-muted-foreground">
                    No remote peer traffic recorded yet.
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          <div className="cv-panel">
            <Card className="h-full">
              <CardHeader>
                <CardTitle>Top Containers</CardTitle>
                <CardDescription>Select a container to inspect its live connections</CardDescription>
              </CardHeader>
              <CardContent>
                {containerTalkers.length > 0 ? (
                  <ol className="space-y-2">
                    {containerTalkers.map((entry, idx) => (
                      <li key={entry.id}>
                        <button
                          type="button"
                          onClick={() => onSelectContainer?.(entry.id)}
                          disabled={!onSelectContainer}
                          className="pressable group relative flex min-h-11 w-full items-center justify-between gap-3 overflow-hidden rounded-lg border border-border/70 bg-secondary/40 px-3 py-2 text-start text-sm transition-colors hover:border-border hover:bg-accent/60 cursor-pointer disabled:cursor-default"
                        >
                          <div
                            className="pointer-events-none absolute inset-y-0 start-0 rounded-lg"
                            style={{
                              width: `${entry.barPct}%`,
                              backgroundColor: "var(--status-egress-bg)",
                            }}
                            aria-hidden="true"
                          />
                          <div className="relative flex min-w-0 items-center gap-2.5">
                            <span className="w-5 shrink-0 font-mono text-xs tabular-nums text-muted-foreground">
                              {idx + 1}
                            </span>
                            <span className="cell-truncate font-medium text-foreground">
                              {entry.name}
                            </span>
                          </div>
                          <div className="relative flex shrink-0 items-center gap-2">
                            <span className="font-mono text-xs font-medium tabular-nums text-foreground">
                              {formatBytes(entry.bytes)}
                            </span>
                            {onSelectContainer ? (
                              <ChevronRight
                                className="h-3.5 w-3.5 text-muted-foreground transition-transform group-hover:translate-x-0.5"
                                aria-hidden="true"
                              />
                            ) : null}
                          </div>
                        </button>
                      </li>
                    ))}
                  </ol>
                ) : (
                  <div className="flex h-[200px] items-center justify-center rounded-lg border border-dashed border-border text-sm text-muted-foreground">
                    No container traffic recorded yet.
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </section>

        {/* Per-interface Breakdown */}
        <section className="cv-panel">
          <Card>
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle>Per-Interface Breakdown</CardTitle>
                <CardDescription>
                  Active network interfaces ranked by volume with attached containers
                </CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-muted-foreground">
                <span className="inline-flex items-center gap-1.5">
                  <span
                    className="h-2.5 w-2.5 rounded-xs"
                    style={{ backgroundColor: "var(--chart-ingress)" }}
                    aria-hidden="true"
                  />
                  Ingress
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span
                    className="h-2.5 w-2.5 rounded-xs"
                    style={{ backgroundColor: "var(--chart-egress)" }}
                    aria-hidden="true"
                  />
                  Egress
                </span>
                {interfaceData.length > 0 ? (
                  <span className="inline-flex items-center rounded-full border border-border bg-secondary px-2 py-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                    {interfaceData.length}{" "}
                    {interfaceData.length === 1 ? "interface" : "interfaces"}
                  </span>
                ) : null}
              </div>
            </CardHeader>
            <CardContent>
              {interfaceData.length > 0 ? (
                <>
                  <ol className="space-y-2.5">
                    {primaryInterfaces.map((entry) => (
                      <li key={entry.name}>
                        <InterfaceBreakdownItem
                          entry={entry}
                          onSelectContainer={onSelectContainer}
                          onSelectInterface={onSelectInterface}
                        />
                      </li>
                    ))}
                  </ol>

                  {extraInterfaces.length > 0 ? (
                    <details className="iface-disclosure mt-3 border-t border-border/60 pt-2.5">
                      <summary>
                        <span className="disclosure-label-closed">
                          Show {extraInterfaces.length} more{" "}
                          {extraInterfaces.length === 1 ? "interface" : "interfaces"}
                        </span>
                        <span className="disclosure-label-open">
                          Hide {extraInterfaces.length} extra{" "}
                          {extraInterfaces.length === 1 ? "interface" : "interfaces"}
                        </span>
                      </summary>
                      <ol className="space-y-2.5 pt-2.5">
                        {extraInterfaces.map((entry) => (
                          <li key={entry.name}>
                            <InterfaceBreakdownItem
                              entry={entry}
                              onSelectContainer={onSelectContainer}
                              onSelectInterface={onSelectInterface}
                            />
                          </li>
                        ))}
                      </ol>
                    </details>
                  ) : null}
                </>
              ) : (
                <div className="flex h-[200px] items-center justify-center rounded-lg border border-dashed border-border text-sm text-muted-foreground">
                  No active interface counters recorded yet.
                </div>
              )}
            </CardContent>
          </Card>
        </section>
      </div>
    )
  }
)
DashboardView.displayName = "DashboardView"
