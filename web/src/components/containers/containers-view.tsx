import { memo, useId, useMemo, useState } from "react"
import { ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, Box } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import type { HistorySummary } from "@/types/connection"
import { formatBytes, formatCount } from "@/lib/format"
import { cn } from "@/lib/utils"

type ContainersViewProps = {
  summary: HistorySummary | null
  onSelectContainer: (id: string) => void
}

type SortColumn = "name" | "connections" | "bytesIn" | "bytesOut"
type SortDirection = "ascending" | "descending"

const textCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" })

export const ContainersView = memo(({ summary, onSelectContainer }: ContainersViewProps) => {
  const captionId = useId()
  const [sortCol, setSortCol] = useState<SortColumn>("bytesIn")
  const [sortDir, setSortDir] = useState<SortDirection>("descending")
  const [sortAnnouncement, setSortAnnouncement] = useState("")

  const rows = useMemo(() => {
    if (!summary?.perContainer) {
      return []
    }

    const mapped = Object.entries(summary.perContainer).map(([key, entry]) => {
      const id = entry.id || key
      const name = entry.name || (id === "host" ? "Host" : id)
      const image = entry.image || "—"
      const pid = entry.pid ? entry.pid : null
      const topDestinations =
        (entry.topDestinations || [])
          .map((talker) => {
            const host = talker.host?.trim().replace(/\.$/, "")
            return host ? `${host} (${talker.addr})` : talker.addr
          })
          .join(", ") || "—"

      return {
        id,
        name,
        image,
        pid,
        connections: entry.connections,
        bytesIn: entry.bytesIn,
        bytesOut: entry.bytesOut,
        totalBytes: entry.bytesIn + entry.bytesOut,
        topDestinations,
      }
    })

    const maxBytes = mapped.reduce((max, item) => Math.max(max, item.totalBytes), 0)
    const factor = sortDir === "ascending" ? 1 : -1

    return mapped
      .map((item) => ({
        ...item,
        barPct: maxBytes > 0 ? Math.max((item.totalBytes / maxBytes) * 100, 2) : 0,
      }))
      .sort((a, b) => {
        if (sortCol === "name") {
          return factor * textCollator.compare(a.name, b.name)
        }
        return factor * (a[sortCol] - b[sortCol])
      })
  }, [summary, sortCol, sortDir])

  const handleSort = (column: SortColumn, label: string) => {
    const nextDir: SortDirection =
      sortCol === column
        ? sortDir === "ascending"
          ? "descending"
          : "ascending"
        : column === "name"
          ? "ascending"
          : "descending"
    setSortCol(column)
    setSortDir(nextDir)
    setSortAnnouncement(`Sorted by ${label}, ${nextDir}, ${rows.length} rows`)
  }

  return (
    <div className="space-y-4">
      <div role="status" className="sr-only">
        {sortAnnouncement}
      </div>

      <Card>
        <CardHeader className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Containers &amp; Host Workloads</CardTitle>
            <CardDescription>
              Cumulative traffic per cgroup container with top remote destinations
            </CardDescription>
          </div>
          <span className="inline-flex items-center gap-1.5 self-start rounded-full border border-border bg-secondary px-2.5 py-0.5 font-mono text-xs tabular-nums text-muted-foreground sm:self-auto">
            <Box className="h-3.5 w-3.5" aria-hidden="true" />
            {rows.length} {rows.length === 1 ? "workload" : "workloads"}
          </span>
        </CardHeader>

        <CardContent>
          <div
            tabIndex={0}
            role="region"
            aria-labelledby={captionId}
            className="table-scroll-region rounded-lg border border-border bg-card"
          >
            <table className="data-table responsive-stack-table text-sm">
              <caption id={captionId} className="sr-only">
                Container network traffic overview
              </caption>
              <thead>
                <tr>
                  <th
                    scope="col"
                    aria-sort={sortCol === "name" ? sortDir : undefined}
                  >
                    <button
                      type="button"
                      className="sort-header-btn"
                      onClick={() => handleSort("name", "Container")}
                    >
                      <span>Container</span>
                      <ArrowUp className="sort-icon-asc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <ArrowDown className="sort-icon-desc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <ArrowUpDown className="sort-icon-idle h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    </button>
                  </th>
                  <th
                    scope="col"
                    className="px-3 py-2.5 text-left text-xs font-semibold tracking-wide text-muted-foreground"
                  >
                    Image
                  </th>
                  <th
                    scope="col"
                    className="px-3 py-2.5 text-right text-xs font-semibold tracking-wide text-muted-foreground"
                  >
                    PID
                  </th>
                  <th
                    scope="col"
                    aria-sort={sortCol === "connections" ? sortDir : undefined}
                  >
                    <button
                      type="button"
                      className="sort-header-btn justify-end"
                      onClick={() => handleSort("connections", "Flows")}
                    >
                      <span>Flows</span>
                      <ArrowUp className="sort-icon-asc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <ArrowDown className="sort-icon-desc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <ArrowUpDown className="sort-icon-idle h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    </button>
                  </th>
                  <th
                    scope="col"
                    aria-sort={sortCol === "bytesIn" ? sortDir : undefined}
                  >
                    <button
                      type="button"
                      className="sort-header-btn justify-end"
                      onClick={() => handleSort("bytesIn", "Ingress")}
                    >
                      <span>Ingress</span>
                      <ArrowUp className="sort-icon-asc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <ArrowDown className="sort-icon-desc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <ArrowUpDown className="sort-icon-idle h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    </button>
                  </th>
                  <th
                    scope="col"
                    aria-sort={sortCol === "bytesOut" ? sortDir : undefined}
                  >
                    <button
                      type="button"
                      className="sort-header-btn justify-end"
                      onClick={() => handleSort("bytesOut", "Egress")}
                    >
                      <span>Egress</span>
                      <ArrowUp className="sort-icon-asc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <ArrowDown className="sort-icon-desc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <ArrowUpDown className="sort-icon-idle h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    </button>
                  </th>
                  <th
                    scope="col"
                    className="px-3 py-2.5 text-left text-xs font-semibold tracking-wide text-muted-foreground"
                  >
                    Top Remote Peers
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>

              <tbody>
                {rows.length > 0 ? (
                  rows.map((row) => (
                    <tr
                      key={row.id}
                      className="border-b border-border/60 last:border-b-0 transition-colors hover:bg-accent/40"
                    >
                      <td data-label="Container" className="px-3 py-2.5 align-middle border-b border-border/50">
                        <div className="min-w-0 max-w-[13rem] space-y-1">
                          <span className="cell-truncate font-medium text-foreground">
                            {row.name}
                          </span>
                          <div className="h-1 w-full overflow-hidden rounded-full bg-secondary" aria-hidden="true">
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${row.barPct}%`,
                                backgroundColor: "var(--accent-brand)",
                              }}
                            />
                          </div>
                        </div>
                      </td>
                      <td data-label="Image" className="px-3 py-2.5 align-middle border-b border-border/50">
                        <span className="cell-truncate max-w-[12rem] font-mono text-xs text-muted-foreground">
                          {row.image}
                        </span>
                      </td>
                      <td
                        data-label="PID"
                        className="px-3 py-2.5 align-middle text-right font-mono text-xs tabular-nums text-muted-foreground border-b border-border/50"
                      >
                        {row.pid ?? "—"}
                      </td>
                      <td
                        data-label="Flows"
                        className="px-3 py-2.5 align-middle text-right font-mono text-xs tabular-nums text-foreground border-b border-border/50"
                      >
                        {formatCount(row.connections)}
                      </td>
                      <td
                        data-label="Ingress"
                        className="px-3 py-2.5 align-middle text-right font-mono text-xs font-medium tabular-nums text-foreground border-b border-border/50"
                      >
                        {formatBytes(row.bytesIn)}
                      </td>
                      <td
                        data-label="Egress"
                        className="px-3 py-2.5 align-middle text-right font-mono text-xs font-medium tabular-nums text-foreground border-b border-border/50"
                      >
                        {formatBytes(row.bytesOut)}
                      </td>
                      <td data-label="Top Remote Peers" className="px-3 py-2.5 align-middle border-b border-border/50">
                        <span className="cell-truncate max-w-[14rem] font-mono text-xs text-muted-foreground">
                          {row.topDestinations}
                        </span>
                      </td>
                      <td data-label="Actions" className="px-3 py-2.5 align-middle text-right border-b border-border/50">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => onSelectContainer(row.id)}
                          className={cn("gap-1 whitespace-nowrap")}
                        >
                          View flows
                          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                        </Button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td
                      colSpan={8}
                      className="px-4 py-10 text-center text-sm text-muted-foreground"
                    >
                      No container traffic recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </div>
  )
})
ContainersView.displayName = "ContainersView"
