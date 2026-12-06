import { memo, useCallback, useEffect, useMemo, useState } from "react"
import type { OnChangeFn, SortingState } from "@tanstack/react-table"
import { RotateCcw } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import type { Connection } from "@/types/connection"
import { useConnections } from "@/hooks/use-connections"

import { connectionColumns } from "./columns"
import { ConnectionDetail } from "./connection-detail"
import { DataTable } from "./data-table"

export type ConnectionsPreset = {
  token: number
  container?: string
  iface?: string
  search?: string
}

type ConnectionsViewProps = {
  interfaces: string[]
  containers: [string, string][]
  preset?: ConnectionsPreset | null
}

const PAGE_SIZE = 50
const SEARCH_DEBOUNCE_MS = 300

const connectionKey = (c: Connection) =>
  `${c.saddr}|${c.addr}|${c.ifindex}|${c.cgroupId}|${c.direction}|${c.proto}|${c.type}`

const describeConnection = (c: Connection) =>
  `Inspect connection from ${c.saddr} to ${c.addr}`

export const ConnectionsView = memo(
  ({ interfaces, containers, preset }: ConnectionsViewProps) => {
    const [selectedSnapshot, setSelectedSnapshot] = useState<Connection | null>(null)
    const [interfaceFilter, setInterfaceFilter] = useState(preset?.iface || "all")
    const [directionFilter, setDirectionFilter] = useState("all")
    const [protocolFilter, setProtocolFilter] = useState("all")
    const [containerFilter, setContainerFilter] = useState(preset?.container || "host")
    const [searchInput, setSearchInput] = useState(preset?.search || "")
    const [debouncedSearch, setDebouncedSearch] = useState(preset?.search || "")
    const [pageIndex, setPageIndex] = useState(0)
    const [sorting, setSorting] = useState<SortingState>([{ id: "bytes", desc: true }])

    // Sync incoming navigation preset when jumping from DashboardView or ContainersView.
    const [prevPresetToken, setPrevPresetToken] = useState<number | undefined>(preset?.token)
    if (preset?.token !== prevPresetToken) {
      setPrevPresetToken(preset?.token)
      if (preset) {
        if (preset.container !== undefined) {
          setContainerFilter(preset.container)
        }
        if (preset.iface !== undefined) {
          setInterfaceFilter(preset.iface)
        }
        if (preset.search !== undefined) {
          setSearchInput(preset.search)
          setDebouncedSearch(preset.search)
        }
        setDirectionFilter("all")
        setProtocolFilter("all")
        setPageIndex(0)
      }
    }

    // Debounce search queries so typing does not hammer /api/connections on every keystroke.
    // Skip scheduling when searchInput already equals debouncedSearch (e.g. initial mount or reset)
    // so an idle timer never snaps a user's pagination back to page 0.
    useEffect(() => {
      if (searchInput === debouncedSearch) {
        return
      }
      const timer = window.setTimeout(() => {
        setDebouncedSearch(searchInput)
        setPageIndex(0)
      }, SEARCH_DEBOUNCE_MS)
      return () => window.clearTimeout(timer)
    }, [searchInput, debouncedSearch])

    const handleInterfaceChange = useCallback((value: string) => {
      setInterfaceFilter(value)
      setPageIndex(0)
    }, [])

    const handleDirectionChange = useCallback((value: string) => {
      setDirectionFilter(value)
      setPageIndex(0)
    }, [])

    const handleProtocolChange = useCallback((value: string) => {
      setProtocolFilter(value)
      setPageIndex(0)
    }, [])

    const handleContainerChange = useCallback((value: string) => {
      setContainerFilter(value)
      setPageIndex(0)
    }, [])

    const handleSortingChange: OnChangeFn<SortingState> = useCallback((updater) => {
      setSorting(updater)
      setPageIndex(0)
    }, [])

    const hasCustomFilters =
      interfaceFilter !== "all" ||
      directionFilter !== "all" ||
      protocolFilter !== "all" ||
      containerFilter !== "host" ||
      searchInput.trim().length > 0

    const handleResetFilters = useCallback(() => {
      setInterfaceFilter("all")
      setDirectionFilter("all")
      setProtocolFilter("all")
      setContainerFilter("host")
      setSearchInput("")
      setDebouncedSearch("")
      setPageIndex(0)
    }, [])

    // Ensure currently selected container/interface remain present in dropdowns even if temporarily idle.
    const interfaceOptions = useMemo(() => {
      if (interfaceFilter === "all" || interfaces.includes(interfaceFilter)) {
        return interfaces
      }
      return [...interfaces, interfaceFilter]
    }, [interfaces, interfaceFilter])

    const containerOptions = useMemo(() => {
      if (
        containerFilter === "all" ||
        containers.some(([id]) => id === containerFilter)
      ) {
        return containers
      }
      return [...containers, [containerFilter, containerFilter] as [string, string]]
    }, [containers, containerFilter])

    const activeSortId = sorting[0]?.id ?? "bytes"
    const activeSortOrder: "asc" | "desc" = sorting[0]?.desc === false ? "asc" : "desc"

    const filters = useMemo(
      () => ({
        interface: interfaceFilter,
        direction: directionFilter,
        proto: protocolFilter,
        container: containerFilter,
        search: debouncedSearch,
        sort: activeSortId,
        order: activeSortOrder,
        page: pageIndex,
        pageSize: PAGE_SIZE,
      }),
      [
        interfaceFilter,
        directionFilter,
        protocolFilter,
        containerFilter,
        debouncedSearch,
        activeSortId,
        activeSortOrder,
        pageIndex,
      ]
    )

    // Clamp pageIndex when live connection totals shrink (e.g. TTL expiration/eviction)
    // so the table never gets stuck rendering an empty out-of-bounds page.
    const handleTotalChange = useCallback((nextTotal: number) => {
      const nextPageCount = Math.max(1, Math.ceil(nextTotal / PAGE_SIZE))
      setPageIndex((prev) => (prev >= nextPageCount ? nextPageCount - 1 : prev))
    }, [])

    const { connections, total, loading } = useConnections(filters, true, handleTotalChange)
    const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE))
    const effectivePageIndex = Math.min(pageIndex, pageCount - 1)

    // Keep detail dialog synchronized with live refreshed rows when open.
    const selectedConnection = useMemo(() => {
      if (!selectedSnapshot) {
        return null
      }
      const key = connectionKey(selectedSnapshot)
      return connections.find((item) => connectionKey(item) === key) ?? selectedSnapshot
    }, [selectedSnapshot, connections])

    return (
      <div className="space-y-4">
        <Card>
          <CardHeader className="flex flex-col gap-3 border-b border-border/70 pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-3">
              <CardTitle>Live Flows</CardTitle>
              <span className="inline-flex items-center rounded-full border border-border bg-secondary px-2.5 py-0.5 font-mono text-xs tabular-nums text-muted-foreground">
                {loading ? "Syncing..." : `${total.toLocaleString()} total`}
              </span>
            </div>

            {hasCustomFilters ? (
              <Button
                variant="ghost"
                size="sm"
                onClick={handleResetFilters}
                className="gap-1.5 self-start sm:self-auto text-muted-foreground hover:text-foreground"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Reset filters
              </Button>
            ) : null}
          </CardHeader>

          <CardContent className="space-y-4 pt-4">
            <div
              role="group"
              aria-label="Connection filters"
              className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4"
            >
              <Select value={interfaceFilter} onValueChange={handleInterfaceChange}>
                <SelectTrigger aria-label="Filter by interface">
                  <SelectValue placeholder="Interface" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All interfaces</SelectItem>
                  {interfaceOptions.map((iface) => (
                    <SelectItem key={iface} value={iface}>
                      {iface}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              <Select value={directionFilter} onValueChange={handleDirectionChange}>
                <SelectTrigger aria-label="Filter by direction">
                  <SelectValue placeholder="Direction" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All directions</SelectItem>
                  <SelectItem value="ingress">Ingress</SelectItem>
                  <SelectItem value="egress">Egress</SelectItem>
                </SelectContent>
              </Select>

              <Select value={protocolFilter} onValueChange={handleProtocolChange}>
                <SelectTrigger aria-label="Filter by protocol">
                  <SelectValue placeholder="Protocol" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All protocols</SelectItem>
                  <SelectItem value="tcp">TCP</SelectItem>
                  <SelectItem value="udp">UDP</SelectItem>
                  <SelectItem value="other">Other</SelectItem>
                </SelectContent>
              </Select>

              <Select value={containerFilter} onValueChange={handleContainerChange}>
                <SelectTrigger aria-label="Filter by container">
                  <SelectValue placeholder="Container" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All containers</SelectItem>
                  {containerOptions.map(([id, name]) => (
                    <SelectItem key={id} value={id}>
                      {name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <DataTable
              columns={connectionColumns}
              data={connections}
              loading={loading}
              onRowClick={setSelectedSnapshot}
              getRowActionLabel={describeConnection}
              searchValue={searchInput}
              onSearchChange={setSearchInput}
              sorting={sorting}
              onSortingChange={handleSortingChange}
              pageIndex={effectivePageIndex}
              pageCount={pageCount}
              totalRows={total}
              onPageChange={(nextPage) =>
                setPageIndex(Math.min(Math.max(nextPage, 0), pageCount - 1))
              }
            />
          </CardContent>
        </Card>

        <ConnectionDetail
          connection={selectedConnection}
          onOpenChange={(open) => {
            if (!open) {
              setSelectedSnapshot(null)
            }
          }}
        />
      </div>
    )
  }
)
ConnectionsView.displayName = "ConnectionsView"
