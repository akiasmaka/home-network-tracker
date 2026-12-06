import { useId, useState } from "react"
import type { ColumnDef, OnChangeFn, SortingState, VisibilityState } from "@tanstack/react-table"
import { flexRender, getCoreRowModel, useReactTable } from "@tanstack/react-table"
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Search,
  SlidersHorizontal,
  X,
} from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { cn } from "@/lib/utils"
import type { ConnectionColumnMeta } from "./columns"

type DataTableProps<TData> = {
  columns: ColumnDef<TData>[]
  data: TData[]
  loading?: boolean
  onRowClick?: (row: TData) => void
  getRowActionLabel?: (row: TData) => string
  searchValue: string
  onSearchChange: (value: string) => void
  sorting: SortingState
  onSortingChange: OnChangeFn<SortingState>
  pageIndex: number
  pageCount: number
  totalRows: number
  onPageChange: (pageIndex: number) => void
}

export const DataTable = <TData,>({
  columns,
  data,
  loading = false,
  onRowClick,
  getRowActionLabel,
  searchValue,
  onSearchChange,
  sorting,
  onSortingChange,
  pageIndex,
  pageCount,
  totalRows,
  onPageChange,
}: DataTableProps<TData>) => {
  const [columnVisibility, setColumnVisibility] = useState<VisibilityState>({})
  const [sortAnnouncement, setSortAnnouncement] = useState("")
  const captionId = useId()

  const table = useReactTable({
    data,
    columns,
    state: { sorting, columnVisibility },
    onSortingChange,
    onColumnVisibilityChange: setColumnVisibility,
    getCoreRowModel: getCoreRowModel(),
    manualSorting: true,
    enableSortingRemoval: false,
  })

  const visibleColCount = table.getVisibleLeafColumns().length + (onRowClick ? 1 : 0)

  return (
    <div className="space-y-3">
      {/* Search + column visibility toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative w-full max-w-xs">
          <Search
            className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            type="search"
            aria-label="Search connections by IP, host, interface, or container"
            placeholder="Search IP, hostname, container..."
            value={searchValue}
            onChange={(event) => onSearchChange(event.target.value)}
            className="ps-9 pe-8"
          />
          {searchValue ? (
            <button
              type="button"
              onClick={() => onSearchChange("")}
              aria-label="Clear search"
              className="absolute end-1.5 top-1/2 inline-flex min-h-6 min-w-6 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          ) : null}
        </div>

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="outline" size="sm" className="gap-1.5">
              <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
              Columns
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            {table
              .getAllColumns()
              .filter((column) => column.getCanHide())
              .map((column) => (
                <DropdownMenuCheckboxItem
                  key={column.id}
                  checked={column.getIsVisible()}
                  onCheckedChange={(value) => column.toggleVisibility(Boolean(value))}
                >
                  {typeof column.columnDef.header === "string"
                    ? column.columnDef.header
                    : column.id}
                </DropdownMenuCheckboxItem>
              ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </div>

      {/* Single visually hidden sort status region (never aria-live on <table>) */}
      <div role="status" className="sr-only">
        {sortAnnouncement}
      </div>

      {/* Keyboard-scrollable responsive table region */}
      <div
        tabIndex={0}
        role="region"
        aria-labelledby={captionId}
        className="table-scroll-region rounded-lg border border-border bg-card"
      >
        <table className="data-table responsive-stack-table text-sm">
          <caption id={captionId} className="sr-only">
            Active network connections
          </caption>
          <thead>
            {table.getHeaderGroups().map((headerGroup) => (
              <tr key={headerGroup.id}>
                {headerGroup.headers.map((header) => {
                  const canSort = header.column.getCanSort()
                  const sortDir = header.column.getIsSorted()
                  const meta = header.column.columnDef.meta as ConnectionColumnMeta | undefined
                  const headerLabel =
                    meta?.label ??
                    (typeof header.column.columnDef.header === "string"
                      ? header.column.columnDef.header
                      : header.column.id)

                  const handleSortClick = (event: React.MouseEvent<HTMLButtonElement>) => {
                    const toggle = header.column.getToggleSortingHandler()
                    toggle?.(event)
                    const nextDir = sortDir === "asc" ? "descending" : "ascending"
                    setSortAnnouncement(
                      `Sorted by ${headerLabel}, ${nextDir}, ${totalRows.toLocaleString()} rows`
                    )
                  }

                  return (
                    <th
                      key={header.id}
                      scope="col"
                      aria-sort={
                        sortDir === "asc"
                          ? "ascending"
                          : sortDir === "desc"
                            ? "descending"
                            : undefined
                      }
                      className={cn(
                        !canSort &&
                          "px-3 py-2.5 text-left text-xs font-semibold tracking-wide text-muted-foreground",
                        meta?.align === "right" && !canSort && "text-right"
                      )}
                    >
                      {header.isPlaceholder ? null : canSort ? (
                        <button
                          type="button"
                          onClick={handleSortClick}
                          className={cn(
                            "sort-header-btn",
                            meta?.align === "right" && "justify-end"
                          )}
                        >
                          <span>
                            {flexRender(header.column.columnDef.header, header.getContext())}
                          </span>
                          <ArrowUp className="sort-icon-asc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <ArrowDown className="sort-icon-desc h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <ArrowUpDown className="sort-icon-idle h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        </button>
                      ) : (
                        flexRender(header.column.columnDef.header, header.getContext())
                      )}
                    </th>
                  )
                })}
                {onRowClick ? (
                  <th scope="col" className="w-10 px-2 py-2.5">
                    <span className="sr-only">Details</span>
                  </th>
                ) : null}
              </tr>
            ))}
          </thead>

          <tbody>
            {table.getRowModel().rows.length > 0 ? (
              table.getRowModel().rows.map((row) => (
                <tr
                  key={row.id}
                  onClick={(event) => {
                    if (!onRowClick) return
                    if (window.getSelection()?.toString()) return
                    const target = event.target instanceof Element ? event.target : null
                    if (target?.closest("button, a, input")) return
                    onRowClick(row.original)
                  }}
                  className={cn(
                    "border-b border-border/60 last:border-b-0 transition-colors hover:bg-accent/50",
                    onRowClick && "cursor-pointer"
                  )}
                >
                  {row.getVisibleCells().map((cell) => {
                    const meta = cell.column.columnDef.meta as ConnectionColumnMeta | undefined
                    const label =
                      meta?.label ??
                      (typeof cell.column.columnDef.header === "string"
                        ? cell.column.columnDef.header
                        : cell.column.id)

                    return (
                      <td
                        key={cell.id}
                        data-label={label}
                        className="px-3 py-2.5 align-middle border-b border-border/50"
                      >
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    )
                  })}
                  {onRowClick ? (
                    <td
                      data-label="Details"
                      className="px-2 py-2.5 align-middle text-right border-b border-border/50"
                    >
                      <button
                        type="button"
                        onClick={() => onRowClick(row.original)}
                        aria-label={getRowActionLabel?.(row.original) ?? "Inspect connection details"}
                        className="pressable inline-flex min-h-7 min-w-7 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
                      >
                        <ChevronRight className="h-4 w-4" aria-hidden="true" />
                      </button>
                    </td>
                  ) : null}
                </tr>
              ))
            ) : (
              <tr>
                <td
                  colSpan={visibleColCount}
                  className="px-4 py-10 text-center text-sm text-muted-foreground"
                >
                  {loading ? "Loading connections..." : "No connections match the active filters."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        <div className="text-xs tabular-nums text-muted-foreground">
          Page {pageIndex + 1} of {Math.max(pageCount, 1)}
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => onPageChange(pageIndex - 1)}
            disabled={pageIndex <= 0}
            className="gap-1"
          >
            <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
            Previous
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={() => onPageChange(pageIndex + 1)}
            disabled={pageIndex >= Math.max(pageCount - 1, 0)}
            className="gap-1"
          >
            Next
            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
        </div>
      </div>
    </div>
  )
}
