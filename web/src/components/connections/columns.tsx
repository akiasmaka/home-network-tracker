import type { ColumnDef } from "@tanstack/react-table"
import { ArrowDownLeft, ArrowUpRight } from "lucide-react"

import type { Connection } from "@/types/connection"
import { directionLabel, formatBytes, formatCount, protocolLabel } from "@/lib/format"

export type ConnectionColumnMeta = {
  label: string
  align?: "left" | "right"
}

export const connectionColumns: ColumnDef<Connection>[] = [
  {
    accessorKey: "saddr",
    header: "Source",
    meta: { label: "Source" } satisfies ConnectionColumnMeta,
    cell: ({ row }) => {
      const host = row.original.sHost?.find(Boolean)
      return (
        <div className="min-w-0 max-w-[14rem]">
          <span className="cell-truncate font-mono text-xs tabular-nums text-foreground">
            {row.original.saddr}
          </span>
          {host ? (
            <span className="cell-truncate text-[11px] text-muted-foreground">{host}</span>
          ) : null}
        </div>
      )
    },
  },
  {
    accessorKey: "addr",
    header: "Destination",
    meta: { label: "Destination" } satisfies ConnectionColumnMeta,
    cell: ({ row }) => {
      const host = row.original.dHost?.find(Boolean)
      return (
        <div className="min-w-0 max-w-[14rem]">
          <span className="cell-truncate font-mono text-xs tabular-nums text-foreground">
            {row.original.addr}
          </span>
          {host ? (
            <span className="cell-truncate text-[11px] text-muted-foreground">{host}</span>
          ) : null}
        </div>
      )
    },
  },
  {
    accessorKey: "ifname",
    header: "Interface",
    meta: { label: "Interface" } satisfies ConnectionColumnMeta,
    cell: ({ row }) => (
      <span className="font-mono text-xs text-muted-foreground">
        {row.original.ifname || `ifindex-${row.original.ifindex}`}
      </span>
    ),
  },
  {
    accessorKey: "direction",
    header: "Direction",
    meta: { label: "Direction" } satisfies ConnectionColumnMeta,
    cell: ({ row }) => {
      const label = directionLabel(row.original.direction)
      const isIngress = label === "ingress"
      return (
        <span
          className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium capitalize"
          style={
            isIngress
              ? { color: "var(--status-ingress)", backgroundColor: "var(--status-ingress-bg)" }
              : { color: "var(--status-egress)", backgroundColor: "var(--status-egress-bg)" }
          }
        >
          {isIngress ? (
            <ArrowDownLeft className="h-3 w-3 shrink-0" aria-hidden="true" />
          ) : (
            <ArrowUpRight className="h-3 w-3 shrink-0" aria-hidden="true" />
          )}
          {label}
        </span>
      )
    },
  },
  {
    accessorKey: "proto",
    header: "Proto",
    meta: { label: "Proto" } satisfies ConnectionColumnMeta,
    cell: ({ row }) => (
      <span className="inline-flex items-center rounded-md border border-border bg-secondary px-2 py-0.5 font-mono text-[11px] font-medium uppercase text-foreground">
        {protocolLabel(row.original.proto)}
      </span>
    ),
  },
  {
    accessorKey: "bytes",
    header: "Bytes",
    meta: { label: "Bytes", align: "right" } satisfies ConnectionColumnMeta,
    cell: ({ row }) => (
      <span className="block text-right font-mono text-xs font-medium tabular-nums text-foreground">
        {formatBytes(row.original.bytes)}
      </span>
    ),
  },
  {
    accessorKey: "packets",
    header: "Packets",
    meta: { label: "Packets", align: "right" } satisfies ConnectionColumnMeta,
    cell: ({ row }) => (
      <span className="block text-right font-mono text-xs tabular-nums text-muted-foreground">
        {formatCount(row.original.packets)}
      </span>
    ),
  },
  {
    accessorKey: "container",
    header: "Container",
    meta: { label: "Container" } satisfies ConnectionColumnMeta,
    cell: ({ row }) => {
      const name = row.original.container?.name
      return (
        <span
          className={
            name
              ? "cell-truncate max-w-[11rem] text-xs font-medium text-foreground"
              : "text-xs text-muted-foreground"
          }
        >
          {name || "Host"}
        </span>
      )
    },
  },
]
