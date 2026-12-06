import { useCallback, useEffect, useId, useRef, useState } from "react"
import { ArrowDownLeft, ArrowUpRight, Check, Copy, X } from "lucide-react"

import type { Connection } from "@/types/connection"
import { directionLabel, formatBytes, formatCount, protocolLabel } from "@/lib/format"
import { closeDialogSmoothly, supportsTopLayerExit } from "@/lib/top-layer"
import { cn } from "@/lib/utils"

type DetailRowProps = {
  label: string
  value: string
  mono?: boolean
  copyable?: boolean
}

const DetailRow = ({ label, value, mono = false, copyable = false }: DetailRowProps) => {
  const valueId = useId()
  const canCopy = copyable && Boolean(value) && value !== "—"

  return (
    <div className="flex items-start justify-between gap-4 py-2.5 border-b border-border/60 last:border-b-0">
      <dt className="shrink-0 text-xs font-medium text-muted-foreground pt-0.5">{label}</dt>
      <dd className="flex min-w-0 items-center justify-end gap-1.5">
        <span
          id={valueId}
          className={cn(
            "break-all text-right text-sm text-foreground",
            mono && "font-mono tabular-nums"
          )}
        >
          {value}
        </span>
        {canCopy ? (
          <span className="copy-wrap shrink-0">
            <button
              type="button"
              className="copy-btn"
              {...({ command: "--copy", commandfor: valueId } as Record<string, string>)}
              aria-label={`Copy ${label}`}
            >
              <Copy className="copy-icon-idle h-3.5 w-3.5" aria-hidden="true" />
              <Check className="copy-icon-done h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <span className="copy-tip" role="status" />
          </span>
        ) : null}
      </dd>
    </div>
  )
}

type ConnectionDetailProps = {
  connection: Connection | null
  onOpenChange: (open: boolean) => void
}

function isPointerOutside(event: PointerEvent, dialog: HTMLDialogElement): boolean {
  const rect = dialog.getBoundingClientRect()
  return (
    event.clientX < rect.left ||
    event.clientX > rect.right ||
    event.clientY < rect.top ||
    event.clientY > rect.bottom
  )
}

export const ConnectionDetail = ({ connection, onOpenChange }: ConnectionDetailProps) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null)
  const titleId = useId()

  // Keep the last selected connection rendered while the top-layer exit transition runs
  // so Chromium's discrete exit fade never flashes an empty dialog frame.
  const [cached, setCached] = useState<Connection | null>(connection)
  if (connection && connection !== cached) {
    setCached(connection)
  }

  const handleCloseClick = useCallback(() => {
    const dialog = dialogRef.current
    if (dialog) {
      void closeDialogSmoothly(dialog)
    }
  }, [])

  // Open or close native top-layer modal when parent selection changes.
  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return

    if (connection) {
      // Clear any in-flight fallback exit transition so reopening mid-close cancels dialog.close().
      dialog.removeAttribute("data-closing")
      if (!dialog.open) {
        dialog.showModal()
      }
    } else if (dialog.open) {
      void closeDialogSmoothly(dialog)
    }
  }, [connection])

  // Wire native close/cancel events + Safari fallback for `closedby="any"`.
  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return

    const handleClose = () => {
      dialog.returnValue = ""
      onOpenChange(false)
    }

    const handleCancel = (event: Event) => {
      if (!supportsTopLayerExit()) {
        event.preventDefault()
        void closeDialogSmoothly(dialog)
      }
    }

    dialog.addEventListener("close", handleClose)
    dialog.addEventListener("cancel", handleCancel)

    let cleanupLightDismiss: (() => void) | undefined
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      let pressedOutside = false
      const onPointerDown = (event: PointerEvent) => {
        pressedOutside = isPointerOutside(event, dialog)
      }
      const onPointerUp = (event: PointerEvent) => {
        if (pressedOutside && isPointerOutside(event, dialog)) {
          void closeDialogSmoothly(dialog)
        }
        pressedOutside = false
      }
      dialog.addEventListener("pointerdown", onPointerDown)
      dialog.addEventListener("pointerup", onPointerUp)
      cleanupLightDismiss = () => {
        dialog.removeEventListener("pointerdown", onPointerDown)
        dialog.removeEventListener("pointerup", onPointerUp)
      }
    }

    return () => {
      dialog.removeEventListener("close", handleClose)
      dialog.removeEventListener("cancel", handleCancel)
      cleanupLightDismiss?.()
    }
  }, [onOpenChange])

  const active = connection ?? cached
  const dir = active ? directionLabel(active.direction) : "unknown"
  const proto = active ? protocolLabel(active.proto).toUpperCase() : "OTHER"
  const sourceHosts = active?.sHost?.filter(Boolean).join(", ") || "—"
  const destHosts = active?.dHost?.filter(Boolean).join(", ") || "—"

  return (
    <dialog
      ref={dialogRef}
      className="detail-dialog"
      aria-labelledby={titleId}
      {...({ closedby: "any" } as Record<string, string>)}
    >
      {active ? (
        <div className="flex flex-col">
          <div className="flex items-start justify-between gap-4 border-b border-border px-5 py-4">
            <div className="space-y-2">
              <h1 id={titleId} className="text-base font-semibold tracking-tight text-foreground">
                Connection Details
              </h1>
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-medium capitalize"
                  style={
                    dir === "ingress"
                      ? { color: "var(--status-ingress)", backgroundColor: "var(--status-ingress-bg)" }
                      : { color: "var(--status-egress)", backgroundColor: "var(--status-egress-bg)" }
                  }
                >
                  {dir === "ingress" ? (
                    <ArrowDownLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {dir}
                </span>
                <span className="inline-flex items-center rounded-full border border-border bg-secondary px-2.5 py-0.5 font-mono text-xs font-medium text-foreground">
                  {proto}
                </span>
                <span className="font-mono text-xs text-muted-foreground">
                  {active.ifname || `ifindex-${active.ifindex}`}
                </span>
              </div>
            </div>

            <button
              type="button"
              autoFocus
              onClick={handleCloseClick}
              aria-label="Close connection details"
              className="pressable inline-flex min-h-8 min-w-8 items-center justify-center rounded-lg border border-transparent text-muted-foreground hover:border-border hover:bg-accent hover:text-foreground cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          <div className="grid grid-cols-2 gap-3 border-b border-border bg-secondary/50 px-5 py-3">
            <div>
              <div className="text-xs font-medium text-muted-foreground">
                Transferred
              </div>
              <div className="font-mono text-base font-semibold tabular-nums text-foreground">
                {formatBytes(active.bytes)}
              </div>
            </div>
            <div>
              <div className="text-xs font-medium text-muted-foreground">
                Packets
              </div>
              <div className="font-mono text-base font-semibold tabular-nums text-foreground">
                {formatCount(active.packets)}
              </div>
            </div>
          </div>

          <div className="overflow-y-auto px-5 py-3">
            <dl>
              <DetailRow label="Source IP" value={active.saddr} mono copyable />
              <DetailRow label="Destination IP" value={active.addr} mono copyable />
              <DetailRow label="Source Host" value={sourceHosts} mono copyable={sourceHosts !== "—"} />
              <DetailRow label="Destination Host" value={destHosts} mono copyable={destHosts !== "—"} />
              <DetailRow label="Interface" value={active.ifname || `ifindex-${active.ifindex}`} mono />
              <DetailRow label="Container" value={active.container?.name || "Host"} />
              {active.container?.image ? (
                <DetailRow label="Image" value={active.container.image} mono />
              ) : null}
              {active.container?.id ? (
                <DetailRow label="Container ID" value={active.container.id} mono copyable />
              ) : null}
              {active.container?.pid ? (
                <DetailRow label="PID" value={String(active.container.pid)} mono />
              ) : null}
              <DetailRow label="Cgroup ID" value={String(active.cgroupId)} mono />
            </dl>
          </div>

          <div className="flex items-center justify-end border-t border-border px-5 py-3">
            <button
              type="button"
              onClick={handleCloseClick}
              className="pressable inline-flex min-h-9 items-center justify-center rounded-lg border border-border bg-card px-4 py-1.5 text-sm font-medium text-foreground hover:bg-accent cursor-pointer"
            >
              Close
            </button>
          </div>
        </div>
      ) : null}
    </dialog>
  )
}
