import { useEffect, useRef, useState } from "react"

import type { HistoryPoint } from "@/types/connection"

export const useHistory = (range: string, paused = false) => {
  const [points, setPoints] = useState<HistoryPoint[]>([])
  const [loadedRange, setLoadedRange] = useState<string | null>(null)
  const etagRef = useRef<string | null>(null)
  const prevRangeRef = useRef<string>(range)

  useEffect(() => {
    // Reset ETag when range changes so the first fetch always gets fresh data.
    if (prevRangeRef.current !== range) {
      prevRangeRef.current = range
      etagRef.current = null
    }

    if (paused) {
      return () => undefined
    }

    let active = true
    let currentController: AbortController | null = null

    const load = async () => {
      if (document.hidden) return

      currentController?.abort()
      const controller = new AbortController()
      currentController = controller

      try {
        const headers: Record<string, string> = {}
        if (etagRef.current) {
          headers["If-None-Match"] = etagRef.current
        }

        const response = await fetch(`/api/history?range=${encodeURIComponent(range)}`, {
          signal: controller.signal,
          headers,
        })

        if (!active || currentController !== controller) return

        if (response.status === 304) {
          setLoadedRange(range)
          return
        }

        if (!response.ok) {
          setLoadedRange(range)
          return
        }

        const etag = response.headers.get("ETag")
        const payload = (await response.json()) as HistoryPoint[] | null
        if (active && currentController === controller) {
          // Commit ETag only after body parsing succeeds and points are updated so an aborted
          // fetch never poisons etagRef and freezes empty/old-range points behind a 304.
          if (etag) {
            etagRef.current = etag
          }
          setPoints(payload ?? [])
          setLoadedRange(range)
        }
      } catch {
        // Ignore aborted or failed requests.
      }
    }

    const onVisibilityChange = () => {
      if (!document.hidden) {
        void load()
      }
    }

    void load()
    const interval = window.setInterval(load, 30000)
    document.addEventListener("visibilitychange", onVisibilityChange)

    return () => {
      active = false
      window.clearInterval(interval)
      document.removeEventListener("visibilitychange", onVisibilityChange)
      currentController?.abort()
    }
  }, [range, paused])

  return { points, loading: loadedRange !== range }
}
