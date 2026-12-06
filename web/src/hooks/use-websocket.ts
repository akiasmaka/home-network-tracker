import { useEffect, useMemo, useState } from "react"

import type { HistorySummary } from "@/types/connection"

type WebSocketState = {
  summary: HistorySummary | null
  connected: boolean
}

const INITIAL_RECONNECT_MS = 1000
const MAX_RECONNECT_MS = 15000

const buildWsUrl = () => {
  if (typeof window === "undefined") {
    return ""
  }
  const protocol = window.location.protocol === "https:" ? "wss" : "ws"
  return `${protocol}://${window.location.host}/ws`
}

export const useWebSocket = (): WebSocketState => {
  const [summary, setSummary] = useState<HistorySummary | null>(null)
  const [connected, setConnected] = useState(false)
  const wsUrl = useMemo(() => buildWsUrl(), [])

  useEffect(() => {
    if (wsUrl.length === 0) {
      return () => undefined
    }

    let activeSocket: WebSocket | null = null
    let reconnectTimer: number | undefined
    let reconnectDelay = INITIAL_RECONNECT_MS
    let shouldReconnect = true

    const clearTimer = () => {
      if (reconnectTimer !== undefined) {
        window.clearTimeout(reconnectTimer)
        reconnectTimer = undefined
      }
    }

    const connect = () => {
      clearTimer()
      const ws = new WebSocket(wsUrl)
      activeSocket = ws

      ws.onopen = () => {
        if (activeSocket !== ws) return
        reconnectDelay = INITIAL_RECONNECT_MS
        setConnected(true)
      }

      ws.onmessage = (event) => {
        if (activeSocket !== ws) return
        try {
          const payload = JSON.parse(event.data) as HistorySummary
          setSummary(payload)
        } catch {
          // Ignore malformed payloads.
        }
      }

      ws.onclose = () => {
        if (activeSocket !== ws) return
        activeSocket = null
        setConnected(false)
        if (shouldReconnect) {
          clearTimer()
          const delay = reconnectDelay
          reconnectDelay = Math.min(reconnectDelay * 2, MAX_RECONNECT_MS)
          reconnectTimer = window.setTimeout(connect, delay)
        }
      }

      ws.onerror = () => {
        if (activeSocket !== ws) return
        ws.close()
      }
    }

    connect()

    return () => {
      shouldReconnect = false
      clearTimer()
      const ws = activeSocket
      activeSocket = null
      ws?.close()
    }
  }, [wsUrl])

  return { summary, connected }
}
