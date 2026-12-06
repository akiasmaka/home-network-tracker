export type ContainerInfo = {
  id: string
  name: string
  image: string
  pid: number
  cgroupPath?: string
}

export type Connection = {
  packets: number
  bytes: number
  saddr: string
  addr: string
  ifindex: number
  ifname: string
  cgroupId: number
  direction: number
  proto: number
  sHost: string[]
  dHost: string[]
  container?: ContainerInfo
  type: number
}

export type InterfaceContainer = {
  id: string
  name: string
}

export type InterfaceSummary = {
  connections: number
  bytesIn: number
  bytesOut: number
  packetsIn: number
  packetsOut: number
  containers?: InterfaceContainer[]
}

export type Talker = {
  addr: string
  host?: string
  bytes: number
}

export type ContainerSummary = {
  id: string
  name: string
  image: string
  pid: number
  connections: number
  bytesIn: number
  bytesOut: number
  packetsIn: number
  packetsOut: number
  topDestinations: Talker[]
}

export type HistorySummary = {
  totalConnections: number
  bytesIn: number
  bytesOut: number
  packetsIn: number
  packetsOut: number
  uniqueIps: number
  uniqueSrcIps: number
  uniqueDstIps: number
  perInterface: Record<string, InterfaceSummary>
  perProtocol: Record<string, number>
  topTalkers: Talker[]
  perContainer: Record<string, ContainerSummary>
}

export type HistoryPoint = {
  timestamp: number
  bytesIn: number
  bytesOut: number
  bytesInPerSec: number
  bytesOutPerSec: number
  durationMs: number
}

export type ConnectionsResponse = {
  data: Connection[]
  total: number
}
