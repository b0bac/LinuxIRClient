import { defineStore } from 'pinia'
import { api, type ConnectSpec } from './api'

/** 会话状态：SSH 连接 + 主机概览 */
export const useSession = defineStore('session', {
  state: () => ({
    connId: '' as string,
    label: '' as string,
    systemInfo: null as any,
    connecting: false,
    connected: false,
    isRoot: false,
    sudoMode: 'off' as string,
  }),
  actions: {
    async connect(spec: ConnectSpec) {
      this.connecting = true
      try {
        const r = await api.connect(spec)
        this.connId = r.conn_id
        this.label = r.label
        this.systemInfo = r.system_info?.items ?? null
        this.connected = true
        this.isRoot = !!r.is_root
        this.sudoMode = r.sudo_mode || 'off'
        return r
      } finally {
        this.connecting = false
      }
    },
    async disconnect() {
      if (this.connId) await api.disconnect(this.connId).catch(() => {})
      this.connId = ''
      this.label = ''
      this.systemInfo = null
      this.connected = false
      this.isRoot = false
      this.sudoMode = 'off'
    },
  },
})

export interface Collected {
  method: string
  collected_at: string
  source: string
  warnings: string[]
  items: any
}

/** 各模块采集结果缓存 */
export const useCollected = defineStore('collected', {
  state: () => ({
    data: {} as Record<string, Collected>,
    loading: '' as string,
  }),
  actions: {
    async collect(module: string, method?: string) {
      this.loading = module
      try {
        const r = await api.collect(module, method)
        this.data[module] = r as Collected
        return r
      } catch (e: any) {
        // 连接已失效（后端重启/SSH 断开）：自动重置会话，提示重连
        if (e.message && e.message.includes('无活动 SSH 连接')) {
          const session = useSession()
          session.connId = ''
          session.label = ''
          session.systemInfo = null
          session.connected = false
          session.isRoot = false
          session.sudoMode = 'off'
          throw new Error('SSH 连接已失效（服务重启或连接断开），请重新连接主机')
        }
        throw e
      } finally {
        this.loading = ''
      }
    },
    get(module: string): Collected | undefined {
      return this.data[module]
    },
  },
})

/** 采集方式显示名 */
export const METHOD_LABELS: Record<string, string> = {
  ps: 'ps', top: 'top', proc: '/proc',
  ss: 'ss', netstat: 'netstat',
}

/** CSV 导出 */
export function exportCsv(filename: string, headers: string[], rows: (string | number | null | undefined)[][]) {
  const esc = (v: any) => {
    const s = v === null || v === undefined ? '' : String(v)
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
  }
  const csv = [headers.map(esc).join(','), ...rows.map((r) => r.map(esc).join(','))].join('\n')
  const blob = new Blob(['﻿' + csv], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

/** 格式化 KB */
export function fmtKb(kb: number | undefined | null): string {
  if (!kb || kb <= 0) return '-'
  if (kb > 1024 * 1024) return (kb / 1024 / 1024).toFixed(1) + ' GB'
  if (kb > 1024) return (kb / 1024).toFixed(1) + ' MB'
  return kb + ' KB'
}
