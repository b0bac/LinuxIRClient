/** 后端 REST API 封装（开发走 vite 代理，生产同源）。 */

async function req<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const resp = await fetch(`/api${path}`, {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const text = await resp.text()
  let data: any = null
  try { data = text ? JSON.parse(text) : null } catch { data = { detail: text } }
  if (!resp.ok) throw new Error(data?.detail || `${resp.status} ${resp.statusText}`)
  return data as T
}

export interface AuthSpec { method: 'password' | 'key'; password?: string; key_path?: string; passphrase?: string }
export interface HopSpec { host: string; port?: number; username?: string; auth?: AuthSpec }
export interface ConnectSpec {
  host?: string; port?: number; username?: string; auth?: AuthSpec;
  jumps?: HopSpec[]; server_id?: number;
  use_sudo?: boolean; sudo_password?: string
}

export const api = {
  health: () => req<{ ok: boolean }>('GET', '/health'),
  testConnection: (spec: ConnectSpec) => req<{ ok: boolean; error: string }>('POST', '/connections/test', spec),
  connect: (spec: ConnectSpec) => req<{ conn_id: string; label: string; system_info: any }>('POST', '/connections', spec),
  disconnect: (connId: string) => req<{ ok: boolean }>('DELETE', `/connections/${connId}`),
  connections: () => req<{ connections: any[]; current: string | null }>('GET', '/connections'),

  collect: (module: string, method?: string) =>
    req<{ module: string; method: string; collected_at: string; source: string; warnings: string[]; items: any }>(
      'POST', `/collect/${module}`, { method },
    ),

  listLlm: () => req<{ items: any[] }>('GET', '/llm'),
  createLlm: (body: any) => req<any>('POST', '/llm', body),
  updateLlm: (id: number, body: any) => req<any>('PUT', `/llm/${id}`, body),
  deleteLlm: (id: number) => req<{ ok: boolean }>('DELETE', `/llm/${id}`),
  testLlm: (id: number) => req<{ ok: boolean; reply?: string; error?: string }>('POST', `/llm/${id}/test`),

  listServers: () => req<{ items: any[] }>('GET', '/servers'),
  createServer: (body: any) => req<any>('POST', '/servers', body),
  updateServer: (id: number, body: any) => req<any>('PUT', `/servers/${id}`, body),
  deleteServer: (id: number) => req<{ ok: boolean }>('DELETE', `/servers/${id}`),

  preferences: () => req<Record<string, any>>('GET', '/preferences'),
  setPreferences: (patch: Record<string, any>) => req<Record<string, any>>('PUT', '/preferences', patch),

  audit: () => req<{ items: any[] }>('GET', '/audit'),

  createSnapshot: (name?: string) => req<{ id: number; host: string; modules: string[]; warnings: string[] }>('POST', '/snapshots', { name: name || '' }),
  listSnapshots: (host?: string) => req<{ items: any[] }>('GET', `/snapshots${host ? `?host=${encodeURIComponent(host)}` : ''}`),
  getSnapshot: (id: number) => req<any>('GET', `/snapshots/${id}`),
  deleteSnapshot: (id: number) => req<{ ok: boolean }>('DELETE', `/snapshots/${id}`),
  diffSnapshots: (a: number, b: number) => req<any>('GET', `/snapshots/${a}/diff/${b}`),

  // AI
  aiChatStream: async (messages: { role: string; content: string }[], useModules: string[] | null) => {
    const resp = await fetch('/api/ai/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messages, use_modules: useModules }),
    })
    if (!resp.ok || !resp.body) {
      const t = await resp.text().catch(() => '')
      throw new Error(t.slice(0, 200) || `${resp.status}`)
    }
    return resp.body
  },
  classifyCommand: (command: string) => req<{ command: string; level: string; level_label: string; reason: string }>('POST', '/ai/classify', { command }),
  execCommand: (command: string, confirmed: boolean) =>
    req<{ executed: boolean; need_confirm?: boolean; level: string; level_label: string; reason: string; exit_status?: number; stdout?: string; stderr?: string; timed_out?: boolean }>(
      'POST', '/ai/exec', { command, reason: confirmed ? '[confirmed]' : '' }),

  // 处置
  previewAction: (type: string, target: string) =>
    req<{ commands: string[]; impact: string; rollback: string; warn: string; level: string; level_label: string }>(
      'POST', '/action/preview', { type, target, dry_run: true }),
  executeAction: (type: string, target: string) =>
    req<{ ok: boolean; results: any[]; impact: string; backup: string; hint: string }>(
      'POST', '/action/execute', { type, target, confirmed: true }),

  reportUrl: (snapshotId: number, fmt: 'html' | 'md') => `/api/report/${snapshotId}?fmt=${fmt}`,
}
