<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { NConfigProvider, NMessageProvider, NDialogProvider, darkTheme, zhCN, dateZhCN, NButton, NTag } from 'naive-ui'
import ConnectDialog from './components/ConnectDialog.vue'
import SnapshotDialog from './components/SnapshotDialog.vue'
import AIChatView from './views/AIChatView.vue'
import UsersView from './views/UsersView.vue'
import ProcessesView from './views/ProcessesView.vue'
import PerformanceView from './views/PerformanceView.vue'
import NetworkView from './views/NetworkView.vue'
import FilesView from './views/FilesView.vue'
import StartupView from './views/StartupView.vue'
import CronView from './views/CronView.vue'
import SettingsView from './views/SettingsView.vue'
import { useSession } from './stores'
import { api } from './api'

const session = useSession()
const active = ref('ai')
const showConnect = ref(false)
const showSnapshot = ref(false)

const tabs = [
  { key: 'ai', label: 'AI 应急对话', icon: '◉' },
  { key: 'users', label: '用户与登录', icon: '👤' },
  { key: 'processes', label: '进程与线程', icon: '⚙' },
  { key: 'perf', label: '性能占用', icon: '📈' },
  { key: 'network', label: '网络连接', icon: '🌐' },
  { key: 'files', label: '近 7 天文件', icon: '📄' },
  { key: 'startup', label: '启动项', icon: '🚀' },
  { key: 'cron', label: '计划任务', icon: '⏰' },
  { key: 'settings', label: '配置', icon: '⚙' },
]

onMounted(async () => {
  // 恢复已有连接（刷新页面场景）
  try {
    const r = await api.connections()
    if (r.current) {
      session.connId = r.current
      const c = r.connections.find((x: any) => x.id === r.current)
      if (c) {
        session.label = c.label
        session.connected = true
      }
    }
  } catch { /* 后端未起 */ }
})

function fmtUptime(): string {
  const up = session.systemInfo?.uptime?.pretty || ''
  return up.replace(/^up\s+/i, '')
}
</script>

<template>
  <n-config-provider :theme="darkTheme" :locale="zhCN" :date-locale="dateZhCN"
    :theme-overrides="{ common: {
      primaryColor: '#22d3ee', primaryColorHover: '#67e8f9', primaryColorPressed: '#06b6d4',
      bodyColor: '#070b12', cardColor: '#0d141f', modalColor: '#0d141f', popoverColor: '#111a28',
      borderColor: '#1c2940', inputColor: '#0a101a', tableColor: '#0d141f',
    } }">
    <n-message-provider>
      <n-dialog-provider>
        <div class="h-screen flex flex-col">
          <!-- Header -->
          <header class="flex items-center gap-4 px-4 h-12 border-b border-ir-border bg-ir-panel shrink-0">
            <div class="flex items-center gap-2">
              <span class="text-ir-accent font-bold tracking-wider mono text-sm">IR&#8209;CLIENT</span>
              <span class="text-ir-dim text-xs">Linux 应急响应</span>
            </div>

            <!-- 主机概览条 -->
            <div v-if="session.connected" class="flex items-center gap-3 text-xs mono ml-2 min-w-0">
              <n-tag size="small" type="success" :bordered="false">已连接</n-tag>
              <n-tag v-if="session.isRoot" size="small" type="success" :bordered="false">root</n-tag>
              <n-tag v-else-if="session.sudoMode === 'noninteractive' || session.sudoMode === 'password'"
                size="small" type="info" :bordered="false">sudo 提权</n-tag>
              <n-tag v-else size="small" type="warning" :bordered="false"
                title="sudo 不可用，部分采集项将受限">普通用户</n-tag>
              <span class="text-ir-fg font-semibold truncate">{{ session.systemInfo?.hostname || session.label }}</span>
              <span class="text-ir-dim truncate hidden md:inline">{{ session.systemInfo?.ips?.[0] || '' }}</span>
              <span class="text-ir-dim truncate hidden lg:inline">{{ session.systemInfo?.os || '' }}</span>
              <span class="text-ir-dim truncate hidden lg:inline" v-if="fmtUptime()">up {{ fmtUptime() }}</span>
              <span class="text-ir-dim hidden xl:inline">load {{ (session.systemInfo?.loadavg || '').split(' ').slice(0, 3).join(' ') }}</span>
            </div>
            <div v-else class="text-ir-dim text-xs ml-2">未连接目标主机</div>

            <div class="flex-1"></div>
            <n-button v-if="session.connected" size="small" @click="showSnapshot = true">
              快照对比
            </n-button>
            <n-button v-if="!session.connected" size="small" type="primary" @click="showConnect = true">
              新建 SSH 连接
            </n-button>
            <n-button v-else size="small" quaternary type="error" @click="session.disconnect()">
              断开 ({{ session.label }})
            </n-button>
          </header>

          <!-- 页签栏 -->
          <nav class="tabbar shrink-0">
            <button v-for="t in tabs" :key="t.key" class="tab-item"
              :class="{ active: active === t.key }" @click="active = t.key">
              <span class="text-[11px] opacity-70">{{ t.icon }}</span>{{ t.label }}
            </button>
          </nav>

          <!-- 内容区 -->
          <main class="flex-1 overflow-auto p-4">
            <div v-show="active === 'ai'" class="h-full"><AIChatView /></div>
            <div v-show="active === 'users'"><UsersView /></div>
            <div v-show="active === 'processes'"><ProcessesView /></div>
            <div v-show="active === 'perf'"><PerformanceView /></div>
            <div v-show="active === 'network'"><NetworkView /></div>
            <div v-show="active === 'files'"><FilesView /></div>
            <div v-show="active === 'startup'"><StartupView /></div>
            <div v-show="active === 'cron'"><CronView /></div>
            <div v-show="active === 'settings'"><SettingsView /></div>
          </main>
        </div>

        <ConnectDialog v-model:show="showConnect" />
        <SnapshotDialog v-model:show="showSnapshot" />
      </n-dialog-provider>
    </n-message-provider>
  </n-config-provider>
</template>
