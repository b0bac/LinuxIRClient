<script setup lang="ts">
import { ref, computed, h } from 'vue'
import {
  NButton, NTabs, NTabPane, NDataTable, NInput, NAlert, NCollapse, NCollapseItem,
  NTag, NEmpty, useMessage, type DataTableColumns,
} from 'naive-ui'
import { useSession, useCollected, exportCsv } from '../stores'
import RiskBadge from '../components/RiskBadge.vue'

const session = useSession()
const store = useCollected()
const message = useMessage()
const sub = ref('accounts')
const keyword = ref('')

async function doCollect() {
  try {
    await store.collect('users')
    message.success('用户与登录数据采集完成')
  } catch (e: any) {
    message.error(`采集失败：${e.message}`)
  }
}

const d = computed(() => store.get('users'))
const items = computed(() => d.value?.items)

function kw(text: any): boolean {
  return !keyword.value || String(text ?? '').toLowerCase().includes(keyword.value.toLowerCase())
}

const accountsCols: DataTableColumns<any> = [
  { title: '用户', key: 'name', width: 110, render: (r) => h('span', { class: 'mono text-ir-fg' }, r.name) },
  { title: 'UID', key: 'uid', width: 70, sorter: (a, b) => a.uid - b.uid },
  { title: 'GID', key: 'gid', width: 70 },
  { title: 'Shell', key: 'shell', className: 'mono' },
  { title: 'Home', key: 'home', className: 'mono' },
  { title: '可登录', key: 'login_capable', width: 70, render: (r) => r.login_capable ? '是' : '否' },
  {
    title: '密码状态', key: 'pw', width: 100,
    render: (r) => {
      if (!items.value?.shadow_readable) return h('span', { class: 'text-ir-dim' }, '未知')
      const pw = (items.value.password_status || []).find((p: any) => p.name === r.name)
      if (!pw) return '-'
      if (pw.risk_level === 'high') return h(NTag, { size: 'tiny', type: 'error', bordered: false }, { default: () => '空密码!' })
      if (pw.locked) return h(NTag, { size: 'tiny', bordered: false }, { default: () => '锁定' })
      return '有哈希'
    },
  },
  {
    title: '风险', key: 'risk', width: 90,
    render: (r) => h(RiskBadge, { level: r.risk_level, risks: r.risks }),
  },
]

const loginCols: DataTableColumns<any> = [
  { title: '用户', key: 'user', width: 100, className: 'mono' },
  { title: '终端', key: 'tty', width: 90, className: 'mono' },
  { title: '登录时间', key: 'login_time', width: 160 },
  { title: '来源', key: 'from', className: 'mono', render: (r) => r.from || '-' },
  { title: 'PID', key: 'pid', width: 70 },
]

const lastCols: DataTableColumns<any> = [
  { title: '用户', key: 'user', width: 100, className: 'mono' },
  { title: '终端', key: 'tty', width: 110, className: 'mono' },
  { title: '来源', key: 'from', className: 'mono' },
  { title: '登录于', key: 'login_at', width: 190 },
  { title: '登出于', key: 'logout_at', width: 190, render: (r) => r.logout_at === '-' ? (r.duration === 'still logged in' ? '在线中' : '-') : r.logout_at },
  { title: '时长', key: 'duration', width: 120 },
]

const akCount = computed(() => (items.value?.authorized_keys || []).reduce((s: number, f: any) => s + f.keys.length, 0))
const histSuspectCount = computed(() => (items.value?.history_files || []).reduce((s: number, f: any) => s + f.suspects.length, 0))
const histTab = computed(() => `命令历史 (${items.value?.history_files?.length ?? 0} 文件 · ${histSuspectCount.value} 可疑)`)

function exportAccounts() {
  exportCsv('ir_users_accounts.csv',
    ['用户', 'UID', 'Shell', 'Home', '可登录', '风险'],
    (items.value?.accounts || []).map((a: any) => [a.name, a.uid, a.shell, a.home, a.login_capable ? '是' : '否', (a.risks || []).join(';')]))
}
</script>

<template>
  <div class="space-y-3">
    <!-- 工具栏 -->
    <div class="flex items-center gap-2 flex-wrap">
      <n-button size="small" type="primary" :loading="store.loading === 'users'"
        :disabled="!session.connected" @click="doCollect">
        {{ d ? '重新采集' : '一键采集' }}
      </n-button>
      <n-input v-model:value="keyword" size="small" placeholder="搜索过滤…" clearable class="!w-52" />
      <div class="flex-1"></div>
      <span v-if="d" class="text-ir-dim text-xs mono">采集于 {{ d.collected_at.replace('T', ' ').slice(0, 19) }} · {{ d.source }}</span>
      <n-button v-if="items?.accounts" size="tiny" quaternary @click="exportAccounts">导出账号 CSV</n-button>
    </div>

    <n-alert v-for="(w, i) in d?.warnings || []" :key="i" type="warning" size="small">{{ w }}</n-alert>

    <template v-if="!d">
      <n-empty v-if="!session.connected" description="请先建立 SSH 连接" class="py-16" />
      <n-empty v-else description="点击「一键采集」获取用户与登录数据" class="py-16" />
    </template>

    <n-tabs v-else v-model:value="sub" type="line" size="small" animated>
      <n-tab-pane name="accounts" :tab="`账号 (${items?.accounts?.length ?? 0})`">
        <n-data-table :columns="accountsCols" :data="(items?.accounts || []).filter((a: any) => kw(a.name) || kw(a.home) || kw(a.shell))"
          size="small" :row-class-name="(r: any) => r.risk_level ? `row-${r.risk_level}` : ''"
          :pagination="{ pageSize: 25 }" :max-height="520" virtual-scroll />
      </n-tab-pane>

      <n-tab-pane name="current" :tab="`当前在线 (${items?.current_logins?.length ?? 0})`">
        <n-data-table :columns="loginCols" :data="items?.current_logins || []" size="small" :max-height="520" />
      </n-tab-pane>

      <n-tab-pane name="last" :tab="`历史登录 (${items?.last_logins?.length ?? 0})`">
        <n-data-table :columns="lastCols" :data="(items?.last_logins || []).filter((r: any) => kw(r.user) || kw(r.from))" size="small"
          :pagination="{ pageSize: 25 }" :max-height="520" />
      </n-tab-pane>

      <n-tab-pane name="lastb" :tab="`失败登录 (${items?.failed_logins?.length ?? 0})`">
        <n-data-table :columns="lastCols" :data="items?.failed_logins || []" size="small"
          :pagination="{ pageSize: 25 }" :max-height="520" />
      </n-tab-pane>

      <n-tab-pane name="sudo" :tab="`sudo 规则 (${items?.sudo_rules?.length ?? 0})`">
        <div v-if="!items?.sudo_rules?.length" class="text-ir-dim text-xs py-4">无可读的 sudoers 规则（需要 root）</div>
        <div v-for="f in items?.sudo_rules || []" :key="f.file" class="panel p-3 mb-2">
          <div class="flex items-center gap-2 mb-2">
            <span class="mono text-xs text-ir-accent">{{ f.file }}</span>
            <n-tag v-if="f.nopasswd" size="tiny" type="warning" :bordered="false">含 NOPASSWD</n-tag>
          </div>
          <div class="code-block">{{ f.lines.join('\n') }}</div>
        </div>
      </n-tab-pane>

      <n-tab-pane name="ak" :tab="`SSH 信任密钥 (${akCount})`">
        <div v-if="!akCount" class="text-ir-dim text-xs py-4">未发现 authorized_keys 文件</div>
        <div v-for="f in items?.authorized_keys || []" :key="f.path" class="panel p-3 mb-2">
          <div class="flex items-center gap-2 mb-2 text-xs">
            <n-tag size="tiny" :bordered="false">{{ f.user }}</n-tag>
            <span class="mono text-ir-dim">{{ f.path }}</span>
            <span class="text-ir-dim">{{ (f.mtime || '').slice(0, 19) }}</span>
          </div>
          <div v-for="(k, i) in f.keys" :key="i" class="flex items-center gap-2 text-xs py-0.5">
            <n-tag size="tiny" type="info" :bordered="false">{{ k.type }}</n-tag>
            <span class="mono text-ir-fg truncate max-w-[520px]">{{ k.raw }}</span>
            <span class="text-ir-dim">{{ k.comment }}</span>
          </div>
        </div>
      </n-tab-pane>

      <n-tab-pane name="history" :tab="histTab">
        <div v-if="!items?.history_files?.length" class="text-ir-dim text-xs py-4">未发现可读的命令历史文件</div>
        <n-collapse>
          <n-collapse-item v-for="f in items?.history_files || []" :key="f.path" :name="f.path">
            <template #header>
              <span class="mono text-xs">
                <span class="text-ir-accent">{{ f.user }}</span> · {{ f.path }}
                <span class="text-ir-dim">{{ f.mtime?.slice(0, 19) }}</span>
                <n-tag v-if="f.suspects.length" size="tiny" type="error" :bordered="false" class="ml-2">{{ f.suspects.length }} 条可疑</n-tag>
              </span>
            </template>
            <div v-if="f.suspects.length" class="mb-2">
              <div v-for="(s, i) in f.suspects" :key="i" class="text-xs mono py-0.5 px-2 rounded bg-ir-red/10 text-ir-red">
                #{{ s.line_no }} [{{ s.keyword }}] {{ s.text }}
              </div>
            </div>
            <div class="code-block max-h-80 overflow-auto">
              <div v-for="(line, i) in f.entries" :key="i"
                :class="f.suspects.some((s: any) => s.line_no === i + 1) ? 'text-ir-red' : ''">{{ line }}</div>
            </div>
          </n-collapse-item>
        </n-collapse>
      </n-tab-pane>
    </n-tabs>
  </div>
</template>
