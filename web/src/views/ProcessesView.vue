<script setup lang="ts">
import { ref, computed, h } from 'vue'
import {
  NButton, NDataTable, NInput, NAlert, NEmpty, NTabs, NTabPane, NTag, NSwitch,
  NRadioGroup, NRadioButton, useMessage, type DataTableColumns,
} from 'naive-ui'
import { useSession, useCollected, exportCsv, fmtKb } from '../stores'
import RiskBadge from '../components/RiskBadge.vue'

const session = useSession()
const store = useCollected()
const message = useMessage()
const keyword = ref('')
const method = ref('ps')
const onlyRisk = ref(false)

async function doCollect() {
  try {
    await store.collect('processes', method.value)
    message.success(`进程数据采集完成（${method.value} 方式）`)
  } catch (e: any) {
    message.error(`采集失败：${e.message}`)
  }
}

const d = computed(() => store.get('processes'))
const items = computed(() => d.value?.items)

const procs = computed(() => {
  let list = items.value?.processes || []
  if (keyword.value) {
    const k = keyword.value.toLowerCase()
    list = list.filter((p: any) =>
      String(p.pid) === keyword.value ||
      (p.cmdline || '').toLowerCase().includes(k) ||
      (p.comm || '').toLowerCase().includes(k) ||
      (p.user || '').toLowerCase().includes(k))
  }
  if (onlyRisk.value) list = list.filter((p: any) => p.risk_level)
  return list
})

const procCols: DataTableColumns<any> = [
  { title: 'PID', key: 'pid', width: 75, sorter: (a, b) => a.pid - b.pid, className: 'mono' },
  { title: '用户', key: 'user', width: 90, className: 'mono' },
  {
    title: 'CPU%', key: 'pcpu', width: 80, sorter: (a, b) => a.pcpu - b.pcpu, className: 'mono',
    render: (r) => h('span', { class: r.pcpu > 80 ? 'text-ir-red font-semibold' : (r.pcpu > 30 ? 'text-ir-orange' : '') }, r.pcpu?.toFixed?.(1) ?? r.pcpu),
  },
  { title: 'MEM%', key: 'pmem', width: 75, sorter: (a, b) => a.pmem - b.pmem, className: 'mono' },
  { title: 'RSS', key: 'rss_kb', width: 85, render: (r) => fmtKb(r.rss_kb), sorter: (a, b) => a.rss_kb - b.rss_kb },
  { title: '状态', key: 'state', width: 55, className: 'mono' },
  { title: '线程', key: 'nlwp', width: 55 },
  { title: '父进程', key: 'ppid', width: 70, className: 'mono' },
  {
    title: '风险', key: 'risk', width: 80,
    render: (r) => h(RiskBadge, { level: r.risk_level, risks: r.risks }),
  },
  {
    title: '命令行', key: 'cmdline', className: 'mono',
    ellipsis: { tooltip: true },
    render: (r) => h('span', { class: r.exe ? 'text-ir-fg' : 'text-ir-dim' }, r.cmdline || `[${r.comm}]`),
  },
]

function rowProps(row: any) {
  return { class: row.risk_level ? `row-${row.risk_level}` : '' }
}

const expandCol = {
  type: 'expand',
  renderExpand: (row: any) => {
    const threads = items.value?.threads?.[row.pid] || []
    if (!threads.length) return h('div', { class: 'text-ir-dim text-xs px-4 py-2' }, '无线程数据')
    return h('div', { class: 'px-6 py-2' }, [
      h('div', { class: 'text-ir-dim text-xs mb-1' }, `线程（${threads.length}）— 按线程 ID 排列：`),
      h(NDataTable, {
        columns: [
          { title: 'TID', key: 'tid', width: 80, className: 'mono' },
          { title: 'CPU%', key: 'pcpu', width: 80, className: 'mono' },
          { title: '状态', key: 'state', width: 60, className: 'mono' },
          { title: '名称/命令', key: 'comm', className: 'mono', ellipsis: { tooltip: true } },
        ],
        data: [...threads].sort((a, b) => a.tid - b.tid),
        size: 'small', bordered: false,
      }),
    ])
  },
}

function exportProcs() {
  exportCsv(`ir_processes_${method.value}.csv`,
    ['PID', '用户', 'CPU%', 'MEM%', 'RSS_KB', '状态', '线程数', 'PPID', '风险', '命令行'],
    (items.value?.processes || []).map((p: any) => [p.pid, p.user, p.pcpu, p.pmem, p.rss_kb, p.state, p.nlwp, p.ppid, (p.risks || []).join(';'), p.cmdline]))
}
</script>

<template>
  <div class="space-y-3">
    <div class="flex items-center gap-2 flex-wrap">
      <n-radio-group v-model:value="method" size="small">
        <n-radio-button value="ps">ps</n-radio-button>
        <n-radio-button value="top">top</n-radio-button>
        <n-radio-button value="proc">/proc</n-radio-button>
      </n-radio-group>
      <n-button size="small" type="primary" :loading="store.loading === 'processes'"
        :disabled="!session.connected" @click="doCollect">
        {{ d?.method === method ? '重新采集' : '采集（当前方式）' }}
      </n-button>
      <n-input v-model:value="keyword" size="small" placeholder="搜索 PID/用户/命令…" clearable class="!w-52" />
      <div class="flex items-center gap-1 text-xs text-ir-dim">
        <n-switch v-model:value="onlyRisk" size="small" /> 仅风险项
      </div>
      <div class="flex-1"></div>
      <span v-if="d" class="text-ir-dim text-xs mono">方式 {{ d.method }} · {{ d.collected_at.replace('T', ' ').slice(0, 19) }} · {{ items?.processes?.length ?? 0 }} 进程</span>
      <n-button v-if="items?.processes" size="tiny" quaternary @click="exportProcs">导出 CSV</n-button>
    </div>

    <n-alert v-if="items?.hidden_pids?.length" type="error" size="small">
      ⚠ 疑似隐藏进程：/proc 中存在但 ps 不可见的 PID —
      <span class="mono">{{ items.hidden_pids.join(', ') }}</span>
      （常见于用户态隐藏手法，建议 proc 方式核对 cmdline 与 exe）
    </n-alert>
    <n-alert v-for="(w, i) in d?.warnings || []" :key="i" type="warning" size="small">{{ w }}</n-alert>

    <template v-if="!d">
      <n-empty v-if="!session.connected" description="请先建立 SSH 连接" class="py-16" />
      <n-empty v-else description="点击「采集」获取进程与线程清单（支持 ps / top / /proc 三种方式）" class="py-16" />
    </template>

    <n-data-table v-else :columns="[expandCol, ...procCols]" :data="procs" size="small"
      :row-class-name="(r: any) => r.risk_level ? `row-${r.risk_level}` : ''"
      :pagination="procs.length > 50 ? { pageSize: 50 } : false" :max-height="560" virtual-scroll
      :row-key="(r: any) => r.pid" />
  </div>
</template>
