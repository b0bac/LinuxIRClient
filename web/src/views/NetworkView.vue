<script setup lang="ts">
import { ref, computed, h } from 'vue'
import {
  NButton, NDataTable, NInput, NAlert, NEmpty, NTag,
  NRadioGroup, NRadioButton, useMessage, type DataTableColumns,
} from 'naive-ui'
import { useSession, useCollected, exportCsv } from '../stores'
import RiskBadge from '../components/RiskBadge.vue'

const session = useSession()
const store = useCollected()
const message = useMessage()
const keyword = ref('')
const method = ref('ss')
const view = ref('listen')

async function doCollect() {
  try {
    await store.collect('network', method.value)
    message.success(`网络数据采集完成（${method.value} 方式）`)
  } catch (e: any) {
    message.error(`采集失败：${e.message}`)
  }
}

const d = computed(() => store.get('network'))
const items = computed(() => d.value?.items)

const conns = computed(() => {
  let list = items.value?.connections || []
  if (view.value === 'listen') list = list.filter((c: any) => c.state === 'LISTEN')
  else if (view.value === 'estab') list = list.filter((c: any) => c.state === 'ESTABLISHED')
  if (keyword.value) {
    const k = keyword.value.toLowerCase()
    list = list.filter((c: any) =>
      `${c.lip}:${c.lport}`.includes(k) || `${c.rip}:${c.rport}`.includes(k) ||
      (c.process || '').toLowerCase().includes(k) || c.state?.toLowerCase().includes(k))
  }
  return list
})

const cols: DataTableColumns<any> = [
  { title: '协议', key: 'proto', width: 60, className: 'mono' },
  {
    title: '状态', key: 'state', width: 110,
    render: (r) => h(NTag, {
      size: 'tiny', bordered: false,
      type: r.state === 'LISTEN' ? 'success' : r.state === 'ESTABLISHED' ? 'info' : 'default',
    }, { default: () => r.state }),
  },
  {
    title: '本地地址', key: 'local', width: 220, className: 'mono',
    render: (r) => `${r.lip}:${r.lport}`,
    sorter: (a, b) => a.lport - b.lport,
  },
  {
    title: '远端地址', key: 'remote', width: 220, className: 'mono',
    render: (r) => (r.state === 'LISTEN' || r.state === 'UNCONN') && (r.rport === 0 || r.rip === '0.0.0.0') ? '*' : `${r.rip}:${r.rport}`,
  },
  {
    title: '进程', key: 'process', width: 160, className: 'mono',
    render: (r) => h('span', { class: r.pid ? 'text-ir-fg' : 'text-ir-dim' }, r.pid ? `${r.process} (${r.pid})` : (r.process || '-')),
  },
  { title: '风险', key: 'risk', width: 80, render: (r) => h(RiskBadge, { level: r.risk_level, risks: r.risks }) },
]

function exportConns() {
  exportCsv(`ir_network_${method.value}.csv`,
    ['协议', '状态', '本地地址', '远端地址', '进程', 'PID', '风险'],
    (items.value?.connections || []).map((c: any) => [c.proto, c.state, `${c.lip}:${c.lport}`, `${c.rip}:${c.rport}`, c.process, c.pid ?? '-', (c.risks || []).join(';')]))
}
</script>

<template>
  <div class="space-y-3">
    <div class="flex items-center gap-2 flex-wrap">
      <n-radio-group v-model:value="method" size="small">
        <n-radio-button value="ss">ss</n-radio-button>
        <n-radio-button value="netstat">netstat</n-radio-button>
        <n-radio-button value="proc">/proc</n-radio-button>
      </n-radio-group>
      <n-button size="small" type="primary" :loading="store.loading === 'network'"
        :disabled="!session.connected" @click="doCollect">
        {{ d?.method === method ? '重新采集' : '采集（当前方式）' }}
      </n-button>
      <n-radio-group v-model:value="view" size="small">
        <n-radio-button value="listen">监听端口</n-radio-button>
        <n-radio-button value="estab">已建立</n-radio-button>
        <n-radio-button value="all">全部</n-radio-button>
      </n-radio-group>
      <n-input v-model:value="keyword" size="small" placeholder="搜索地址/端口/进程…" clearable class="!w-48" />
      <div class="flex-1"></div>
      <span v-if="d" class="text-ir-dim text-xs mono">方式 {{ d.method }} · {{ d.collected_at.replace('T', ' ').slice(0, 19) }} · {{ items?.connections?.length ?? 0 }} 条</span>
      <n-button v-if="items?.connections" size="tiny" quaternary @click="exportConns">导出 CSV</n-button>
    </div>

    <n-alert v-for="(w, i) in d?.warnings || []" :key="i" type="warning" size="small">{{ w }}</n-alert>

    <template v-if="!d">
      <n-empty v-if="!session.connected" description="请先建立 SSH 连接" class="py-16" />
      <n-empty v-else description="点击「采集」获取网络连接情况（支持 ss / netstat / /proc 三种方式）" class="py-16" />
    </template>

    <n-data-table v-else :columns="cols" :data="conns" size="small"
      :row-class-name="(r: any) => r.risk_level ? `row-${r.risk_level}` : ''"
      :pagination="conns.length > 50 ? { pageSize: 50 } : false" :max-height="560" virtual-scroll />
  </div>
</template>
