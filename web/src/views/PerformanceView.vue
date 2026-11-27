<script setup lang="ts">
import { ref, computed, h, onUnmounted } from 'vue'
import {
  NButton, NDataTable, NAlert, NEmpty, NTabs, NTabPane, NStatistic, NTag,
  useMessage, type DataTableColumns,
} from 'naive-ui'
import { useSession, useCollected, fmtKb } from '../stores'

const session = useSession()
const store = useCollected()
const message = useMessage()
const sortBy = ref<'pcpu' | 'pmem'>('pcpu')

async function doCollect() {
  try {
    await Promise.all([
      store.collect('system_info'),
      store.collect('processes'),
    ])
    message.success('性能数据采集完成')
  } catch (e: any) {
    message.error(`采集失败：${e.message}`)
  }
}

const sys = computed(() => store.get('system_info')?.items)
const procData = computed(() => store.get('processes')?.items)

const memPct = computed(() => {
  const m = sys.value?.memory
  if (!m?.total_mb) return 0
  return Math.round((m.used_mb / m.total_mb) * 100)
})

const topProcs = computed(() => {
  const list = [...(procData.value?.processes || [])]
  list.sort((a, b) => (b[sortBy.value] ?? 0) - (a[sortBy.value] ?? 0))
  return list.slice(0, 30)
})

const cols: DataTableColumns<any> = [
  { title: 'PID', key: 'pid', width: 75, className: 'mono' },
  { title: '用户', key: 'user', width: 90, className: 'mono' },
  {
    title: 'CPU%', key: 'pcpu', width: 90, sorter: (a, b) => a.pcpu - b.pcpu, className: 'mono',
    render: (r) => h('span', { class: r.pcpu > 80 ? 'text-ir-red font-semibold' : (r.pcpu > 30 ? 'text-ir-orange' : '') }, r.pcpu?.toFixed?.(1) ?? r.pcpu),
  },
  {
    title: 'MEM%', key: 'pmem', width: 80, sorter: (a, b) => a.pmem - b.pmem, className: 'mono',
    render: (r) => h('span', { class: r.pmem > 50 ? 'text-ir-orange' : '' }, r.pmem),
  },
  { title: 'RSS', key: 'rss_kb', width: 85, render: (r) => fmtKb(r.rss_kb) },
  { title: '线程', key: 'nlwp', width: 60 },
  { title: '命令行', key: 'cmdline', className: 'mono', ellipsis: { tooltip: true } },
]

// 简易持续采样（M2 将升级为 ECharts 趋势图）
const sampling = ref(false)
const samples = ref<{ t: string; load: number }[]>([])
let timer: any = null

function toggleSampling() {
  sampling.value = !sampling.value
  if (sampling.value) {
    timer = setInterval(async () => {
      try {
        const r = await store.collect('system_info')
        const l1 = parseFloat((r.items.loadavg || '0').split(' ')[0])
        samples.value.push({ t: new Date().toLocaleTimeString(), load: l1 })
        if (samples.value.length > 60) samples.value.shift()
      } catch { /* 忽略采样错误 */ }
    }, 5000)
  } else {
    clearInterval(timer)
  }
}
onUnmounted(() => timer && clearInterval(timer))
</script>

<template>
  <div class="space-y-3">
    <div class="flex items-center gap-2 flex-wrap">
      <n-button size="small" type="primary" :loading="store.loading === 'system_info'"
        :disabled="!session.connected" @click="doCollect">
        {{ sys ? '重新采集' : '采集性能数据' }}
      </n-button>
      <n-button size="small" :type="sampling ? 'warning' : 'default'" @click="toggleSampling">
        {{ sampling ? '停止负载采样 (5s)' : '持续采样负载' }}
      </n-button>
      <div class="flex-1"></div>
      <n-tabs v-model:value="sortBy" type="segment" size="small" class="!w-44">
        <n-tab-pane name="pcpu" tab="按 CPU" />
        <n-tab-pane name="pmem" tab="按内存" />
      </n-tabs>
    </div>

    <n-alert v-for="(w, i) in store.get('system_info')?.warnings || []" :key="i" type="warning" size="small">{{ w }}</n-alert>

    <template v-if="!sys">
      <n-empty v-if="!session.connected" description="请先建立 SSH 连接" class="py-16" />
      <n-empty v-else description="点击「采集性能数据」获取主机与进程性能概况" class="py-16" />
    </template>

    <template v-else>
      <!-- 主机级卡片 -->
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div class="panel p-4">
          <n-statistic label="CPU 核心">
            <span class="text-ir-accent">{{ sys.cpu_cores }}</span>
          </n-statistic>
          <div class="text-ir-dim text-xs mt-1 mono">负载 {{ (sys.loadavg || '').split(' ').slice(0, 3).join(' / ') }}</div>
        </div>
        <div class="panel p-4">
          <n-statistic label="内存">
            <span :class="memPct > 85 ? 'text-ir-red' : 'text-ir-accent'">{{ memPct }}%</span>
          </n-statistic>
          <div class="text-ir-dim text-xs mt-1 mono">{{ sys.memory?.used_mb }} / {{ sys.memory?.total_mb }} MB</div>
        </div>
        <div class="panel p-4">
          <n-statistic label="运行时长">
            <span class="text-ir-green text-sm">{{ (sys.uptime?.pretty || '').replace(/^up\s+/i, '') || '-' }}</span>
          </n-statistic>
          <div class="text-ir-dim text-xs mt-1 mono">{{ sys.uptime?.loadavg }}</div>
        </div>
        <div class="panel p-4">
          <n-statistic label="内核">
            <span class="text-ir-fg text-xs mono">{{ (sys.kernel || '').split(' ').slice(0, 3).join(' ') }}</span>
          </n-statistic>
          <div class="text-ir-dim text-xs mt-1 truncate mono">{{ sys.os }}</div>
        </div>
      </div>

      <!-- 磁盘 -->
      <div class="panel p-3">
        <div class="text-ir-dim text-xs mb-2">磁盘使用</div>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-2">
          <div v-for="dsk in sys.disks || []" :key="dsk.mount" class="flex items-center gap-2 text-xs mono">
            <span class="w-40 truncate" :title="dsk.filesystem">{{ dsk.mount }}</span>
            <div class="flex-1 h-1.5 bg-ir-border rounded overflow-hidden">
              <div class="h-full rounded" :class="parseInt(dsk.use_pct) > 85 ? 'bg-ir-red' : 'bg-ir-accent'"
                :style="{ width: dsk.use_pct }"></div>
            </div>
            <span class="w-24 text-right text-ir-dim">{{ dsk.used }}/{{ dsk.size }} ({{ dsk.use_pct }})</span>
          </div>
        </div>
      </div>

      <!-- 采样记录 -->
      <div v-if="samples.length" class="panel p-3">
        <div class="text-ir-dim text-xs mb-2">最近负载采样（1min loadavg，每 5s）</div>
        <div class="flex items-end gap-px h-16">
          <div v-for="(s, i) in samples" :key="i" class="flex-1 bg-ir-accent/60 rounded-t"
            :style="{ height: Math.min(100, (s.load / Math.max(1, sys.cpu_cores)) * 100) + '%' }"
            :title="`${s.t} load=${s.load}`"></div>
        </div>
      </div>

      <!-- 进程 TOP 榜 -->
      <div class="panel p-3">
        <div class="text-ir-dim text-xs mb-2">
          进程 TOP 30（{{ sortBy === 'pcpu' ? 'CPU' : '内存' }} 排序）· 线程明细请至「进程与线程」页签展开
        </div>
        <n-data-table :columns="cols" :data="topProcs" size="small" :max-height="420" virtual-scroll />
        <div v-if="!procData" class="text-ir-orange text-xs mt-2">
          进程级数据未采集（主机概览来自连接时快照），点击上方按钮采集最新数据
        </div>
      </div>
    </template>
  </div>
</template>
