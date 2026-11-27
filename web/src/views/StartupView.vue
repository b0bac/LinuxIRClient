<script setup lang="ts">
import { ref, computed, h } from 'vue'
import {
  NButton, NDataTable, NAlert, NEmpty, NTabs, NTabPane, NTag, NCollapse, NCollapseItem,
  useMessage, type DataTableColumns,
} from 'naive-ui'
import { useSession, useCollected, exportCsv } from '../stores'
import RiskBadge from '../components/RiskBadge.vue'

const session = useSession()
const store = useCollected()
const message = useMessage()
const sub = ref('services')

async function doCollect() {
  try {
    await store.collect('startup')
    message.success('启动项采集完成')
  } catch (e: any) { message.error(`采集失败：${e.message}`) }
}

const d = computed(() => store.get('startup'))
const items = computed(() => d.value?.items)

const svcCols: DataTableColumns<any> = [
  { title: '服务单元', key: 'unit', className: 'mono', ellipsis: { tooltip: true } },
  { title: '开机自启', key: 'enabled', width: 90, render: (r) => r.enabled ? '是' : '否' },
  {
    title: '运行中', key: 'running', width: 80,
    render: (r) => h(NTag, { size: 'tiny', bordered: false, type: r.running ? 'success' : 'default' },
      { default: () => r.running ? '运行中' : '未运行' }),
  },
  { title: '状态', key: 'state', width: 100, render: (r) => r.state },
]

const timerCols: DataTableColumns<any> = [
  { title: 'Timer 单元', key: 'unit', className: 'mono' },
  { title: '下次触发', key: 'next', width: 260 },
  { title: '激活的服务', key: 'activates', className: 'mono' },
]

function exportServices() {
  exportCsv('ir_startup_services.csv', ['服务单元', '开机自启', '运行中', '状态'],
    (items.value?.services || []).map((s: any) => [s.unit, s.enabled ? '是' : '否', s.running ? '是' : '否', s.state]))
}
</script>

<template>
  <div class="space-y-3">
    <div class="flex items-center gap-2 flex-wrap">
      <n-button size="small" type="primary" :loading="store.loading === 'startup'"
        :disabled="!session.connected" @click="doCollect">
        {{ d ? '重新采集' : '一键采集' }}
      </n-button>
      <div class="flex-1"></div>
      <span v-if="items" class="text-ir-dim text-xs mono">
        {{ items.services_total }} 服务（{{ items.enabled_running }} 自启且运行）· {{ (items.timers || []).length }} timers ·
        {{ Object.values(items.file_groups || {}).reduce((s: number, l: any) => s + l.length, 0) }} 启动文件
      </span>
      <n-button v-if="items" size="tiny" quaternary @click="exportServices">导出服务 CSV</n-button>
    </div>

    <n-alert v-for="(w, i) in d?.warnings || []" :key="i" type="warning" size="small">{{ w }}</n-alert>

    <template v-if="!d">
      <n-empty v-if="!session.connected" description="请先建立 SSH 连接" class="py-16" />
      <n-empty v-else description="采集启动项：systemd 服务/timer、rc.local、init.d、profile 系、ld.so.preload、udev、桌面自启" class="py-16" />
    </template>

    <n-tabs v-else v-model:value="sub" type="line" size="small" animated>
      <n-tab-pane name="services" :tab="`systemd 服务 (${items?.services_total ?? 0})`">
        <n-data-table :columns="svcCols" :data="items?.services || []" size="small"
          :pagination="{ pageSize: 30 }" :max-height="540" virtual-scroll />
      </n-tab-pane>

      <n-tab-pane name="timers" :tab="`systemd timer (${(items?.timers || []).length})`">
        <n-alert v-if="!(items?.timers || []).length" type="default" size="small">无 timer 或无 systemd</n-alert>
        <n-data-table :columns="timerCols" :data="items?.timers || []" size="small" :max-height="540" />
      </n-tab-pane>

      <n-tab-pane name="files" :tab="`启动文件 (${Object.values(items?.file_groups || {}).reduce((s: number, l: any) => s + l.length, 0)})`">
        <n-collapse>
          <n-collapse-item v-for="(lst, group) in items?.file_groups || {}" :key="group" :name="String(group)">
            <template #header>
              <span class="text-xs">
                <span class="text-ir-accent">{{ group }}</span>
                <span class="text-ir-dim"> · {{ (lst as any[]).length }} 项</span>
                <n-tag v-if="(lst as any[]).some((e: any) => e.risk_level === 'high')" size="tiny" type="error" :bordered="false" class="ml-2">含高危</n-tag>
              </span>
            </template>
            <div v-for="e in (lst as any[])" :key="e.path" class="panel p-2 mb-2">
              <div class="flex items-center gap-2 text-xs flex-wrap">
                <RiskBadge :level="e.risk_level" :risks="e.risks" />
                <span class="mono text-ir-fg break-all">{{ e.path }}</span>
                <n-tag size="tiny" :bordered="false" class="mono">{{ e.mode }}</n-tag>
                <span class="text-ir-dim mono">{{ e.owner }}</span>
                <span class="text-ir-dim">{{ e.mtime }}</span>
                <span v-if="e.symlink_target" class="text-ir-dim mono">→ {{ e.symlink_target }}</span>
              </div>
              <div v-if="e.content" class="code-block mt-1 max-h-56 overflow-auto">{{ e.content }}</div>
            </div>
          </n-collapse-item>
        </n-collapse>
      </n-tab-pane>
    </n-tabs>
  </div>
</template>
