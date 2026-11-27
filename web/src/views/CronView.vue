<script setup lang="ts">
import { ref, computed, h } from 'vue'
import {
  NButton, NDataTable, NInput, NAlert, NEmpty, NSwitch, NTag,
  useMessage, type DataTableColumns,
} from 'naive-ui'
import { useSession, useCollected, exportCsv } from '../stores'
import RiskBadge from '../components/RiskBadge.vue'

const session = useSession()
const store = useCollected()
const message = useMessage()
const keyword = ref('')
const onlyRisk = ref(false)

async function doCollect() {
  try {
    await store.collect('cron')
    message.success('计划任务采集完成')
  } catch (e: any) { message.error(`采集失败：${e.message}`) }
}

const d = computed(() => store.get('cron'))
const items = computed(() => d.value?.items)

const entries = computed(() => {
  let list = items.value?.entries || []
  if (keyword.value) {
    const k = keyword.value.toLowerCase()
    list = list.filter((e: any) => e.command.toLowerCase().includes(k) || e.source.toLowerCase().includes(k))
  }
  if (onlyRisk.value) list = list.filter((e: any) => e.risk_level)
  return list
})

const cols: DataTableColumns<any> = [
  {
    title: '来源', key: 'source', width: 190, className: 'mono',
    render: (r) => h(NTag, { size: 'tiny', bordered: false, type: r.source.startsWith('crontab') ? 'info' : 'default' },
      { default: () => r.source }),
  },
  { title: '调度', key: 'schedule', width: 180, className: 'mono' },
  { title: '执行身份', key: 'run_as', width: 80, className: 'mono' },
  { title: '风险', key: 'risk', width: 85, render: (r) => h(RiskBadge, { level: r.risk_level, risks: r.risks }) },
  { title: '命令', key: 'command', className: 'mono', ellipsis: { tooltip: true } },
]

function exportCron() {
  exportCsv('ir_cron.csv', ['来源', '调度', '执行身份', '风险', '命令'],
    (items.value?.entries || []).map((e: any) => [e.source, e.schedule, e.run_as, (e.risks || []).join(';'), e.command]))
}
</script>

<template>
  <div class="space-y-3">
    <div class="flex items-center gap-2 flex-wrap">
      <n-button size="small" type="primary" :loading="store.loading === 'cron'"
        :disabled="!session.connected" @click="doCollect">
        {{ d ? '重新采集' : '一键采集' }}
      </n-button>
      <n-input v-model:value="keyword" size="small" placeholder="搜索命令/来源…" clearable class="!w-56" />
      <div class="flex items-center gap-1 text-xs text-ir-dim">
        <n-switch v-model:value="onlyRisk" size="small" /> 仅风险项
      </div>
      <div class="flex-1"></div>
      <span v-if="items" class="text-ir-dim text-xs mono">
        {{ items.total }} 条 · <span class="text-ir-red">{{ items.high_risk_count }} 高危</span> · {{ d!.collected_at.replace('T', ' ').slice(0, 19) }}
      </span>
      <n-button v-if="items?.entries?.length" size="tiny" quaternary @click="exportCron">导出 CSV</n-button>
    </div>

    <n-alert v-for="(w, i) in d?.warnings || []" :key="i" type="warning" size="small">{{ w }}</n-alert>

    <template v-if="!d">
      <n-empty v-if="!session.connected" description="请先建立 SSH 连接" class="py-16" />
      <n-empty v-else description="采集计划任务：用户 crontab、/etc/crontab、cron.d、周期目录、at、anacron、systemd timer" class="py-16" />
    </template>

    <template v-else>
      <div v-if="!items?.entries?.length" class="text-ir-dim text-xs py-4">未发现计划任务条目</div>
      <n-data-table v-else :columns="cols" :data="entries" size="small"
        :row-class-name="(r: any) => r.risk_level ? `row-${r.risk_level}` : ''"
        :pagination="entries.length > 50 ? { pageSize: 50 } : false" :max-height="560" virtual-scroll />
    </template>
  </div>
</template>
