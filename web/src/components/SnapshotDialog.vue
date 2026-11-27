<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import {
  NModal, NCard, NButton, NTag, NPopconfirm, NInput, NAlert,
  NRadioGroup, NRadioButton, useMessage,
} from 'naive-ui'
import { api } from '../api'
import { useSession } from '../stores'

const show = defineModel<boolean>('show', { default: false })
const session = useSession()
const message = useMessage()

const snaps = ref<any[]>([])
const creating = ref(false)
const snapName = ref('')
const onlyThisHost = ref(true)
const hostFilter = computed({
  get: () => (onlyThisHost.value ? 'y' : 'n'),
  set: (v: string) => { onlyThisHost.value = v === 'y' },
})
const selA = ref<number | null>(null)
const selB = ref<number | null>(null)
const diff = ref<any>(null)
const diffLoading = ref(false)
const diffModule = ref('processes')

const MODULE_NAMES: Record<string, string> = {
  processes: '进程', users: '账号', network_listen: '监听端口', cron: '计划任务',
  startup_services: '服务', startup_files: '启动文件', files: '近 N 天文件',
}

watch(show, (v) => { if (v) load() })
watch(onlyThisHost, () => load())

async function load() {
  try {
    const host = onlyThisHost.value && session.label ? session.label : undefined
    snaps.value = (await api.listSnapshots(host)).items
  } catch (e: any) { message.error(e.message) }
}

async function createSnapshot() {
  creating.value = true
  diff.value = null
  try {
    const r = await api.createSnapshot(snapName.value)
    message.success(`快照 #${r.id} 已创建（${r.modules.length} 模块）${r.warnings.length ? '；部分模块异常：' + r.warnings.join('；') : ''}`)
    snapName.value = ''
    await load()
  } catch (e: any) { message.error(`快照创建失败：${e.message}`) } finally { creating.value = false }
}

async function removeSnap(id: number) {
  try {
    await api.deleteSnapshot(id)
    if (selA.value === id) selA.value = null
    if (selB.value === id) selB.value = null
    await load()
  } catch (e: any) { message.error(e.message) }
}

function toggle(which: 'a' | 'b', id: number) {
  if (which === 'a') selA.value = selA.value === id ? null : id
  else selB.value = selB.value === id ? null : id
}

function openReport(id: number) {
  window.open(api.reportUrl(id, 'html'))
}

watch([selA, selB], async ([a, b]) => {
  diff.value = null
  if (a && b && a !== b) {
    diffLoading.value = true
    try {
      diff.value = await api.diffSnapshots(a, b)
      const mods = Object.keys(diff.value.diff || {})
      if (mods.length && !mods.includes(diffModule.value)) diffModule.value = mods[0]
    } catch (e: any) { message.error(e.message) } finally { diffLoading.value = false }
  }
})

const diffSummary = computed(() => Object.entries(diff.value?.summary || {}))
const diffData = computed(() => diff.value?.diff?.[diffModule.value])

function labelOf(r: any): string {
  if (diffModule.value === 'processes') return `[${r.pid}] ${r.cmdline}`
  if (diffModule.value === 'users') return `${r.name} (uid=${r.uid})`
  if (diffModule.value === 'network_listen') return `${r.proto} ${r.lip}:${r.lport} ${r.process}`
  if (diffModule.value === 'cron') return `${r.source}: ${r.command}`
  if (diffModule.value === 'startup_services') return `${r.unit} (${r.state}${r.running ? ',运行' : ''})`
  return r.path || r.command || JSON.stringify(r).slice(0, 120)
}

function sumOf(mod: string, kind: 'added' | 'removed' | 'changed'): number {
  return diff.value?.summary?.[mod]?.[kind] ?? 0
}
</script>

<template>
  <n-modal v-model:show="show">
    <n-card class="!w-[980px] !max-w-[95vw]" title="快照与对比（处置前后验证）" :bordered="false" size="small" closable @close="show = false">
      <!-- 创建 -->
      <div class="flex items-center gap-2 mb-3 flex-wrap">
        <n-input v-model:value="snapName" size="small" placeholder="快照名称（如：处置前）" class="!w-44" />
        <n-button size="small" type="primary" :loading="creating" :disabled="!session.connected" @click="createSnapshot">
          {{ creating ? '采集中（约 1-3 分钟）…' : '创建快照（采集全部模块）' }}
        </n-button>
        <span v-if="!session.connected" class="text-xs text-ir-orange">需先连接主机</span>
        <div class="flex-1"></div>
        <div class="flex items-center gap-1 text-xs text-ir-dim">
          <n-radio-group v-model:value="hostFilter" size="small">
            <n-radio-button value="y">仅当前主机</n-radio-button>
            <n-radio-button value="n">全部主机</n-radio-button>
          </n-radio-group>
        </div>
      </div>

      <!-- 快照列表 -->
      <div class="mb-2 text-xs text-ir-dim">
        点击行内 A / B 选择两个快照对比（如 A=处置前、B=处置后）。
        当前 A: <span class="text-ir-accent mono">{{ selA ?? '-' }}</span> · B: <span class="text-ir-accent mono">{{ selB ?? '-' }}</span>
      </div>
      <div class="panel overflow-hidden">
        <table class="w-full text-xs">
          <thead class="text-ir-dim border-b border-ir-border">
            <tr>
              <th class="py-1.5 px-2 w-24 text-left">对比选择</th>
              <th class="py-1.5 px-2 w-12 text-left">#</th>
              <th class="py-1.5 px-2 text-left">主机</th>
              <th class="py-1.5 px-2 w-36 text-left">名称</th>
              <th class="py-1.5 px-2 w-36 text-left">时间</th>
              <th class="py-1.5 px-2 w-20 text-left">大小</th>
              <th class="py-1.5 px-2 w-12"></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in snaps" :key="r.id" class="border-b border-ir-border/40 hover:bg-ir-panel2">
              <td class="py-1.5 px-2">
                <n-button size="tiny" :type="selA === r.id ? 'primary' : 'default'" @click="toggle('a', r.id)">A</n-button>
                <n-button size="tiny" class="ml-1" :type="selB === r.id ? 'primary' : 'default'" @click="toggle('b', r.id)">B</n-button>
                <n-button size="tiny" class="ml-1" quaternary title="导出 HTML 报告（可打印 PDF）"
                  @click="openReport(r.id)">报告</n-button>
              </td>
              <td class="py-1.5 px-2 mono">{{ r.id }}</td>
              <td class="py-1.5 px-2 mono truncate max-w-[180px]" :title="r.host">{{ r.host }}</td>
              <td class="py-1.5 px-2 truncate">{{ r.name || '-' }}</td>
              <td class="py-1.5 px-2 mono">{{ r.created_at.replace('T', ' ').slice(0, 19) }}</td>
              <td class="py-1.5 px-2">{{ (r.size / 1024).toFixed(0) }} KB</td>
              <td class="py-1.5 px-2">
                <n-popconfirm @positive-click="removeSnap(r.id)">
                  <template #trigger><n-button size="tiny" quaternary type="error">删</n-button></template>
                  删除该快照？
                </n-popconfirm>
              </td>
            </tr>
            <tr v-if="!snaps.length"><td colspan="7" class="py-4 text-center text-ir-dim">暂无快照</td></tr>
          </tbody>
        </table>
      </div>

      <!-- diff 结果 -->
      <n-alert v-if="diffLoading" type="info" size="small" class="mt-3">对比计算中…</n-alert>
      <template v-else-if="diff">
        <div class="flex flex-wrap gap-2 mt-4 mb-2">
          <n-tag v-for="[mod] in diffSummary" :key="mod" size="small" :bordered="false">
            {{ MODULE_NAMES[mod] || mod }}:
            <span class="text-ir-red">+{{ sumOf(mod, 'added') }}</span> /
            <span class="text-ir-green">-{{ sumOf(mod, 'removed') }}</span> /
            <span class="text-ir-orange">~{{ sumOf(mod, 'changed') }}</span>
          </n-tag>
        </div>
        <n-radio-group v-model:value="diffModule" size="small" class="flex-wrap">
          <n-radio-button v-for="[mod] in diffSummary" :key="mod" :value="mod">
            {{ MODULE_NAMES[mod] || mod }}
          </n-radio-button>
        </n-radio-group>
        <div v-if="diffData" class="mt-2">
          <div class="grid grid-cols-1 lg:grid-cols-3 gap-3">
            <div class="panel p-2">
              <div class="text-xs mb-1 text-ir-red">● 新增（B 有 A 无 · 重点排查）{{ diffData.added.length }}</div>
              <div class="max-h-56 overflow-auto text-xs mono space-y-0.5">
                <div v-for="(r, i) in diffData.added" :key="i" class="truncate row-high px-1 rounded" :title="labelOf(r)">{{ labelOf(r) }}</div>
                <div v-if="!diffData.added.length" class="text-ir-dim">无</div>
              </div>
            </div>
            <div class="panel p-2">
              <div class="text-xs mb-1 text-ir-green">● 消失（A 有 B 无 · 处置验证）{{ diffData.removed.length }}</div>
              <div class="max-h-56 overflow-auto text-xs mono space-y-0.5">
                <div v-for="(r, i) in diffData.removed" :key="i" class="truncate px-1 rounded" style="background: rgba(52,211,153,.08)" :title="labelOf(r)">{{ labelOf(r) }}</div>
                <div v-if="!diffData.removed.length" class="text-ir-dim">无</div>
              </div>
            </div>
            <div class="panel p-2">
              <div class="text-xs mb-1 text-ir-orange">● 变更（关键字段变化）{{ diffData.changed.length }}</div>
              <div class="max-h-56 overflow-auto text-xs mono space-y-0.5">
                <div v-for="(c, i) in diffData.changed" :key="i" class="truncate px-1 rounded row-medium" :title="`${c.key}: ${JSON.stringify(c.before)} → ${JSON.stringify(c.after)}`">
                  {{ c.key }}
                </div>
                <div v-if="!diffData.changed.length" class="text-ir-dim">无</div>
              </div>
            </div>
          </div>
        </div>
      </template>
    </n-card>
  </n-modal>
</template>
