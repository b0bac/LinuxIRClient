<script setup lang="ts">
import { ref, computed, h, onMounted } from 'vue'
import {
  NButton, NDataTable, NInput, NInputNumber, NAlert, NEmpty,
  NSwitch, NCollapse, NCollapseItem, NTag, NRadioGroup, NRadioButton,
  useMessage, type DataTableColumns,
} from 'naive-ui'
import { api } from '../api'
import { useSession, useCollected, exportCsv } from '../stores'
import RiskBadge from '../components/RiskBadge.vue'

const session = useSession()
const store = useCollected()
const message = useMessage()
const method = ref('cmd')
const keyword = ref('')
const onlyRisk = ref(false)
const days = ref(7)
const dirsText = ref('')
const showDirs = ref(false)
const savingPrefs = ref(false)

onMounted(async () => {
  try {
    const p = await api.preferences()
    days.value = p.file_scan_days ?? 7
    dirsText.value = (p.file_scan_dirs || []).join('\n')
  } catch { /* 忽略 */ }
})

async function savePrefs() {
  savingPrefs.value = true
  try {
    const dirs = dirsText.value.split('\n').map((s) => s.trim()).filter(Boolean)
    const p = await api.setPreferences({ file_scan_dirs: dirs, file_scan_days: days.value })
    dirsText.value = (p.file_scan_dirs || []).join('\n')
    message.success('扫描偏好已保存（下次采集生效）')
  } catch (e: any) { message.error(e.message) } finally { savingPrefs.value = false }
}

async function doCollect() {
  try {
    await savePrefsSilent()
    await store.collect('files', method.value)
    message.success(`文件扫描完成（${method.value === 'cmd' ? '命令模式·无痕' : '脚本模式·并发'}）`)
  } catch (e: any) { message.error(`采集失败：${e.message}`) }
}

async function savePrefsSilent() {
  const dirs = dirsText.value.split('\n').map((s) => s.trim()).filter(Boolean)
  if (!dirs.length) return
  try { await api.setPreferences({ file_scan_dirs: dirs, file_scan_days: days.value }) } catch { /* 静默 */ }
}

const d = computed(() => store.get('files'))
const items = computed(() => d.value?.items)

const files = computed(() => {
  let list = items.value?.files || []
  if (keyword.value) {
    const k = keyword.value.toLowerCase()
    list = list.filter((f: any) => f.path.toLowerCase().includes(k) || f.owner.includes(keyword.value))
  }
  if (onlyRisk.value) list = list.filter((f: any) => f.risk_level)
  return list
})

function fmtSize(b: number) {
  if (b > 1024 * 1024) return (b / 1024 / 1024).toFixed(1) + ' MB'
  if (b > 1024) return (b / 1024).toFixed(1) + ' KB'
  return b + ' B'
}

const cols: DataTableColumns<any> = [
  { title: '修改时间', key: 'mtime', width: 150, sorter: (a, b) => a.mtime_epoch - b.mtime_epoch },
  { title: '大小', key: 'size', width: 85, render: (r) => fmtSize(r.size), sorter: (a, b) => a.size - b.size },
  { title: '属主', key: 'owner', width: 90, className: 'mono' },
  { title: '权限', key: 'mode', width: 80, className: 'mono' },
  { title: '风险', key: 'risk', width: 85, render: (r) => h(RiskBadge, { level: r.risk_level, risks: r.risks }) },
  { title: '路径', key: 'path', className: 'mono', ellipsis: { tooltip: true } },
]

function exportFiles() {
  exportCsv('ir_files.csv',
    ['修改时间', '大小', '属主', '权限', '风险', '路径'],
    (items.value?.files || []).map((f: any) => [f.mtime, f.size, f.owner, f.mode, (f.risks || []).join(';'), f.path]))
}
</script>

<template>
  <div class="space-y-3">
    <div class="flex items-center gap-2 flex-wrap">
      <n-radio-group v-model:value="method" size="small">
        <n-radio-button value="cmd">命令(无痕)</n-radio-button>
        <n-radio-button value="script">脚本(并发)</n-radio-button>
      </n-radio-group>
      <n-button size="small" type="primary" :loading="store.loading === 'files'"
        :disabled="!session.connected" @click="doCollect">
        {{ d ? '重新扫描' : '开始扫描' }}
      </n-button>
      <div class="flex items-center gap-1 text-xs text-ir-dim">近
        <n-input-number v-model:value="days" size="tiny" :min="1" :max="30" class="!w-16" /> 天
      </div>
      <n-input v-model:value="keyword" size="small" placeholder="搜索路径/属主…" clearable class="!w-56" />
      <div class="flex items-center gap-1 text-xs text-ir-dim">
        <n-switch v-model:value="onlyRisk" size="small" /> 仅风险项
      </div>
      <n-button size="small" quaternary @click="showDirs = !showDirs">目录集</n-button>
      <div class="flex-1"></div>
      <span v-if="items" class="text-ir-dim text-xs mono">
        共 {{ items.total }} 文件 · <span class="text-ir-red">{{ items.high_risk_count }} 高危</span> · {{ d!.collected_at.replace('T', ' ').slice(0, 19) }}
      </span>
      <n-button v-if="items?.files?.length" size="tiny" quaternary @click="exportFiles">导出 CSV</n-button>
    </div>

    <n-collapse v-if="showDirs" class="panel px-3">
      <n-collapse-item title="扫描目录集（每行一个绝对路径，默认为敏感目录集）" name="dirs">
        <n-input v-model:value="dirsText" type="textarea" :rows="8" class="mono" placeholder="/tmp&#10;/var/tmp&#10;/etc" />
        <div class="flex justify-end gap-2 mt-2">
          <n-button size="tiny" :loading="savingPrefs" @click="savePrefs">保存目录集</n-button>
        </div>
      </n-collapse-item>
    </n-collapse>

    <n-alert v-for="(w, i) in d?.warnings || []" :key="i" type="warning" size="small">{{ w }}</n-alert>
    <n-alert v-if="items?.truncated" type="warning" size="small">结果超过 20000 条已截断，建议缩小目录集或天数</n-alert>

    <template v-if="!d">
      <n-empty v-if="!session.connected" description="请先建立 SSH 连接" class="py-16" />
      <n-empty v-else description="扫描近 N 天变化文件（文件名/路径/修改时间/大小/属主/权限）" class="py-16" />
    </template>

    <template v-else>
      <div v-if="items?.dir_summary?.length" class="flex flex-wrap gap-2">
        <n-tag v-for="[dir, cnt] in items.dir_summary.slice(0, 15)" :key="dir" size="small" :bordered="false">
          {{ dir }} · {{ cnt }}
        </n-tag>
      </div>
      <n-data-table :columns="cols" :data="files" size="small"
        :row-class-name="(r: any) => r.risk_level ? `row-${r.risk_level}` : ''"
        :pagination="files.length > 50 ? { pageSize: 50 } : false" :max-height="560" virtual-scroll />
    </template>
  </div>
</template>
