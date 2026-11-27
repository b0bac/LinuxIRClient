<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { NButton, NTag, NCollapse, NCollapseItem, useMessage } from 'naive-ui'
import { api } from '../api'

const props = defineProps<{ command: string; autoMode: boolean }>()
const emit = defineEmits<{ (e: 'feedback', text: string): void }>()
const message = useMessage()

const level = ref('')
const levelLabel = ref('')
const reason = ref('')
const running = ref(false)
const result = ref<any>(null)
const confirmNeeded = ref(false)

onMounted(async () => {
  try {
    const r = await api.classifyCommand(props.command)
    level.value = r.level
    levelLabel.value = r.level_label
    reason.value = r.reason
  } catch {
    level.value = 'L2'; levelLabel.value = '高危'; reason.value = '分类失败，按高危处理'
  }
})

function onExecClick() {
  // L0 且自动模式 → 直接执行；其余一律先确认
  if (level.value === 'L0' && props.autoMode) {
    doExec(false)
  } else {
    confirmNeeded.value = true
  }
}

async function doExec(confirmed: boolean) {
  confirmNeeded.value = false
  running.value = true
  try {
    const r = await api.execCommand(props.command, confirmed)
    if (r.executed) {
      result.value = r
      message.success(`执行完成（exit=${r.exit_status}）`)
    } else {
      // 后端要求确认（L2 未带确认标记）
      confirmNeeded.value = true
    }
  } catch (e: any) {
    message.error(`执行失败：${e.message}`)
  } finally {
    running.value = false
  }
}

function feedbackToAI() {
  const r = result.value
  const out = (r.stdout || '').slice(0, 4000) || '(无输出)'
  const err = r.stderr ? `\n[stderr] ${r.stderr.slice(0, 500)}` : ''
  emit('feedback', `命令 \`${props.command}\` 的执行结果（exit=${r.exit_status}）：\n\`\`\`\n${out}\n\`\`\`${err}`)
}
</script>

<template>
  <div class="panel my-2 overflow-hidden">
    <div class="flex items-center gap-2 px-3 py-2 flex-wrap">
      <n-tag size="tiny" :bordered="false"
        :type="level === 'L2' ? 'error' : level === 'L1' ? 'warning' : 'success'">
        {{ levelLabel || '…' }}
      </n-tag>
      <code class="mono text-xs text-ir-fg break-all flex-1">{{ command }}</code>
      <n-button size="tiny" type="primary" :loading="running" @click="onExecClick">执行</n-button>
      <n-button size="tiny" quaternary @click="navigator.clipboard?.writeText(command)">复制</n-button>
    </div>
    <div v-if="reason" class="px-3 pb-1 text-ir-dim text-[11px]">判定：{{ reason }}</div>

    <!-- 确认层：L1/L2 或非自动模式的 L0 -->
    <div v-if="confirmNeeded" class="px-3 pb-3">
      <div class="rounded border border-ir-orange/40 bg-ir-orange/10 p-2 text-xs space-y-1">
        <div class="text-ir-orange font-semibold">
          {{ level === 'L2' ? '⚠ 高危操作，请确认影响后执行' : level === 'L1' ? '该操作会变更系统状态（可回退），请确认' : '当前为确认模式，请确认执行' }}
        </div>
        <div v-if="level !== 'L0'" class="text-ir-fg">命令：<code class="mono">{{ command }}</code></div>
        <div class="flex gap-2 pt-1">
          <n-button size="tiny" type="error" @click="doExec(true)">确认执行</n-button>
          <n-button size="tiny" quaternary @click="confirmNeeded = false">取消</n-button>
        </div>
      </div>
    </div>

    <!-- 结果 -->
    <div v-if="result" class="border-t border-ir-border px-3 py-2">
      <n-collapse>
        <n-collapse-item :title="`执行结果 exit=${result.exit_status}${result.timed_out ? '（超时）' : ''}`" name="r">
          <pre class="code-block max-h-64 overflow-auto m-0">{{ result.stdout || '(无标准输出)' }}</pre>
          <pre v-if="result.stderr" class="code-block max-h-32 overflow-auto m-0 mt-1 text-ir-orange">{{ result.stderr }}</pre>
          <div class="mt-2">
            <n-button size="tiny" @click="feedbackToAI">回传结果给 AI 继续分析</n-button>
          </div>
        </n-collapse-item>
      </n-collapse>
    </div>
  </div>
</template>
