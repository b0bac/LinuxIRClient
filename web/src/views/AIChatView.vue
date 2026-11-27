<script setup lang="ts">
import { ref, computed, nextTick, watch } from 'vue'
import {
  NButton, NInput, NTag, NSelect, NRadioGroup, NRadioButton, NAlert, NEmpty, NModal, NCard,
  useMessage,
} from 'naive-ui'
import { api } from '../api'
import { useSession, useCollected } from '../stores'
import CommandCard from '../components/CommandCard.vue'

const session = useSession()
const collected = useCollected()
const message = useMessage()

interface Msg { role: 'user' | 'assistant'; content: string; streaming?: boolean; ts: number }
const msgs = ref<Msg[]>([])
const input = ref('')
const sending = ref(false)
const autoMode = ref(false)
const showAction = ref(false)
const execMode = computed({
  get: () => (autoMode.value ? 'auto' : 'confirm'),
  set: (v: string) => { autoMode.value = v === 'auto' },
})

const MODULE_NAMES: Record<string, string> = {
  system_info: '主机概览', users: '用户与登录', processes: '进程与线程',
  network: '网络连接', files: '近 7 天文件', startup: '启动项', cron: '计划任务',
}
const checked = ref<Record<string, boolean>>({})

const availableModules = computed(() =>
  Object.keys(collected.data).filter((m) => MODULE_NAMES[m]))
watch(availableModules, (list) => {
  for (const m of list) if (checked.value[m] === undefined) checked.value[m] = true
}, { immediate: true })

const useModules = computed(() => availableModules.value.filter((m) => checked.value[m]))

const listEl = ref<HTMLElement | null>(null)
async function scrollBottom() {
  await nextTick()
  if (listEl.value) listEl.value.scrollTop = listEl.value.scrollHeight
}
watch(msgs, scrollBottom, { deep: true })

async function send(text?: string) {
  const content = (text ?? input.value).trim()
  if (!content || sending.value) return
  if (!availableModules.value.length) {
    message.warning('请先在各数据页签完成采集，AI 才能基于真实数据分析')
    return
  }
  input.value = ''
  msgs.value.push({ role: 'user', content, ts: Date.now() })
  const aiMsg: Msg = { role: 'assistant', content: '', streaming: true, ts: Date.now() }
  msgs.value.push(aiMsg)
  sending.value = true
  try {
    const body = await api.aiChatStream(
      msgs.value.filter((m) => !m.streaming).map((m) => ({ role: m.role, content: m.content })),
      useModules.value.length ? useModules.value : null,
    )
    const reader = body.getReader()
    const decoder = new TextDecoder()
    let buf = ''
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      buf += decoder.decode(value, { stream: true })
      const events = buf.split('\n\n')
      buf = events.pop() || ''
      for (const ev of events) {
        const lines = ev.split('\n')
        const evt = (lines.find((l) => l.startsWith('event: ')) || '').slice(7)
        const dataLine = (lines.find((l) => l.startsWith('data: ')) || '').slice(6)
        if (evt === 'token') {
          try { aiMsg.content += JSON.parse(dataLine) } catch { /* 忽略 */ }
        } else if (evt === 'done') {
          try { aiMsg.content = JSON.parse(dataLine) } catch { /* 保留已累计 */ }
        } else if (evt === 'error') {
          let errText = dataLine
          try { errText = JSON.parse(dataLine) } catch { /* 原文 */ }
          message.error(`AI 服务错误：${errText}`)
        }
      }
    }
  } catch (e: any) {
    message.error(`对话失败：${e.message}（检查配置页签的 LLM 配置与连通性）`)
  } finally {
    aiMsg.streaming = false
    sending.value = false
  }
}

// ---------- 渲染：cmd-exec 块拆分 + 极简 markdown ----------
interface Segment { type: 'text' | 'code' | 'cmd'; text: string; lang?: string }

function parseContent(text: string): Segment[] {
  const segs: Segment[] = []
  const re = /```(\w*)\n?([\s\S]*?)(?:```|$)/g
  let last = 0
  let m: RegExpExecArray | null
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) segs.push({ type: 'text', text: text.slice(last, m.index) })
    if (m[1] === 'cmd-exec') {
      segs.push({ type: 'cmd', text: m[2].trim() })
    } else {
      segs.push({ type: 'code', text: m[2], lang: m[1] || 'bash' })
    }
    last = re.lastIndex
  }
  if (last < text.length) segs.push({ type: 'text', text: text.slice(last) })
  return segs
}

function esc(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}
function renderText(s: string): string {
  return esc(s)
    .replace(/\*\*(.+?)\*\*/g, '<b>$1</b>')
    .replace(/`([^`\n]+)`/g, '<code class="bg-ir-panel2 px-1 rounded text-[12px]">$1</code>')
    .replace(/^### (.+)$/gm, '<div class="font-semibold text-ir-fg mt-2">$1</div>')
    .replace(/^## (.+)$/gm, '<div class="font-semibold text-ir-accent mt-2">$1</div>')
    .replace(/^[-*] (.+)$/gm, '<div class="pl-3">• $1</div>')
    .replace(/\n/g, '<br>')
}

// ---------- 处置面板 ----------
const actionTypes = [
  { label: '终止进程（kill）', value: 'kill' },
  { label: '封禁 IP（iptables DROP）', value: 'ban_ip' },
  { label: '解封 IP', value: 'unban_ip' },
  { label: '锁定账号（usermod -L）', value: 'disable_user' },
  { label: '停止并屏蔽服务', value: 'stop_service' },
  { label: '备份并清空 crontab', value: 'clear_cron' },
]
const actionType = ref('kill')
const actionTarget = ref('')
const actionPreview = ref<any>(null)
const actionRunning = ref(false)

async function doPreview() {
  if (!actionTarget.value.trim()) { message.warning('请填写处置目标'); return }
  try {
    actionPreview.value = await api.previewAction(actionType.value, actionTarget.value.trim())
  } catch (e: any) { message.error(e.message) }
}

async function doExecute() {
  actionRunning.value = true
  try {
    const r = await api.executeAction(actionType.value, actionTarget.value.trim())
    message.success(r.ok ? '处置完成' : '部分命令执行失败，查看结果')
    actionPreview.value = null
    showAction.value = false
    // 把处置结果回传对话
    const summary = r.results.map((x: any) => `exit=${x.exit_status}: ${x.command}`).join('\n')
    msgs.value.push({
      role: 'user', ts: Date.now(),
      content: `[处置操作已执行]\n${summary}\n${r.hint}`,
    })
  } catch (e: any) { message.error(e.message) } finally { actionRunning.value = false }
}

function newSession() {
  msgs.value = []
  message.success('已开启新会话（采集数据保留）')
}
</script>

<template>
  <div class="flex gap-3 h-full">
    <!-- 左栏：上下文与处置 -->
    <aside class="w-56 shrink-0 space-y-3 overflow-y-auto hidden md:block">
      <div class="panel p-3">
        <div class="text-ir-dim text-xs mb-2">采集上下文（{{ useModules.length }}/{{ availableModules.length }} 模块）</div>
        <label v-for="m in availableModules" :key="m" class="flex items-center gap-2 py-0.5 cursor-pointer text-xs">
          <input type="checkbox" v-model="checked[m]" class="accent-cyan-400" />
          <span>{{ MODULE_NAMES[m] }}</span>
        </label>
        <div v-if="!availableModules.length" class="text-ir-orange text-[11px] leading-4">
          尚无采集数据——请先在各数据页签采集，AI 将基于真实数据分析
        </div>
      </div>
      <div class="panel p-3">
        <div class="text-ir-dim text-xs mb-2">AI 命令执行</div>
        <n-radio-group v-model:value="execMode" size="small">
          <n-radio-button value="confirm">确认执行</n-radio-button>
          <n-radio-button value="auto">自动执行</n-radio-button>
        </n-radio-group>
        <div class="text-ir-dim text-[11px] mt-2 leading-4">
          {{ autoMode ? '只读命令自动执行；写操作仍强制确认' : '所有命令执行前需确认' }}
        </div>
      </div>
      <div class="panel p-3">
        <div class="text-ir-dim text-xs mb-2">处置动作（强制确认）</div>
        <n-button size="small" block dashed type="warning" :disabled="!session.connected" @click="showAction = true">
          打开处置面板
        </n-button>
        <div class="text-ir-dim text-[11px] mt-1">kill / 封禁 IP / 锁定账号 / 停服务 / 清 crontab</div>
      </div>
      <n-button size="small" block quaternary @click="newSession">开启新会话</n-button>
    </aside>

    <!-- 对话区 -->
    <section class="flex-1 flex flex-col min-w-0 panel">
      <div ref="listEl" class="flex-1 overflow-y-auto p-4 space-y-4">
        <n-empty v-if="!msgs.length && session.connected" description="描述事件现象开始应急，例如：发现 CPU 异常，疑似挖矿" class="py-12" />
        <div v-if="!session.connected" class="text-center py-12 text-ir-dim text-xs">请先连接目标主机并采集数据</div>

        <div v-for="(m, i) in msgs" :key="i">
          <!-- 用户消息 -->
          <div v-if="m.role === 'user'" class="flex justify-end">
            <div class="max-w-[80%] rounded-lg bg-ir-accent/15 border border-ir-accent/30 px-3 py-2 text-sm whitespace-pre-wrap break-all">{{ m.content }}</div>
          </div>
          <!-- AI 消息 -->
          <div v-else class="max-w-[92%]">
            <template v-if="m.streaming && !m.content">
              <span class="text-ir-dim text-xs">思考中…</span>
            </template>
            <template v-else>
              <div v-for="(seg, j) in parseContent(m.content)" :key="j">
                <div v-if="seg.type === 'text'" class="text-sm leading-6 text-ir-fg" v-html="renderText(seg.text)"></div>
                <pre v-else-if="seg.type === 'code'" class="code-block my-1">{{ seg.text }}</pre>
                <CommandCard v-else-if="!m.streaming" :command="seg.text" :auto-mode="autoMode"
                  @feedback="(t) => send(t)" />
                <div v-else class="code-block my-1 border-ir-accent/40 text-ir-accent">{{ seg.text }}</div>
              </div>
              <span v-if="m.streaming" class="inline-block w-2 h-4 bg-ir-accent animate-pulse align-middle"></span>
            </template>
          </div>
        </div>
      </div>

      <!-- 输入区 -->
      <div class="border-t border-ir-border p-3 flex gap-2">
        <n-input v-model:value="input" type="textarea" :rows="2" placeholder="描述现象或贴入证据…（Enter 发送，Shift+Enter 换行）"
          :disabled="sending" @keydown.enter.exact.prevent="send()" />
        <n-button type="primary" :loading="sending" :disabled="!input.trim() && !sending" @click="send()">发送</n-button>
      </div>
    </section>

    <!-- 处置弹窗 -->
    <n-modal v-model:show="showAction">
      <n-card class="!w-[560px]" title="处置动作（执行前强制确认）" :bordered="false" size="small" closable @close="showAction = false">
        <div class="space-y-3">
          <n-select v-model:value="actionType" :options="actionTypes" size="small" @update:value="() => (actionPreview = null)" />
          <n-input v-model:value="actionTarget" size="small"
            :placeholder="actionType.startsWith('ban') ? 'IP 地址' : actionType === 'kill' ? 'PID' : actionType === 'stop_service' ? '服务名（如 crond）' : '用户名'" />
          <n-button size="small" @click="doPreview" :disabled="!session.connected">预览命令与影响</n-button>

          <n-alert v-if="actionPreview" :type="actionPreview.level === 'L2' ? 'error' : 'warning'" size="small">
            <div class="space-y-1 text-xs">
              <div><b>将执行：</b></div>
              <pre class="code-block m-0">{{ actionPreview.commands.join('\n') }}</pre>
              <div><b>影响：</b>{{ actionPreview.impact }}</div>
              <div><b>回退：</b>{{ actionPreview.rollback }}</div>
              <div v-if="actionPreview.warn" class="text-ir-red"><b>警告：</b>{{ actionPreview.warn }}</div>
            </div>
          </n-alert>
          <div v-if="actionPreview" class="flex justify-end gap-2">
            <n-button size="small" quaternary @click="actionPreview = null">取消</n-button>
            <n-button size="small" type="error" :loading="actionRunning" @click="doExecute">确认执行处置</n-button>
          </div>
        </div>
      </n-card>
    </n-modal>
  </div>
</template>
