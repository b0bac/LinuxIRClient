<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import {
  NButton, NCard, NTabs, NTabPane, NForm, NFormItem, NInput, NInputNumber, NSelect,
  NModal, NTag, NSpace, NPopconfirm, NAlert, NSwitch, NRadioGroup, NRadioButton, useMessage,
} from 'naive-ui'
import { api } from '../api'

const message = useMessage()
const sub = ref('llm')

// ---------- 审计 ----------
const auditItems = ref<any[]>([])
async function loadAudit() {
  try { auditItems.value = (await api.audit()).items } catch (e: any) { message.error(e.message) }
}

// ---------- LLM ----------
const llms = ref<any[]>([])
const showLlmForm = ref(false)
const editingLlm = ref<any | null>(null) // null = 新建
const llmForm = reactive({
  name: '', base_url: '', api_key: '', model: '',
  temperature: 0.2, max_tokens: 4096, is_default: false,
})
const llmTesting = ref(0)

async function loadLlms() {
  try { llms.value = (await api.listLlm()).items } catch (e: any) { message.error(e.message) }
}

function openLlmForm(item?: any) {
  editingLlm.value = item || null
  Object.assign(llmForm, item ? {
    name: item.name, base_url: item.base_url, api_key: '', model: item.model,
    temperature: item.temperature, max_tokens: item.max_tokens, is_default: item.is_default,
  } : { name: '', base_url: 'https://api.openai.com/v1', api_key: '', model: 'gpt-4o-mini', temperature: 0.2, max_tokens: 4096, is_default: false })
  showLlmForm.value = true
}

async function saveLlm() {
  if (!llmForm.name || !llmForm.base_url || !llmForm.model) {
    message.warning('名称、Base URL、模型为必填'); return
  }
  try {
    if (editingLlm.value) {
      await api.updateLlm(editingLlm.value.id, {
        name: llmForm.name, base_url: llmForm.base_url, model: llmForm.model,
        api_key: llmForm.api_key || undefined, temperature: llmForm.temperature,
        max_tokens: llmForm.max_tokens, is_default: llmForm.is_default,
      })
    } else {
      await api.createLlm({ ...llmForm })
    }
    message.success('已保存')
    showLlmForm.value = false
    await loadLlms()
  } catch (e: any) { message.error(e.message) }
}

async function testLlm(id: number) {
  llmTesting.value = id
  try {
    const r = await api.testLlm(id)
    if (r.ok) message.success(`连通正常，模型回复：${r.reply || '(空)'}`)
    else message.error(`连通失败：${r.error}`)
  } catch (e: any) { message.error(e.message) } finally { llmTesting.value = 0 }
}

async function setDefaultLlm(id: number) {
  try { await api.updateLlm(id, { is_default: true }); await loadLlms() } catch (e: any) { message.error(e.message) }
}

async function removeLlm(id: number) {
  try { await api.deleteLlm(id); await loadLlms() } catch (e: any) { message.error(e.message) }
}

// ---------- 服务器 ----------
const servers = ref<any[]>([])
const showSrvForm = ref(false)
const editingSrv = ref<any | null>(null)
const srvForm = reactive({
  name: '', host: '', port: 22, username: 'root', auth_method: 'password' as 'password' | 'key',
  secret: '', key_path: '',
  use_sudo: true, sudo_secret: '',
  jumps: [] as { host: string; port: number; username: string; password: string }[],
})

async function loadServers() {
  try { servers.value = (await api.listServers()).items } catch (e: any) { message.error(e.message) }
}

function openSrvForm(item?: any) {
  editingSrv.value = item || null
  Object.assign(srvForm, item ? {
    name: item.name, host: item.host, port: item.port, username: item.username,
    auth_method: item.auth_method, secret: '', key_path: item.key_path,
    use_sudo: !!item.use_sudo, sudo_secret: '',
    jumps: (item.jumps || []).map((j: any) => ({
      host: j.host, port: j.port ?? 22, username: j.username ?? 'root',
      password: j.auth?.password ?? '',
    })),
  } : { name: '', host: '', port: 22, username: 'root', auth_method: 'password', secret: '', key_path: '', use_sudo: true, sudo_secret: '', jumps: [] })
  showSrvForm.value = true
}

async function saveSrv() {
  if (!srvForm.name || !srvForm.host) { message.warning('名称与主机必填'); return }
  const body = {
    ...srvForm,
    jumps: srvForm.jumps.filter((j) => j.host).map((j) => ({
      host: j.host, port: j.port, username: j.username,
      auth: { method: 'password', password: j.password },
    })),
  }
  try {
    if (editingSrv.value) await api.updateServer(editingSrv.value.id, body)
    else await api.createServer(body)
    message.success('已保存（凭据加密存储于本机）')
    showSrvForm.value = false
    await loadServers()
  } catch (e: any) { message.error(e.message) }
}

async function removeSrv(id: number) {
  try { await api.deleteServer(id); await loadServers() } catch (e: any) { message.error(e.message) }
}

// ---------- 偏好 ----------
const prefs = ref<Record<string, any>>({})
const prefSaving = ref(false)

async function loadPrefs() {
  try { prefs.value = await api.preferences() } catch (e: any) { message.error(e.message) }
}

async function savePrefs() {
  prefSaving.value = true
  try {
    prefs.value = await api.setPreferences({
      process_method: prefs.value.process_method,
      network_method: prefs.value.network_method,
      ai_exec_mode: prefs.value.ai_exec_mode,
      perf_sample_interval: prefs.value.perf_sample_interval,
      file_scan_days: prefs.value.file_scan_days,
      custom_playbook: prefs.value.custom_playbook || '',
    })
    message.success('偏好已保存')
  } catch (e: any) { message.error(e.message) } finally { prefSaving.value = false }
}

const methodOptsP = [
  { label: 'ps（推荐，信息最全）', value: 'ps' },
  { label: 'top（实时快照）', value: 'top' },
  { label: '/proc（最底层）', value: 'proc' },
]
const methodOptsN = [
  { label: 'ss（推荐）', value: 'ss' },
  { label: 'netstat（老系统）', value: 'netstat' },
  { label: '/proc（最底层）', value: 'proc' },
]
const execOpts = [
  { label: '确认执行（每次命令需确认，稳妥）', value: 'confirm' },
  { label: '自动执行（只读命令自动运行，处置命令仍强制确认）', value: 'auto' },
]

onMounted(() => { loadLlms(); loadServers(); loadPrefs() })
</script>

<template>
  <div class="max-w-4xl">
    <n-tabs v-model:value="sub" type="line" size="small">
      <!-- LLM -->
      <n-tab-pane name="llm" tab="大模型配置">
        <n-alert type="info" size="small" class="mb-3">
          按 OpenAI 兼容协议配置（base_url + api_key + model），支持多套配置一键切换默认。
          注意：AI 对话会将采集数据发送至所配置的服务，高敏环境建议配置内网私有化模型。
        </n-alert>

        <div v-for="item in llms" :key="item.id" class="panel p-3 mb-2 flex items-center gap-3">
          <div class="flex-1 min-w-0">
            <div class="flex items-center gap-2">
              <span class="font-semibold">{{ item.name }}</span>
              <n-tag v-if="item.is_default" size="tiny" type="success" :bordered="false">默认</n-tag>
              <n-tag size="tiny" :bordered="false" class="mono">{{ item.model }}</n-tag>
            </div>
            <div class="text-ir-dim text-xs mono truncate mt-0.5">
              {{ item.base_url }} · key {{ item.api_key_masked || '未设置' }}
            </div>
          </div>
          <n-space size="small">
            <n-button size="tiny" :loading="llmTesting === item.id" @click="testLlm(item.id)">测试连通</n-button>
            <n-button v-if="!item.is_default" size="tiny" quaternary type="primary" @click="setDefaultLlm(item.id)">设为默认</n-button>
            <n-button size="tiny" quaternary @click="openLlmForm(item)">编辑</n-button>
            <n-popconfirm @positive-click="removeLlm(item.id)">
              <template #trigger><n-button size="tiny" quaternary type="error">删除</n-button></template>
              确认删除该 LLM 配置？
            </n-popconfirm>
          </n-space>
        </div>
        <n-button size="small" dashed block @click="openLlmForm()">+ 新增 LLM 配置</n-button>
      </n-tab-pane>

      <!-- 服务器 -->
      <n-tab-pane name="servers" tab="SSH 服务器">
        <n-alert type="info" size="small" class="mb-3">
          服务器凭据（密码/私钥口令）以本机派生密钥加密存储，不会明文落盘、不外发。
        </n-alert>
        <div v-for="s in servers" :key="s.id" class="panel p-3 mb-2 flex items-center gap-3">
          <div class="flex-1 min-w-0">
            <div class="flex items-center gap-2">
              <span class="font-semibold">{{ s.name }}</span>
              <n-tag size="tiny" :bordered="false" class="mono">{{ s.username }}@{{ s.host }}:{{ s.port }}</n-tag>
              <n-tag size="tiny" :bordered="false">{{ s.auth_method === 'key' ? '私钥' : '密码' }}</n-tag>
              <n-tag v-if="s.use_sudo" size="tiny" type="info" :bordered="false">sudo</n-tag>
              <n-tag v-if="s.jumps?.length" size="tiny" type="warning" :bordered="false">经 {{ s.jumps.length }} 跳</n-tag>
            </div>
            <div v-if="s.jumps?.length" class="text-ir-dim text-xs mono mt-0.5">
              跳板链：{{ s.jumps.map((j: any) => `${j.username}@${j.host}:${j.port}`).join(' → ') }}
            </div>
          </div>
          <n-space size="small">
            <n-button size="tiny" quaternary @click="openSrvForm(s)">编辑</n-button>
            <n-popconfirm @positive-click="removeSrv(s.id)">
              <template #trigger><n-button size="tiny" quaternary type="error">删除</n-button></template>
              确认删除该服务器配置？
            </n-popconfirm>
          </n-space>
        </div>
        <n-button size="small" dashed block @click="openSrvForm()">+ 新增服务器</n-button>
      </n-tab-pane>

      <!-- 审计 -->
      <n-tab-pane name="audit" tab="操作审计">
        <div class="flex justify-between items-center mb-2">
          <span class="text-ir-dim text-xs">全部 SSH 命令执行与处置动作留痕（最新 300 条，随报告导出）</span>
          <n-button size="tiny" @click="loadAudit">刷新</n-button>
        </div>
        <div class="panel overflow-auto max-h-[520px]">
          <table class="w-full text-xs">
            <thead class="text-ir-dim border-b border-ir-border sticky top-0 bg-ir-panel">
              <tr>
                <th class="py-1.5 px-2 w-40 text-left">时间</th>
                <th class="py-1.5 px-2 w-52 text-left">主机</th>
                <th class="py-1.5 px-2 w-20 text-left">动作</th>
                <th class="py-1.5 px-2 text-left">详情</th>
                <th class="py-1.5 px-2 w-16 text-left">级别</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="!auditItems.length"><td colspan="5" class="py-3 text-center text-ir-dim" @click="loadAudit">点击「刷新」加载审计记录</td></tr>
              <tr v-for="a in auditItems" :key="a.id" class="border-b border-ir-border/40">
                <td class="py-1 px-2 mono">{{ a.ts.replace('T', ' ').slice(0, 19) }}</td>
                <td class="py-1 px-2 mono truncate max-w-[200px]" :title="a.host">{{ a.host }}</td>
                <td class="py-1 px-2">{{ a.action }}</td>
                <td class="py-1 px-2 mono break-all">{{ a.detail }}</td>
                <td class="py-1 px-2">
                  <n-tag size="tiny" :bordered="false" :type="a.level === 'danger' ? 'error' : a.level === 'warn' ? 'warning' : 'default'">{{ a.level }}</n-tag>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </n-tab-pane>

      <!-- 偏好 -->
      <n-tab-pane name="prefs" tab="采集与 AI 偏好">
        <n-form label-placement="left" label-width="180" class="max-w-xl">
          <n-form-item label="进程默认读取方式">
            <n-select v-model:value="prefs.process_method" :options="methodOptsP" />
          </n-form-item>
          <n-form-item label="网络默认读取方式">
            <n-select v-model:value="prefs.network_method" :options="methodOptsN" />
          </n-form-item>
          <n-form-item label="AI 命令执行模式（默认）">
            <n-select v-model:value="prefs.ai_exec_mode" :options="execOpts" />
          </n-form-item>
          <n-form-item label="性能采样间隔（秒）">
            <n-input-number v-model:value="prefs.perf_sample_interval" :min="2" :max="60" />
          </n-form-item>
          <n-form-item label="文件扫描天数">
            <n-input-number v-model:value="prefs.file_scan_days" :min="1" :max="30" />
          </n-form-item>
          <n-form-item label="自定义 Playbook">
            <div class="w-full">
              <n-input v-model:value="prefs.custom_playbook" type="textarea" :rows="8"
                placeholder="追加到 AI system prompt 的自定义排查手册/内部规范，例如：&#10;## 内部规范&#10;- 所有处置前必须先在工单系统登记&#10;- 禁止直接删除文件，先备份到 /forensics/" />
              <div class="text-ir-dim text-[11px] mt-1">
                将随内置应急 Playbook 一并注入 AI 对话（Markdown），仅存本机
              </div>
            </div>
          </n-form-item>
          <n-button size="small" type="primary" :loading="prefSaving" @click="savePrefs">保存偏好</n-button>
        </n-form>
      </n-tab-pane>
    </n-tabs>

    <!-- LLM 表单 -->
    <n-modal v-model:show="showLlmForm">
      <n-card class="!w-[520px]" :title="editingLlm ? '编辑 LLM 配置' : '新增 LLM 配置'" :bordered="false" size="small" closable @close="showLlmForm = false">
        <n-form label-placement="left" label-width="100" size="small">
          <n-form-item label="名称"><n-input v-model:value="llmForm.name" placeholder="如 GLM-4.6 / 内网vLLM" /></n-form-item>
          <n-form-item label="Base URL">
            <n-input v-model:value="llmForm.base_url" placeholder="https://api.z.ai/api/paas/v4 等" class="mono" />
          </n-form-item>
          <n-form-item label="API Key">
            <n-input v-model:value="llmForm.api_key" type="password" show-password-on="click"
              :placeholder="editingLlm ? '留空则不修改' : 'sk-...'" />
          </n-form-item>
          <n-form-item label="模型 ID"><n-input v-model:value="llmForm.model" placeholder="glm-4.6 / deepseek-chat 等" class="mono" /></n-form-item>
          <div class="flex gap-2">
            <n-form-item label="Temperature" class="!flex-1">
              <n-input-number v-model:value="llmForm.temperature" :min="0" :max="2" :step="0.1" />
            </n-form-item>
            <n-form-item label="Max Tokens" class="!flex-1">
              <n-input-number v-model:value="llmForm.max_tokens" :min="256" :max="32768" :step="256" />
            </n-form-item>
          </div>
          <n-form-item label="设为默认">
            <n-switch v-model:value="llmForm.is_default" />
          </n-form-item>
          <div class="flex justify-end gap-2">
            <n-button size="small" @click="showLlmForm = false">取消</n-button>
            <n-button size="small" type="primary" @click="saveLlm">保存</n-button>
          </div>
        </n-form>
      </n-card>
    </n-modal>

    <!-- 服务器表单 -->
    <n-modal v-model:show="showSrvForm">
      <n-card class="!w-[560px]" :title="editingSrv ? '编辑服务器' : '新增服务器'" :bordered="false" size="small" closable @close="showSrvForm = false">
        <n-form label-placement="left" label-width="90" size="small">
          <n-form-item label="名称"><n-input v-model:value="srvForm.name" placeholder="如 生产-web-01" /></n-form-item>
          <div class="flex gap-2">
            <n-form-item label="主机" class="!flex-1"><n-input v-model:value="srvForm.host" class="mono" /></n-form-item>
            <n-form-item label="端口" class="!w-28"><n-input-number v-model:value="srvForm.port" :min="1" :max="65535" /></n-form-item>
          </div>
          <n-form-item label="用户名"><n-input v-model:value="srvForm.username" /></n-form-item>
          <n-form-item label="认证方式">
            <n-radio-group v-model:value="srvForm.auth_method" size="small">
              <n-radio-button value="password">密码</n-radio-button>
              <n-radio-button value="key">私钥</n-radio-button>
            </n-radio-group>
          </n-form-item>
          <n-form-item v-if="srvForm.auth_method === 'password'" label="密码">
            <n-input v-model:value="srvForm.secret" type="password" show-password-on="click"
              :placeholder="editingSrv ? '留空则不修改' : ''" />
          </n-form-item>
          <template v-else>
            <n-form-item label="私钥路径">
              <n-input v-model:value="srvForm.key_path" placeholder="~/.ssh/id_rsa" class="mono" />
            </n-form-item>
            <n-form-item label="口令">
              <n-input v-model:value="srvForm.secret" type="password" show-password-on="click"
                :placeholder="editingSrv ? '留空则不修改' : '私钥口令（无则留空）'" />
            </n-form-item>
          </template>
          <n-form-item label="sudo 提权">
            <div class="w-full space-y-2">
              <div class="flex items-center gap-2">
                <n-switch v-model:value="srvForm.use_sudo" size="small" />
                <span class="text-xs text-ir-dim">非 root 登录时 sudo 提权采集（root 自动忽略）</span>
              </div>
              <n-input v-if="srvForm.use_sudo" v-model:value="srvForm.sudo_secret" size="small" type="password"
                show-password-on="click" :placeholder="editingSrv ? 'sudo 密码（留空不修改；免密 sudo 留空）' : 'sudo 密码（免密 sudo 留空）'" />
            </div>
          </n-form-item>
          <n-form-item label="跳板机">
            <div class="w-full">
              <div v-for="(j, i) in srvForm.jumps" :key="i" class="flex items-center gap-1 mb-1">
                <span class="text-ir-accent text-xs mono w-6">#{{ i + 1 }}</span>
                <n-input v-model:value="j.host" size="small" placeholder="跳板 IP" class="!w-32" />
                <n-input-number v-model:value="j.port" size="small" class="!w-20" />
                <n-input v-model:value="j.username" size="small" placeholder="用户" class="!w-20" />
                <n-input v-model:value="j.password" size="small" type="password" placeholder="密码" class="!w-24" />
                <n-button size="tiny" quaternary type="error" @click="srvForm.jumps.splice(i, 1)">删</n-button>
              </div>
              <n-button size="tiny" dashed @click="srvForm.jumps.push({ host: '', port: 22, username: 'root', password: '' })">+ 添加跳板</n-button>
            </div>
          </n-form-item>
          <div class="flex justify-end gap-2">
            <n-button size="small" @click="showSrvForm = false">取消</n-button>
            <n-button size="small" type="primary" @click="saveSrv">保存</n-button>
          </div>
        </n-form>
      </n-card>
    </n-modal>
  </div>
</template>
