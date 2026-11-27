<script setup lang="ts">
import { ref, reactive, watch } from 'vue'
import {
  NModal, NCard, NForm, NFormItem, NInput, NInputNumber, NButton, NSelect,
  NTabs, NTabPane, NSwitch, NAlert, NSpace, NTooltip, NRadioGroup, NRadioButton, useMessage,
} from 'naive-ui'
import { api } from '../api'
import { useSession } from '../stores'

const show = defineModel<boolean>('show', { default: false })
const session = useSession()
const message = useMessage()

const servers = ref<any[]>([])
const savedId = ref<number | null>(null)
const testing = ref(false)
const connecting = ref(false)
const testResult = ref<{ ok: boolean; error: string } | null>(null)

const form = reactive({
  host: '', port: 22, username: 'root',
  authMethod: 'password' as 'password' | 'key',
  password: '', keyPath: '', passphrase: '',
  useSudo: true, sudoPassword: '',
  saveAs: '', // 保存名称（空 = 不保存）
  jumps: [] as { host: string; port: number; username: string; authMethod: 'password' | 'key'; password: string; keyPath: string; passphrase: string }[],
})

watch(show, (v) => {
  if (v) {
    testResult.value = null
    api.listServers().then((r) => (servers.value = r.items)).catch(() => {})
  }
})

const serverOptions = () => servers.value.map((s) => ({
  label: `${s.name} (${s.username}@${s.host}:${s.port}${s.jumps?.length ? ' +跳板' + s.jumps.length : ''})`,
  value: s.id,
}))

function addJump() {
  form.jumps.push({ host: '', port: 22, username: 'root', authMethod: 'password', password: '', keyPath: '', passphrase: '' })
}
function removeJump(i: number) {
  form.jumps.splice(i, 1)
}

function currentSpec(): any {
  if (savedId.value) return { server_id: savedId.value }
  return {
    host: form.host, port: form.port, username: form.username,
    auth: {
      method: form.authMethod,
      password: form.authMethod === 'password' ? form.password : '',
      key_path: form.authMethod === 'key' ? form.keyPath : '',
      passphrase: form.authMethod === 'key' ? form.passphrase : '',
    },
    use_sudo: form.useSudo,
    sudo_password: form.sudoPassword,
    jumps: form.jumps.filter((j) => j.host).map((j) => ({
      host: j.host, port: j.port, username: j.username,
      auth: {
        method: j.authMethod,
        password: j.authMethod === 'password' ? j.password : '',
        key_path: j.authMethod === 'key' ? j.keyPath : '',
        passphrase: j.authMethod === 'key' ? j.passphrase : '',
      },
    })),
  }
}

async function doTest() {
  testing.value = true
  testResult.value = null
  try {
    testResult.value = await api.testConnection(currentSpec())
  } catch (e: any) {
    testResult.value = { ok: false, error: e.message }
  } finally {
    testing.value = false
  }
}

async function doConnect() {
  if (!savedId.value && !form.host) { message.warning('请填写主机地址或选择已保存服务器'); return }
  connecting.value = true
  try {
    // 可选：保存服务器配置
    if (!savedId.value && form.saveAs.trim()) {
      await api.createServer({
        name: form.saveAs.trim(), host: form.host, port: form.port, username: form.username,
        auth_method: form.authMethod,
        secret: form.authMethod === 'password' ? form.password : form.passphrase,
        key_path: form.keyPath, jumps: currentSpec().jumps,
        use_sudo: form.useSudo, sudo_secret: form.sudoPassword,
      })
    }
    await session.connect(currentSpec())
    if (session.isRoot) {
      message.success(`已连接 ${session.label}（root 身份）`)
    } else if (session.sudoMode === 'noninteractive' || session.sudoMode === 'password') {
      message.success(`已连接 ${session.label}（${session.sudoMode === 'password' ? '密码' : '免密'} sudo 提权已启用）`)
    } else {
      message.warning(`已连接 ${session.label}（普通用户，sudo 不可用——shadow/lastb/进程关联等数据将受限）`)
    }
    show.value = false
  } catch (e: any) {
    message.error(`连接失败：${e.message}`)
  } finally {
    connecting.value = false
  }
}
</script>

<template>
  <n-modal v-model:show="show">
    <n-card class="!w-[640px]" title="新建 SSH 连接" :bordered="false" size="small"
      closable @close="show = false">
      <n-form label-placement="left" label-width="86" size="small">
        <n-tabs type="segment" size="small" class="mb-3">
          <n-tab-pane name="saved" tab="已保存服务器">
            <n-form-item label="选择服务器">
              <n-select v-model:value="savedId" :options="serverOptions()" placeholder="选择已保存的服务器配置"
                clearable @update:value="() => (testResult = null)" />
            </n-form-item>
            <div v-if="!servers.length" class="text-ir-dim text-xs px-1">
              暂无保存的服务器，可在"配置"页签管理，或切换到"手动填写"
            </div>
          </n-tab-pane>
          <n-tab-pane name="manual" tab="手动填写">
            <div class="flex gap-2">
              <n-form-item label="主机" class="!flex-1" :show-feedback="false">
                <n-input v-model:value="form.host" placeholder="目标服务器 IP / 主机名" @update:value="() => (savedId = null)" />
              </n-form-item>
              <n-form-item class="!w-36" :show-label="false" :show-feedback="false">
                <n-input-number v-model:value="form.port" :min="1" :max="65535" placeholder="端口" class="w-full" />
              </n-form-item>
            </div>
            <n-form-item label="用户名">
              <n-input v-model:value="form.username" placeholder="root" />
            </n-form-item>
            <n-form-item label="认证方式">
              <n-radio-group v-model:value="form.authMethod" size="small">
                <n-radio-button value="password">密码</n-radio-button>
                <n-radio-button value="key">私钥</n-radio-button>
              </n-radio-group>
            </n-form-item>
            <template v-if="form.authMethod === 'password'">
              <n-form-item label="密码">
                <n-input v-model:value="form.password" type="password" show-password-on="click" placeholder="SSH 密码" />
              </n-form-item>
            </template>
            <template v-else>
              <n-form-item label="私钥路径">
                <n-input v-model:value="form.keyPath" placeholder="本机私钥文件路径，如 ~/.ssh/id_rsa" class="mono" />
              </n-form-item>
              <n-form-item label="口令">
                <n-input v-model:value="form.passphrase" type="password" show-password-on="click" placeholder="私钥口令（无则留空）" />
              </n-form-item>
            </template>

            <!-- sudo 提权 -->
            <n-form-item label="sudo 提权">
              <div class="w-full space-y-2">
                <div class="flex items-center gap-2">
                  <n-switch v-model:value="form.useSudo" size="small" />
                  <span class="text-xs text-ir-dim">非 root 登录时尝试 sudo 提权采集（自动探测免密/密码方式；root 登录自动忽略）</span>
                </div>
                <n-input v-if="form.useSudo" v-model:value="form.sudoPassword" size="small" type="password"
                  show-password-on="click" placeholder="sudo 密码（目标机配置了免密 sudo 则留空）" />
              </div>
            </n-form-item>

            <!-- 跳板机 -->
            <n-form-item label="跳板机">
              <div class="w-full">
                <div v-for="(j, i) in form.jumps" :key="i" class="panel p-2 mb-2 flex items-end gap-2">
                  <div class="text-ir-accent text-xs mono pb-1">#{{ i + 1 }}</div>
                  <n-input v-model:value="j.host" size="small" placeholder="跳板 IP" class="!w-36" />
                  <n-input-number v-model:value="j.port" size="small" class="!w-24" />
                  <n-input v-model:value="j.username" size="small" placeholder="用户" class="!w-24" />
                  <n-input v-model:value="j.password" size="small" type="password" placeholder="密码" class="!w-28" />
                  <n-button size="tiny" quaternary type="error" @click="removeJump(i)">删除</n-button>
                </div>
                <n-button size="tiny" dashed @click="addJump">+ 添加跳板（按顺序链式连接）</n-button>
              </div>
            </n-form-item>
            <n-form-item label="保存配置">
              <n-input v-model:value="form.saveAs" placeholder="填写名称则保存该服务器（凭据加密存储）" />
            </n-form-item>
          </n-tab-pane>
        </n-tabs>

        <n-alert v-if="testResult" :type="testResult.ok ? 'success' : 'error'" size="small" class="mb-2">
          {{ testResult.ok ? '连接测试成功' : `测试失败：${testResult.error}` }}
        </n-alert>

        <div class="flex justify-end gap-2">
          <n-button size="small" :loading="testing" @click="doTest">测试连接</n-button>
          <n-button size="small" type="primary" :loading="connecting" @click="doConnect">连接</n-button>
        </div>
      </n-form>
    </n-card>
  </n-modal>
</template>
