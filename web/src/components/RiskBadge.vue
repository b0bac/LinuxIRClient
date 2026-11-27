<script setup lang="ts">
import { NTag } from 'naive-ui'

const props = defineProps<{ level?: string; risks?: string[] }>()

const typeMap: Record<string, 'error' | 'warning' | 'default'> = {
  high: 'error', medium: 'warning', '': 'default',
}
</script>

<template>
  <n-tag v-if="level === 'high'" size="tiny" type="error" :bordered="false" class="!mr-1">高危</n-tag>
  <n-tag v-else-if="level === 'medium'" size="tiny" type="warning" :bordered="false" class="!mr-1">可疑</n-tag>
  <n-tooltip v-if="risks && risks.length" trigger="hover">
    <template #trigger>
      <span class="text-ir-dim cursor-help underline decoration-dotted">ⓘ</span>
    </template>
    <div class="mono text-xs">{{ risks.join('；') }}</div>
  </n-tooltip>
</template>
