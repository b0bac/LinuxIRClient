<script setup lang="ts">
defineProps<{ title: string; stage: string }>()
</script>

<template>
  <div class="flex flex-col items-center justify-center py-24 text-center">
    <div class="text-4xl mb-4 opacity-30">🔒</div>
    <div class="text-ir-fg text-base font-semibold mb-1">{{ title }}</div>
    <div class="text-ir-dim text-xs">
      该模块将在 <span class="text-ir-accent mono">{{ stage }}</span> 阶段交付，当前版本暂未开放
    </div>
  </div>
</template>
