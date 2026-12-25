<template>
  <div v-html="DOMPurify.sanitize(safeHtml)"></div>
</template>

<script setup lang="ts">
import DOMPurify from "dompurify";

const props = defineProps<{ safeHtml: string }>();
const sanitized = DOMPurify.sanitize(props.safeHtml);
</script>
