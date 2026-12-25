<template>
  <div v-html="commentsHtml"></div>
</template>

<script setup lang="ts">
import axios from "axios";

let commentsHtml = "";

async function loadComments() {
  const resp = await axios.get("/api/comments");
  commentsHtml = resp.data;
}
</script>
