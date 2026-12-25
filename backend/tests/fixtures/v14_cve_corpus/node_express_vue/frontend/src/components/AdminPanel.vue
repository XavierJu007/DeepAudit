<template>
  <div>
    <button v-hasRole="'admin'" @click="grantRole">Grant Role</button>
    <button v-hasRole="'admin'" @click="removeUser">Delete User</button>
  </div>
</template>

<script setup lang="ts">
import axios from "axios";

async function grantRole() {
  await axios.post("/api/admin/roles", { role: "admin" });
}

async function removeUser(id: string) {
  await axios.delete(`/api/admin/users/${id}`);
}
</script>
