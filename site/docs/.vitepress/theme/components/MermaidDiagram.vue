<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from "vue";
import { useData } from "vitepress";

const props = defineProps<{ source: string }>();
const { isDark } = useData();
const svg = ref("");
const error = ref("");
let counter = 0;

async function render() {
  if (typeof window === "undefined") return;
  try {
    const mermaid = (await import("mermaid")).default;
    mermaid.initialize({
      startOnLoad: false,
      theme: isDark.value ? "dark" : "default",
      securityLevel: "loose",
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
    });
    counter += 1;
    const id = `sv-mermaid-${counter}-${Math.random().toString(36).slice(2, 8)}`;
    const result = await mermaid.render(id, props.source);
    svg.value = result.svg;
    error.value = "";
  } catch (err) {
    error.value = String(err);
  }
}

onMounted(render);
watch([() => props.source, isDark], render);
onUnmounted(() => {
  svg.value = "";
});
</script>

<template>
  <div class="sv-mermaid-box">
    <div v-if="svg" v-html="svg" />
    <pre v-else-if="error" style="text-align:left;font-size:0.8rem;color:#f59e0b;">{{ error }}</pre>
    <pre v-else style="text-align:left;font-size:0.8rem;opacity:0.65;">{{ source }}</pre>
  </div>
</template>
