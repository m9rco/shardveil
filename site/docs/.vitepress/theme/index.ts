import Teek from "vitepress-theme-teek";
import "vitepress-theme-teek/index.css";
import "./obsidian-cipher.css";
import HomeLanding from "./components/HomeLanding.vue";
import HomeHero from "./components/HomeHero.vue";
import InstallTabs from "./components/InstallTabs.vue";
import ProtocolPipeline from "./components/ProtocolPipeline.vue";
import MermaidDiagram from "./components/MermaidDiagram.vue";

export default {
  extends: Teek,
  enhanceApp({ app }) {
    app.component("HomeLanding", HomeLanding);
    app.component("HomeHero", HomeHero);
    app.component("InstallTabs", InstallTabs);
    app.component("ProtocolPipeline", ProtocolPipeline);
    app.component("MermaidDiagram", MermaidDiagram);
  },
};
