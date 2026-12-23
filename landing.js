"use strict";

const translations = {
  en: {
    title: "CLIHost — AI CLIs on your own server",
    description: "Run Claude Code, Codex and other CLIs in Docker on your server. Reconnect to the same web terminal from any device.",
    skip: "Skip to content",
    docs: "Documentation",
    languages: "Language",
    hero1: "Laptop closed.",
    hero2: "Agent running 24/7.",
    run: "Run Claude Code or Codex on your own server.",
    resume: "Return to the same session from any device.",
    start: "Quick start",
    session: "One session across devices",
    example: "Ask your agent to run the tests and close the tab. While the tests run on your server, open the same terminal in your phone’s browser to watch them finish.",
    demo: "Example",
    selfTitle: "On your own server",
    selfCopy: "Build the Docker image and follow the guide to set up terminal access. Claude Code, Codex, OpenCode, tmux and SSH are included.",
    install: "Setup guide",
    cloudCopy: "We’re preparing a free closed alpha for people who prefer a managed server. We plan to offer GitHub sign-in, a web terminal and an API.",
    closed: "The waitlist is not open yet.",
    issues: "Issues"
  },
  "zh-Hans": {
    title: "CLIHost — 在自己的服务器上运行 AI CLI",
    description: "在自己的服务器上通过 Docker 运行 Claude Code、Codex 等命令行工具。用任何设备重新连接到同一个网页终端。",
    skip: "跳转到正文",
    docs: "文档",
    languages: "语言",
    hero1: "合上电脑，",
    hero2: "智能体 24/7 运行。",
    run: "在自己的服务器上运行 Claude Code 或 Codex。",
    resume: "随时从任何设备回到同一个会话。",
    start: "快速入门",
    session: "不同设备，同一个会话",
    example: "让智能体运行测试，然后关闭标签页。测试会在服务器上继续运行。用手机浏览器打开同一个终端，就能看到测试完成的过程。",
    demo: "示例",
    selfTitle: "在自己的服务器上部署",
    selfCopy: "构建 Docker 镜像并按照指南配置终端访问权限。镜像已包含 Claude Code、Codex、OpenCode、tmux 和 SSH。",
    install: "部署指南",
    cloudCopy: "我们正在为没有自己服务器的用户筹备免费的封闭 Alpha 测试。计划支持 GitHub 登录、网页终端和 API。",
    closed: "候补名单尚未开放。",
    issues: "问题反馈"
  }
};

const language = document.getElementById("language");
const description = document.querySelector('meta[name="description"]');
const labels = document.querySelectorAll("[data-i18n]");
translations.ru = { title: document.title, description: description.content };
for (const label of labels) translations.ru[label.dataset.i18n] = label.textContent;

function switchLanguage(lang) {
  const copy = translations[lang];
  language.value = lang;
  document.documentElement.lang = lang;
  document.title = copy.title;
  description.content = copy.description;
  for (const label of labels) label.textContent = copy[label.dataset.i18n];
}

const url = new URL(location.href);
const requested = url.searchParams.get("lang");
const preferred = (navigator.languages || [navigator.language])
  .map(locale => locale.toLowerCase().split("-")[0])
  .find(code => ["ru", "en", "zh"].includes(code));
const fallback = preferred === "zh" ? "zh-Hans" : preferred || "ru";
switchLanguage(Object.hasOwn(translations, requested) ? requested : fallback);
language.parentElement.hidden = false;
language.addEventListener("change", () => {
  switchLanguage(language.value);
  const current = new URL(location.href);
  current.searchParams.set("lang", language.value);
  history.replaceState(null, "", current);
});

if ("IntersectionObserver" in window && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
  const terminal = document.querySelector(".terminal");
  terminal.classList.add("demo", "waiting");
  const observer = new IntersectionObserver(([entry]) => {
    if (entry.intersectionRatio >= 0.5) {
      terminal.classList.remove("waiting");
      observer.disconnect();
    }
  }, { threshold: 0.5 });
  observer.observe(terminal);
}
