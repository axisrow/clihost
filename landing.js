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
    session: "Airplane mode is for passengers",
    awake: "Sure, you can leave your laptop open. On a Mac, you can even run",
    wifi: " in Terminal to keep it awake. That still won’t get you Wi‑Fi at 30,000 feet.",
    example: "Give your agent a task in CLIHost before takeoff. It keeps working on your server while you fly. When you land, open the same terminal on your phone.",
    task: "The same coupon applies twice. Fix the bug and run the tests.",
    demo: "Example",
    selfTitle: "“Remind me tomorrow” again?",
    restart: "If you have to put off updates and restarts to keep your agent running, is that really 24/7?",
    selfCopy: "With CLIHost on your own server, you can click “Restart Now.” Your agent keeps working while your laptop updates.",
    install: "Run CLIHost with Docker",
    included: "The Docker image includes Claude Code, Codex, OpenCode, tmux and SSH.",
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
    session: "只有你开了飞行模式",
    awake: "你当然可以让笔记本一直开着。用 Mac 的话，还可以在终端运行",
    wifi: " 来防止电脑休眠。可这条命令也变不出机上 Wi‑Fi。",
    example: "起飞前，在 CLIHost 里把任务交给智能体。飞行途中，它会在你的服务器上继续工作。落地后，用手机打开同一个终端就能看到进度。",
    task: "优惠券抵扣了两次。请修复并运行测试。",
    demo: "示例",
    selfTitle: "又要点“明天提醒我”？",
    restart: "为了让智能体继续运行，连笔记本更新和重启都得推迟，这还算得上 24/7 吗？",
    selfCopy: "把 CLIHost 部署在自己的服务器上，就能放心点击“立即重启”。笔记本更新期间，智能体照常工作。",
    install: "用 Docker 运行 CLIHost",
    included: "Docker 镜像已包含 Claude Code、Codex、OpenCode、tmux 和 SSH。",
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
