"use strict";

const translations = {
  en: {
    skip: "Skip to content",
    docs: "Documentation",
    languages: "Language",
    hero1: "Laptop closed.",
    hero2: "Agent running 24/7.",
    run: "Run Claude Code or Codex on a server.",
    access: "No need to give your agent full access to your laptop.",
    waitlistAction: "Join the waitlist",
    trial: "Free Trial",
    free: "Join the waitlist with GitHub",
    start: "Quick start on your own server",
    security: "Why give an agent access to your personal files?",
    localRisk: "You ask for a bug fix. With full access on your laptop, an agent can read documents in Downloads or accidentally delete files from another project.",
    remote: "In CLIHost Cloud, your agent will run commands on a server. Opening a terminal in your browser doesn’t automatically share your laptop’s folders.",
    scope: "Your agent may have access to files and tokens you upload. Share only the project it needs and limit the token to that repository.",
    scenarios: "Scenes",
    demo: "Example",
    desk: "Desk",
    deskAlt: "A man sits at an empty desk, both palms facing us.",
    deskTitle: "Look, no hands. The agent’s still working.",
    deskText: "I asked my agent to fix a coupon that applied twice and closed the tab. It’s running tests on the server. I can open the same terminal on my phone.",
    flight: "Flight",
    flightAlt: "A passenger wearing headphones looks out over the clouds.",
    flightTitle: "Airplane mode is for passengers",
    flightText: "I could run caffeinate to keep my Mac awake. That still won’t get me Wi‑Fi at 30,000 feet. My laptop’s in my backpack in the overhead bin. My agent’s on the server. I’ll check in when we land.",
    ride: "Bike",
    rideAlt: "A woman cycles beside a lake.",
    rideTitle: "I’m out for a ride. My agent’s on a test run.",
    rideText: "Before heading out, I asked my agent to look into a login bug. I left my laptop at home. I’ll check the results on my phone at the next stop.",
    shop: "Store",
    shopAlt: "A man looks into his grocery cart.",
    shopTitle: "Milk, bread, no laptop.",
    shopText: "I once pushed an open laptop around the supermarket in my cart to keep my agent running. Now the cart is just for groceries. My agent runs on the server.",
    cafe: "Café",
    cafeAlt: "A man holds his empty espresso cup upside down over the saucer.",
    cafeTitle: "Out of coffee. Codex was still thinking.",
    cafeText: "Half an hour in, I started to wonder. After an hour, Codex had a plan but hadn’t written a line of code. Why was I still sitting in that café? That’s how CLIHost started.",
    quotaPlanned: "In development",
    quotaTitle: "Out of quota? Keep the task going.",
    quotaCopy: "CLIHost will be able to switch automatically to another available AI, for example from Codex to Claude Code, preserving your project, files and the next step of the task.",
    quotaControl: "Choose how to use your quotas",
    quotaModes: "Select manually, work at your chosen pace, or switch automatically between authorized providers and major agents. If all quotas are exhausted, the task waits for a reset.",
    quotaRoadmap: "Follow development",
    selfTitle: "“Remind me tomorrow” again?",
    restart: "If you have to put off updates and restarts to keep your agent running, is that really 24/7?",
    selfCopy: "With CLIHost on your own server, you can click “Restart Now.” Your agent keeps working while your laptop updates.",
    install: "Run CLIHost with Docker",
    included: "The Docker image includes Claude Code, Codex, OpenCode, tmux and SSH.",
    alpha: "Sign in with GitHub to join the free alpha waitlist or check your application. Access is granted separately.",
    join: "Join with GitHub",
    limits: "What data can my agent access?",
    issues: "Issues"
  },
  "zh-Hans": {
    skip: "跳转到正文",
    docs: "文档",
    languages: "语言",
    hero1: "合上电脑，",
    hero2: "智能体 24/7 运行。",
    run: "在服务器上运行 Claude Code 或 Codex。",
    access: "无需让智能体完全访问你的电脑。",
    waitlistAction: "加入候补名单",
    trial: "免费试用",
    free: "通过 GitHub 加入候补名单",
    start: "在自己的服务器上快速部署",
    security: "智能体为什么需要访问你的私人文件？",
    localRisk: "你只想修复一个错误。但如果授予本地智能体完全访问权限，它就有可能读取“下载”文件夹中的文档，甚至误删其他项目的文件。",
    remote: "在 CLIHost Cloud 中，智能体将在服务器上运行命令。在浏览器中打开终端不会自动共享电脑上的文件夹。",
    scope: "智能体可能会访问你上传的文件和令牌。请只上传所需的项目，并将令牌的权限限定在该代码仓库内。",
    scenarios: "场景",
    demo: "示例",
    desk: "桌前",
    deskAlt: "男子坐在空桌前，举起双手，掌心朝外。",
    deskTitle: "双手举起来，智能体照常工作。",
    deskText: "我让智能体查查优惠券为什么抵扣了两次，然后关掉了标签页。它正在服务器上跑测试，我用手机就能打开同一个终端。",
    flight: "飞机",
    flightAlt: "戴着耳机的乘客望向舷窗外的云海。",
    flightTitle: "只有你开了飞行模式",
    flightText: "用 caffeinate 能让 Mac 保持唤醒，却变不出机上 Wi‑Fi。现在电脑放在头顶行李架的背包里，智能体在服务器上工作。落地后再看结果。",
    ride: "骑行",
    rideAlt: "一位女士骑车沿湖前行。",
    rideTitle: "我骑车，智能体跑测试。",
    rideText: "出发前，我让智能体排查登录故障。电脑留在家里，等骑到休息点再用手机看看它查到了什么。",
    shop: "超市",
    shopAlt: "男子看向装满食物的购物车。",
    shopTitle: "出门买牛奶，电脑留在家。",
    shopText: "为了让智能体继续工作，我真的把打开的笔记本放在购物车里推着逛过超市。现在购物车里只有食物，智能体在服务器上运行。",
    cafe: "咖啡馆",
    cafeAlt: "男子把空咖啡杯倒扣在茶碟上方。",
    cafeTitle: "咖啡喝完了，Codex 还在想。",
    cafeText: "在咖啡馆坐了半小时，我开始觉得不太对。过了整整一小时，Codex 只做了计划，一行代码都没写。我为什么得在旁边等着？CLIHost 就这样诞生了。",
    quotaPlanned: "开发中",
    quotaTitle: "额度用完了？任务继续。",
    quotaCopy: "CLIHost 将支持自动切换到另一个可用的 AI，例如从 Codex 切换到 Claude Code，并保留项目、文件及任务的下一步。",
    quotaControl: "选择额度管理方式",
    quotaModes: "手动选择、按设定节奏工作，或在已授权的服务商和主流智能体之间自动切换。如果所有额度均已耗尽，任务将等待额度重置。",
    quotaRoadmap: "关注开发进度",
    selfTitle: "又要点“明天提醒我”？",
    restart: "为了让智能体继续运行，连笔记本更新和重启都得推迟，这还算得上 24/7 吗？",
    selfCopy: "把 CLIHost 部署在自己的服务器上，就能放心点击“立即重启”。笔记本更新期间，智能体照常工作。",
    install: "用 Docker 运行 CLIHost",
    included: "Docker 镜像已包含 Claude Code、Codex、OpenCode、tmux 和 SSH。",
    alpha: "通过 GitHub 登录即可加入免费内测候补名单或查看申请状态。使用权限将另行开通。",
    join: "通过 GitHub 加入候补名单",
    limits: "智能体可以访问哪些数据？",
    issues: "问题反馈"
  }
};

const locale = document.querySelector(".locale");
const language = document.getElementById("language");
const labels = document.querySelectorAll("[data-i18n]");
translations.ru = {};
for (const label of labels) {
  translations.ru[label.dataset.i18n] = label instanceof HTMLImageElement ? label.alt : label.textContent;
}

const signup = document.getElementById("waitlist");
const primary = document.querySelector(".actions .primary");

function switchLanguage(lang) {
  const copy = translations[lang];
  locale.querySelector("[aria-current]")?.removeAttribute("aria-current");
  const selected = locale.querySelector('button[lang="' + lang + '"]');
  selected.setAttribute("aria-current", "true");
  language.textContent = selected.value;
  signup.search = "?lang=" + lang;
  primary.href = signup.href;
  document.documentElement.lang = lang;
  for (const label of labels) {
    const text = copy[label.dataset.i18n];
    if (label instanceof HTMLImageElement) label.alt = text;
    else label.textContent = text;
  }
}

const url = new URL(location.href);
const requested = url.searchParams.get("lang");
const preferred = (navigator.languages || [navigator.language])
  .map(locale => locale.toLowerCase().split("-")[0])
  .find(code => ["ru", "en", "zh"].includes(code));
const fallback = preferred === "zh" ? "zh-Hans" : preferred || "ru";
switchLanguage(Object.hasOwn(translations, requested) ? requested : fallback);
locale.hidden = false;
function closeLocale() {
  locale.open = false;
  locale.querySelector("summary").focus();
}
locale.addEventListener("click", event => {
  const button = event.target.closest("button");
  if (!button) return;
  switchLanguage(button.lang);
  const current = new URL(location.href);
  current.searchParams.set("lang", button.lang);
  history.replaceState(null, "", current);
  closeLocale();
});
locale.addEventListener("keydown", event => {
  if (locale.open && event.key === "Escape") closeLocale();
});
document.addEventListener("click", event => {
  if (!locale.contains(event.target)) locale.open = false;
});
locale.addEventListener("focusout", event => {
  if (event.relatedTarget && !locale.contains(event.relatedTarget)) locale.open = false;
});

const choices = document.querySelector(".choices");
const terminal = document.querySelector(".terminal");
choices.hidden = false;
const options = choices.querySelectorAll("button");
for (const button of options) {
  button.addEventListener("click", () => {
    for (const choice of options) {
      const id = choice.getAttribute("aria-controls");
      choice.setAttribute("aria-pressed", String(choice === button));
      const scene = document.getElementById(id);
      scene.hidden = choice !== button;
      if (!scene.hidden) {
        const image = scene.querySelector("img[data-src]");
        if (image) {
          // Keep the embedded thumbnail if a tab is opened offline.
          const full = new Image();
          full.src = image.dataset.src;
          delete image.dataset.src;
          full.decode().then(() => { image.src = full.src; })
            .catch(() => { image.dataset.src = full.src; });
        }
      }
      document.getElementById(id + "-output").hidden = choice !== button;
    }
  });
}

if ("IntersectionObserver" in window && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
  terminal.classList.add("demo", "waiting");
  const observer = new IntersectionObserver(([entry]) => {
    if (entry.intersectionRatio >= 0.5) {
      terminal.classList.remove("waiting");
      observer.disconnect();
    }
  }, { threshold: 0.5 });
  observer.observe(terminal);
}
