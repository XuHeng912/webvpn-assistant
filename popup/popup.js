/**
 * HFUT WebVPN Assistant - popup UI logic, v1.1.0.
 * 一键直达内网站点 + 一键连接 WebVPN + 凭据管理。
 */
"use strict";

const $ = (id) => document.getElementById(id);

const STATUS_META = {
  no_credentials: ["", "未配置凭据", "请先在下方保存学号/工号与密码"],
  idle: ["", "就绪", "可直接使用上方「一键直达」"],
  connecting: ["busy", "检测中…", "正在检查当前登录状态"],
  restoring: ["busy", "恢复会话中…", "正在写回上次的会话 Cookie"],
  auto_login: ["busy", "自动登录中…", "正在后台自动填写并提交登录表单"],
  connected: ["ok", "已连接", "WebVPN 会话有效,可直接访问校内站点"],
  login_failed: ["err", "自动登录失败", "凭据可能已失效,请点击「修改」更新后再试"],
  manual_required: ["warn", "需要输入验证码", "已自动填好账号密码,请在打开的登录页输入验证码并登录"],
  error: ["err", "出错了", ""],
};

function sendMsg(msg) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      void chrome.runtime.lastError;
      resolve(resp || {});
    });
  });
}

function render(st) {
  const meta = STATUS_META[st.status] || ["", "未知状态", st.detail || ""];
  $("statusDot").className = meta[0] ? "status-dot " + meta[0] : "status-dot";
  $("statusText").textContent = meta[1];
  $("statusSub").textContent = st.detail || meta[2] || "";

  const connected = st.status === "connected";
  const btn = $("toggleBtn");
  btn.textContent = connected ? "断开(保留快照)" : "一键连接 WebVPN";
  btn.classList.toggle("danger", connected);
  const busy = ["connecting", "restoring", "auto_login"].includes(st.status);
  btn.disabled = busy;
  $("directBtn").disabled = busy;

  // school selector
  const sel = $("schoolSelect");
  if (sel && Array.isArray(st.schools)) {
    const current = st.school ? st.school.id : "";
    if (sel.dataset.built !== "1" || sel.dataset.value !== current) {
      sel.innerHTML = "";
      for (const s of st.schools) {
        const opt = document.createElement("option");
        opt.value = s.id;
        opt.textContent = s.name;
        if (s.id === current) opt.selected = true;
        sel.appendChild(opt);
      }
      sel.dataset.built = "1";
      sel.dataset.value = current;
    }
  }
  // session countdown (estimate)
  const cd = $("countdown");
  if (cd) {
    if (st.status === "connected" && typeof st.sessionRemainingMs === "number") {
      const ms = st.sessionRemainingMs;
      cd.hidden = false;
      if (ms <= 0) {
        cd.textContent = "会话可能已过期,建议重新连接";
        cd.classList.add("expired");
      } else {
        const h = Math.floor(ms / 3600000);
        const m = Math.floor((ms % 3600000) / 60000);
        cd.textContent =
          "预计会话剩余 " + (h > 0 ? h + " 小时 " : "") + m + " 分钟(估算)";
        cd.classList.remove("expired");
      }
    } else {
      cd.hidden = true;
    }
  }
  $("credSummary").textContent = st.hasCredentials
    ? "已保存:" + (st.username || "(未命名)") + "(AES-256-GCM 加密)"
    : "尚未保存凭据";
  $("credForm").hidden = !!st.hasCredentials;
  $("credToggle").hidden = !st.hasCredentials;

  renderSites(st.sites || []);
}

function renderSites(sites) {
  const list = $("siteList");
  list.innerHTML = "";
  $("siteEmpty").hidden = sites.length > 0;
  $("saveSiteBtn").hidden = false;
  for (const s of sites) {
    const item = document.createElement("div");
    item.className = "site-item";
    const go = document.createElement("button");
    go.className = "site-go";
    go.textContent = s.name || s.url;
    go.title = s.url;
    go.addEventListener("click", async () => {
      go.disabled = true;
      await sendMsg({ type: "DIRECT_OPEN", target: s.url });
      setTimeout(refresh, 500);
    });
    const del = document.createElement("button");
    del.className = "site-del";
    del.textContent = "×";
    del.title = "删除该站点";
    del.addEventListener("click", async () => {
      await sendMsg({ type: "REMOVE_SITE", url: s.url });
      refresh();
    });
    item.appendChild(go);
    item.appendChild(del);
    list.appendChild(item);
  }
}

async function refresh() {
  const st = await sendMsg({ type: "GET_STATE" });
  render(st);
}

$("schoolSelect").addEventListener("change", async () => {
  const sel = $("schoolSelect");
  const id = sel.value;
  let customDomain = null;
  if (id === "custom") {
    customDomain = window.prompt(
      "输入你学校的 WebVPN 域名(仅支持 .edu.cn):\n例如 webvpn.xxx.edu.cn",
      ""
    );
    if (customDomain === null) {
      refresh();
      return;
    }
  }
  const resp = await sendMsg({
    type: "SET_SCHOOL",
    schoolId: id,
    customDomain: customDomain,
  });
  if (!resp || !resp.ok) {
    $("schoolHint").textContent =
      "切换失败:" + ((resp && resp.error) || "未知错误");
    if (resp && resp.error === "invalid_school") {
      $("schoolHint").textContent = "域名无效,请检查格式(如 webvpn.xxx.edu.cn)";
    }
  } else {
    $("schoolHint").textContent = "已切换,请确认凭据后连接";
  }
  refresh();
});

$("directBtn").addEventListener("click", async () => {
  const target = $("directInput").value.trim();
  if (!target) return;
  $("directBtn").disabled = true;
  const resp = await sendMsg({ type: "DIRECT_OPEN", target: target });
  if (resp && resp.error === "no_credentials") {
    $("credForm").hidden = false;
  }
  $("directBtn").disabled = false;
  setTimeout(refresh, 500);
  refresh();
});

$("directInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("directBtn").click();
});

$("saveSiteBtn").addEventListener("click", async () => {
  const target = $("directInput").value.trim();
  if (!target) return;
  const name = window.prompt("给这个站点起个名字(显示在列表中):", target);
  if (name === null) return;
  await sendMsg({ type: "ADD_SITE", url: target, name: name });
  refresh();
});

$("toggleBtn").addEventListener("click", async () => {
  const connected = $("toggleBtn").classList.contains("danger");
  $("toggleBtn").disabled = true;
  await sendMsg({ type: connected ? "DISCONNECT" : "CONNECT" });
  setTimeout(refresh, 400);
  refresh();
});

$("credForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("username").value.trim();
  const password = $("password").value;
  if (!username || !password) return;
  const resp = await sendMsg({
    type: "SAVE_CREDENTIALS",
    username: username,
    password: password,
  });
  if (resp.ok) {
    $("password").value = "";
  } else {
    $("statusSub").textContent = "保存失败:" + (resp.error || "未知错误");
  }
  refresh();
});

$("credToggle").addEventListener("click", () => {
  $("credForm").hidden = false;
  $("credToggle").hidden = true;
  $("username").value = "";
});

$("openWebvpnBtn").addEventListener("click", async () => {
  chrome.tabs.create({ url: "https://webvpn.hfut.edu.cn/" });
});

$("clearBtn").addEventListener("click", async () => {
  if (!window.confirm("确定清除保存在本机的凭据、加密密钥、站点列表与会话快照吗?")) return;
  await sendMsg({ type: "CLEAR_ALL_DATA" });
  refresh();
});

refresh();
setInterval(refresh, 1500);
