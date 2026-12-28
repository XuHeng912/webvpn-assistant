/**
 * HFUT WebVPN Assistant - popup UI logic.
 * Talks to the background service worker only via runtime messages.
 */
"use strict";

const $ = (id) => document.getElementById(id);

const STATUS_META = {
  no_credentials: ["ok", "未配置凭据", "请先在下方保存学号/工号与密码"],
  idle: ["", "就绪", "点击上方按钮连接 WebVPN"],
  connecting: ["busy", "检测中…", "正在检查当前登录状态"],
  restoring: ["busy", "恢复会话中…", "正在写回上次的会话 Cookie"],
  auto_login: ["busy", "自动登录中…", "正在后台自动填写并提交登录表单"],
  connected: ["ok", "已连接", "WebVPN 会话有效,可直接访问校内站点"],
  login_failed: ["err", "自动登录失败", "凭据可能已失效,请点击“修改”更新后再试"],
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
  const dotClass = meta[0] ? "status-dot " + meta[0] : "status-dot";
  $("statusDot").className = dotClass;
  $("statusText").textContent = meta[1];
  $("statusSub").textContent = st.detail || meta[2] || "";

  const connected = st.status === "connected";
  const btn = $("toggleBtn");
  btn.textContent = connected ? "断开连接" : "一键连接";
  btn.classList.toggle("danger", connected);
  btn.disabled = ["connecting", "restoring", "auto_login"].includes(st.status);

  $("credSummary").textContent = st.hasCredentials
    ? "已保存:" + (st.username || "(未命名)") + "(AES-256-GCM 加密)"
    : "尚未保存凭据";
  $("credForm").hidden = !!st.hasCredentials;
  $("credToggle").hidden = !st.hasCredentials;
}

async function refresh() {
  const st = await sendMsg({ type: "GET_STATE" });
  render(st);
}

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
    username,
    password,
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
  if (!window.confirm("确定清除保存在本机的凭据、加密密钥与会话快照吗?")) return;
  await sendMsg({ type: "CLEAR_ALL_DATA" });
  refresh();
});

refresh();
// Poll while the popup is open so auto-login progress shows up.
setInterval(refresh, 1500);
