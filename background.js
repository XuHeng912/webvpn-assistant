/**
 * HFUT WebVPN Assistant - background service worker (Manifest V3), v1.1.0.
 *
 * Flow:
 *  - "一键连接": probe session -> restore snapshot cookies -> auto login
 *  - "一键直达": build wengine proxy URL for an intranet target
 *    (e.g. http://222.195.7.248:8080), ensure login, then open it.
 */
import {
  encryptString,
  decryptString,
  encryptJson,
  decryptJson,
  wipeCryptoMaterial,
} from "./lib/crypto.js";
import { buildProxyUrl } from "./lib/wengine.js";

const WEBVPN_ENTRY = "https://webvpn.hfut.edu.cn/";
const COOKIE_DOMAINS = [
  "webvpn.hfut.edu.cn",
  "ids.hfut.edu.cn",
  "authserver.hfut.edu.cn",
];
const ALLOWED_DOMAIN_ROOT = "hfut.edu.cn";

const K = {
  USER: "hfut.username",
  PASS: "hfut.passwordBlob",
  SNAP: "hfut.sessionSnapshot",
  ARMED: "hfut.autoLogin",
  STATUS: "hfut.status",
  SITES: "hfut.sites",
};

/** Proxy URL waiting to be opened once login completes. */
let pendingDirectTarget = null;

// ---------- storage promise wrappers ----------

const storageGet = (keys) =>
  new Promise((res) => chrome.storage.local.get(keys, (r) => res(r)));
const storageSet = (obj) =>
  new Promise((res) => chrome.storage.local.set(obj, () => res()));
const storageRemove = (keys) =>
  new Promise((res) => chrome.storage.local.remove(keys, () => res()));
const sessionGet = (keys) =>
  new Promise((res) => {
    if (!chrome.storage.session) {
      res({});
      return;
    }
    chrome.storage.session.get(keys, (r) => res(r));
  });
const sessionSet = (obj) =>
  new Promise((res) => {
    if (!chrome.storage.session) {
      res();
      return;
    }
    chrome.storage.session.set(obj, () => res());
  });

// ---------- state ----------

async function setState(status, detail) {
  await sessionSet({ [K.STATUS]: { status, detail: detail || "", at: Date.now() } });
}

async function getState() {
  const stored = await storageGet([K.USER, K.PASS, K.SITES]);
  const hasCredentials = !!(stored[K.USER] && stored[K.PASS]);
  const snap = await sessionGet([K.STATUS]);
  const statusSnap = snap && snap[K.STATUS];
  const status =
    statusSnap && statusSnap.status
      ? statusSnap.status
      : hasCredentials
        ? "idle"
        : "no_credentials";
  return {
    status,
    detail: statusSnap ? statusSnap.detail || "" : "",
    hasCredentials,
    username: stored[K.USER] || "",
    sites: Array.isArray(stored[K.SITES]) ? stored[K.SITES] : [],
  };
}

// ---------- session probing ----------

async function probeLoginState() {
  try {
    const resp = await fetch(WEBVPN_ENTRY, {
      credentials: "include",
      redirect: "follow",
      cache: "no-store",
    });
    const text = await resp.text();
    const hasLoginForm = /<input[^>]+type=["']?password/i.test(text);
    return { loggedIn: !hasLoginForm, url: resp.url || WEBVPN_ENTRY };
  } catch (e) {
    return { loggedIn: false, error: String(e) };
  }
}

// ---------- cookie handling (strict whitelist) ----------

function isAllowedCookieDomain(domain) {
  if (typeof domain !== "string" || !domain) return false;
  const d = domain.startsWith(".") ? domain.slice(1) : domain;
  return d === ALLOWED_DOMAIN_ROOT || d.endsWith("." + ALLOWED_DOMAIN_ROOT);
}

function cookieUrl(cookie) {
  const host = cookie.domain.startsWith(".")
    ? cookie.domain.slice(1)
    : cookie.domain;
  return "https://" + host + (cookie.path || "/");
}

async function captureCookies() {
  const found = [];
  for (const domain of COOKIE_DOMAINS) {
    const cookies = await chrome.cookies.getAll({ domain });
    found.push(...cookies);
  }
  const seen = new Set();
  const out = [];
  for (const c of found) {
    if (!isAllowedCookieDomain(c.domain)) continue;
    const key = c.domain + "|" + c.path + "|" + c.name;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      name: c.name,
      value: c.value,
      domain: c.domain,
      path: c.path,
      secure: !!c.secure,
      httpOnly: !!c.httpOnly,
      hostOnly: !!c.hostOnly,
      sameSite: c.sameSite,
      expirationDate: c.expirationDate,
    });
  }
  return out;
}

async function restoreCookies(snap) {
  if (!Array.isArray(snap)) return;
  for (const c of snap) {
    if (!c || typeof c.name !== "string" || !isAllowedCookieDomain(c.domain)) {
      continue;
    }
    try {
      await chrome.cookies.remove({ url: cookieUrl(c), name: c.name });
    } catch (_) {
      /* removing a missing cookie is fine */
    }
    const details = {
      url: cookieUrl(c),
      name: c.name,
      value: String(c.value == null ? "" : c.value),
      path: c.path || "/",
      secure: c.secure !== false,
      httpOnly: !!c.httpOnly,
    };
    if (typeof c.expirationDate === "number" && isFinite(c.expirationDate)) {
      details.expirationDate = c.expirationDate;
    }
    if (
      c.sameSite === "no_restriction" ||
      c.sameSite === "lax" ||
      c.sameSite === "strict"
    ) {
      details.sameSite = c.sameSite;
    }
    if (!c.hostOnly && typeof c.domain === "string" && c.domain.startsWith(".")) {
      details.domain = c.domain;
    }
    try {
      await chrome.cookies.set(details);
    } catch (_) {
      /* skip cookies the browser refuses to restore */
    }
  }
}

async function clearSiteCookies() {
  for (const domain of COOKIE_DOMAINS) {
    const cookies = await chrome.cookies.getAll({ domain });
    for (const c of cookies) {
      if (!isAllowedCookieDomain(c.domain)) continue;
      try {
        await chrome.cookies.remove({ url: cookieUrl(c), name: c.name });
      } catch (_) {
        /* ignore */
      }
    }
  }
}

// ---------- connect / direct flows ----------

async function onConnected(detail, tabId) {
  const snap = await captureCookies();
  if (snap.length) {
    const blob = await encryptJson(snap);
    await storageSet({ [K.SNAP]: blob });
  }
  await storageRemove([K.ARMED]);

  if (pendingDirectTarget) {
    const url = pendingDirectTarget;
    pendingDirectTarget = null;
    await setState("connected", "已登录,正在打开目标站点…");
    if (typeof tabId === "number") {
      try {
        await chrome.tabs.update(tabId, { url: url, active: true });
      } catch (_) {
        await chrome.tabs.create({ url: url, active: true });
      }
    } else {
      await chrome.tabs.create({ url: url, active: true });
    }
    await setState("connected", detail || "目标站点已通过 WebVPN 打开");
    return;
  }

  await setState("connected", detail || "WebVPN 会话有效");
  if (typeof tabId === "number") {
    try {
      await chrome.tabs.update(tabId, { url: WEBVPN_ENTRY, active: true });
    } catch (_) {
      /* tab may be gone */
    }
  }
}

async function connect() {
  try {
    const stored = await storageGet([K.USER, K.PASS]);
    if (!stored[K.USER] || !stored[K.PASS]) {
      pendingDirectTarget = null;
      await setState("no_credentials", "请先在弹窗中保存账号凭据");
      return { ok: false };
    }

    await setState("connecting", "正在检测当前登录状态…");
    const probe1 = await probeLoginState();
    if (probe1.loggedIn) {
      await onConnected("会话有效,无需重新登录", null);
      return { ok: true };
    }

    const snapStored = await storageGet([K.SNAP]);
    const snapBlob = snapStored[K.SNAP];
    if (snapBlob) {
      await setState("restoring", "正在恢复上次会话 Cookie…");
      let snap = [];
      try {
        snap = await decryptJson(snapBlob);
      } catch (_) {
        snap = [];
      }
      if (Array.isArray(snap) && snap.length) {
        await restoreCookies(snap);
        const probe2 = await probeLoginState();
        if (probe2.loggedIn) {
          await onConnected("会话 Cookie 已恢复", null);
          return { ok: true };
        }
      }
      // snapshot did not work: server-side session expired
      await storageRemove([K.SNAP]);
    }

    await setState("auto_login", "快照已失效(服务端会话过期),正在重新登录…");
    const tab = await chrome.tabs.create({ url: WEBVPN_ENTRY, active: false });
    await storageSet({
      [K.ARMED]: { armed: true, at: Date.now(), tabId: tab.id },
    });
    return { ok: true, autoLogin: true };
  } catch (e) {
    pendingDirectTarget = null;
    await setState("error", String((e && e.message) || e));
    return { ok: false, error: String(e) };
  }
}

/**
 * 一键直达: build the wengine proxy URL for an intranet target,
 * make sure the WebVPN session is alive, then open the target.
 */
async function directOpen(msg) {
  const target = String((msg && msg.target) || "").trim();
  let proxyUrl;
  try {
    proxyUrl = await buildProxyUrl(target);
  } catch (e) {
    await setState("error", "目标地址无效:" + String((e && e.message) || e));
    return { ok: false, error: "invalid_url" };
  }

  const stored = await storageGet([K.USER, K.PASS]);
  if (!stored[K.USER] || !stored[K.PASS]) {
    await setState("no_credentials", "请先保存账号凭据,再使用一键直达");
    return { ok: false, error: "no_credentials" };
  }

  await setState("connecting", "正在检查 WebVPN 登录状态…");
  const probe = await probeLoginState();
  if (probe.loggedIn) {
    await chrome.tabs.create({ url: proxyUrl, active: true });
    await setState("connected", "目标站点已通过 WebVPN 打开");
    return { ok: true };
  }

  pendingDirectTarget = proxyUrl;
  const r = await connect();
  if (r && r.ok === false) pendingDirectTarget = null;
  return r;
}

/**
 * 软断开(v1.2.2):只清除浏览器内的 WebVPN Cookie,停止使用会话;
 * 加密快照保留,之后点"一键连接/直达"可直接恢复,无需重新登录。
 * 彻底登出请使用"清除全部本地数据"(删快照 + 删凭据 + 清 Cookie)。
 */
async function disconnect() {
  await clearSiteCookies();
  await storageRemove([K.ARMED]);
  // K.SNAP 保留:重连时恢复
  pendingDirectTarget = null;
  await setState("idle", "已断开(快照已保留,点按钮可一键恢复)");
  return { ok: true };
}

async function clearAllData() {
  await clearSiteCookies();
  await wipeCryptoMaterial();
  await storageRemove([K.SNAP, K.ARMED, K.SITES]);
  pendingDirectTarget = null;
  await setState("no_credentials", "所有本地数据已清除");
  return { ok: true };
}

// ---------- message handlers ----------

async function saveCredentials(msg) {
  const username = String((msg && msg.username) || "").trim();
  const password = String((msg && msg.password) || "");
  if (!username || !password || username.length > 64 || password.length > 128) {
    return { ok: false, error: "invalid_input" };
  }
  const blob = await encryptString(password);
  await storageSet({ [K.USER]: username, [K.PASS]: blob });
  await setState("idle", "凭据已保存(本地加密)");
  return { ok: true };
}

async function handleGetCredentials(sender) {
  const stored = await storageGet([K.ARMED, K.USER, K.PASS]);
  const armed = stored[K.ARMED];
  const senderTabOk =
    !!(sender && sender.tab && armed && sender.tab.id === armed.tabId);
  let hostOk = false;
  try {
    const u = new URL(sender.url);
    hostOk =
      u.protocol === "https:" &&
      COOKIE_DOMAINS.some(
        (d) => u.hostname === d || u.hostname.endsWith("." + d)
      );
  } catch (_) {
    hostOk = false;
  }
  if (!senderTabOk || !hostOk) return { error: "denied" };

  const username = stored[K.USER];
  const blob = stored[K.PASS];
  if (!username || !blob) return { error: "no_credentials" };
  try {
    const password = await decryptString(blob);
    return { username, password };
  } catch (_) {
    return { error: "decrypt_failed" };
  }
}

async function handleLoginSuccess(sender) {
  const stored = await storageGet([K.ARMED]);
  const armed = stored[K.ARMED];
  const tabId = armed && armed.tabId;
  await onConnected("登录成功,会话 Cookie 已加密快照", tabId);
}

async function handleNeedManual(sender) {
  await setState(
    "manual_required",
    "登录页含验证码:已自动填好账号密码,请输入验证码并点击登录"
  );
  const tabId = sender && sender.tab && sender.tab.id;
  if (typeof tabId === "number") {
    try {
      await chrome.tabs.update(tabId, { active: true });
    } catch (_) {
      /* ignore */
    }
  }
}

async function handleLoginFailed(msg, sender) {
  pendingDirectTarget = null;
  await storageRemove([K.ARMED]);
  const reasonMap = {
    form_not_found: "未能识别登录表单,学校页面结构可能已变化",
    no_credentials: "未找到已保存的凭据",
    decrypt_failed: "本地解密失败,请重新保存凭据",
    denied: "凭证请求未通过安全校验",
  };
  const detail =
    reasonMap[(msg && msg.reason) || ""] ||
    "自动登录未成功,账号或密码可能不正确";
  await setState("login_failed", detail);
  const tabId = sender && sender.tab && sender.tab.id;
  if (typeof tabId === "number") {
    try {
      await chrome.tabs.update(tabId, { active: true });
    } catch (_) {
      /* ignore */
    }
  }
}

async function addSite(msg) {
  const url = String((msg && msg.url) || "").trim();
  const name = String((msg && msg.name) || "").trim().slice(0, 24);
  try {
    await buildProxyUrl(url);
  } catch (_) {
    return { ok: false, error: "invalid_url" };
  }
  const stored = await storageGet([K.SITES]);
  const sites = Array.isArray(stored[K.SITES]) ? stored[K.SITES] : [];
  if (sites.some((s) => s && s.url === url)) {
    return { ok: false, error: "duplicate" };
  }
  sites.push({ name: name || url, url: url });
  await storageSet({ [K.SITES]: sites.slice(0, 20) });
  return { ok: true };
}

async function removeSite(msg) {
  const url = String((msg && msg.url) || "");
  const stored = await storageGet([K.SITES]);
  const sites = (Array.isArray(stored[K.SITES]) ? stored[K.SITES] : []).filter(
    (s) => s && s.url !== url
  );
  await storageSet({ [K.SITES]: sites });
  return { ok: true };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      switch (msg && msg.type) {
        case "GET_STATE":
          sendResponse(await getState());
          break;
        case "SAVE_CREDENTIALS":
          sendResponse(await saveCredentials(msg));
          break;
        case "CONNECT":
          sendResponse(await connect());
          break;
        case "DISCONNECT":
          sendResponse(await disconnect());
          break;
        case "CLEAR_ALL_DATA":
          sendResponse(await clearAllData());
          break;
        case "DIRECT_OPEN":
          sendResponse(await directOpen(msg));
          break;
        case "ADD_SITE":
          sendResponse(await addSite(msg));
          break;
        case "REMOVE_SITE":
          sendResponse(await removeSite(msg));
          break;
        case "GET_CREDENTIALS":
          sendResponse(await handleGetCredentials(sender));
          break;
        case "AUTO_LOGIN_NEED_MANUAL":
          await handleNeedManual(sender);
          sendResponse({ ok: true });
          break;
        case "AUTO_LOGIN_SUBMITTED":
          await setState("auto_login", "已提交登录表单,等待跳转…");
          sendResponse({ ok: true });
          break;
        case "LOGIN_SUCCESS":
          await handleLoginSuccess(sender);
          sendResponse({ ok: true });
          break;
        case "LOGIN_FAILED":
          await handleLoginFailed(msg, sender);
          sendResponse({ ok: true });
          break;
        default:
          sendResponse({ error: "unknown_message" });
      }
    } catch (e) {
      sendResponse({ error: String((e && e.message) || e) });
    }
  })();
  return true;
});

// ---------- session keepalive (v1.2.0) ----------
//
// Chrome alarms wake the dormant service worker every 25 minutes:
//  - session alive  -> refresh the encrypted cookie snapshot
//  - session dead   -> silently restore the snapshot (no tabs, no login
//                      page). If the server session is truly expired the
//                      snapshot is dropped and the next button press
//                      triggers the auto-login flow.

async function ensureKeepaliveAlarm() {
  try {
    await chrome.alarms.create("hfut-keepalive", {
      delayInMinutes: 1,
      periodInMinutes: 25,
    });
  } catch (_) {
    /* alarms unavailable in this browser */
  }
}

async function refreshSnapshot() {
  const snap = await captureCookies();
  if (snap.length) {
    const blob = await encryptJson(snap);
    await storageSet({ [K.SNAP]: blob });
  }
}

if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (!alarm || alarm.name !== "hfut-keepalive") return;
    (async () => {
      try {
        const probe = await probeLoginState();
        if (probe.loggedIn) {
          await refreshSnapshot();
          await setState("connected", "会话保活中(快照已自动刷新)");
          return;
        }
        const snapStored = await storageGet([K.SNAP]);
        const snapBlob = snapStored[K.SNAP];
        if (!snapBlob) return;
        let snap = [];
        try {
          snap = await decryptJson(snapBlob);
        } catch (_) {
          snap = [];
        }
        if (!Array.isArray(snap) || !snap.length) return;
        await restoreCookies(snap);
        const probe2 = await probeLoginState();
        if (probe2.loggedIn) {
          await refreshSnapshot();
          await setState("connected", "WebVPN 会话已后台自动恢复");
        } else {
          await storageRemove([K.SNAP]);
          await setState("idle", "服务端会话已过期,点按钮将自动登录");
        }
      } catch (_) {
        /* keepalive must never throw */
      }
    })();
  });
}

chrome.runtime.onInstalled.addListener(async () => {
  const st = await getState();
  await setState(st.status, "已安装/更新到 v1.2.0(会话保活 + 重启后台恢复)");
  await ensureKeepaliveAlarm();
});

if (chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(async () => {
    await ensureKeepaliveAlarm();
    try {
      const stored = await storageGet([K.SNAP]);
      const snapBlob = stored[K.SNAP];
      let snap = [];
      try {
        snap = snapBlob ? await decryptJson(snapBlob) : [];
      } catch (_) {
        snap = [];
      }
      const probe1 = await probeLoginState();
      if (probe1.loggedIn) {
        await refreshSnapshot();
        await setState("connected", "会话有效(重启后保持)");
        return;
      }
      if (Array.isArray(snap) && snap.length) {
        await restoreCookies(snap);
        const probe2 = await probeLoginState();
        if (probe2.loggedIn) {
          await refreshSnapshot();
          await setState("connected", "浏览器重启,会话已自动恢复(免登录)");
        } else {
          await storageRemove([K.SNAP]);
          await setState("idle", "服务端会话已过期,点按钮将自动登录");
        }
      } else {
        await setState("idle", "会话待恢复/登录,点按钮即可");
      }
    } catch (_) {
      /* startup restore must never throw */
    }
  });
}

