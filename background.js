/**
 * HFUT/campus WebVPN Assistant - background service worker (Manifest V3), v1.1.0.
 *
 * - Multi-school: all school-specific values come from lib/schools.js
 *   (selected school kept in storage; optional host permissions are
 *   requested on switch; the login script is injected dynamically).
 * - Session countdown: login time + school sessionTtlHours estimate.
 * - Connect flow: probe -> restore snapshot cookies -> auto login.
 * - Direct access: rewrite intranet URLs via wengine cipher.
 */
import {
  encryptString,
  decryptString,
  encryptJson,
  decryptJson,
  wipeCryptoMaterial,
} from "./lib/crypto.js";
import { buildProxyUrl } from "./lib/wengine.js";
import {
  DEFAULT_SCHOOL_ID,
  resolveSchool,
  schoolOptions,
} from "./lib/schools.js";

const K = {
  USER: "hfut.username",
  PASS: "hfut.passwordBlob",
  SNAP: "hfut.sessionSnapshot",
  ARMED: "hfut.autoLogin",
  STATUS: "hfut.status",
  SITES: "hfut.sites",
  SCHOOL: "hfut.schoolId",
  CUSTOM: "hfut.customSchool",
  LOGIN_AT: "hfut.lastLoginAt",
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

// ---------- school resolution ----------

async function getSchool() {
  const stored = await storageGet([K.SCHOOL, K.CUSTOM]);
  const id = stored[K.SCHOOL] || DEFAULT_SCHOOL_ID;
  if (id === "custom" && stored[K.CUSTOM]) return stored[K.CUSTOM];
  return (
    resolveSchool(id) ||
    resolveSchool(DEFAULT_SCHOOL_ID)
  );
}

// ---------- state ----------

async function setState(status, detail) {
  await sessionSet({ [K.STATUS]: { status, detail: detail || "", at: Date.now() } });
}

async function getState() {
  const stored = await storageGet([
    K.USER,
    K.PASS,
    K.SITES,
    K.SCHOOL,
    K.CUSTOM,
    K.LOGIN_AT,
  ]);
  const hasCredentials = !!(stored[K.USER] && stored[K.PASS]);
  const snap = await sessionGet([K.STATUS]);
  const statusSnap = snap && snap[K.STATUS];
  const status =
    statusSnap && statusSnap.status
      ? statusSnap.status
      : hasCredentials
        ? "idle"
        : "no_credentials";
  const school =
    stored[K.SCHOOL] === "custom" && stored[K.CUSTOM]
      ? stored[K.CUSTOM]
      : resolveSchool(stored[K.SCHOOL] || DEFAULT_SCHOOL_ID);

  // countdown estimate
  let sessionRemainingMs = null;
  if (stored[K.LOGIN_AT] && school) {
    const ttl = (school.sessionTtlHours || 8) * 3600 * 1000;
    sessionRemainingMs = stored[K.LOGIN_AT] + ttl - Date.now();
    if (sessionRemainingMs < 0) sessionRemainingMs = 0;
  }

  return {
    status,
    detail: statusSnap ? statusSnap.detail || "" : "",
    hasCredentials,
    username: stored[K.USER] || "",
    sites: Array.isArray(stored[K.SITES]) ? stored[K.SITES] : [],
    school: school
      ? { id: school.id, name: school.name, webvpnOrigin: school.webvpnOrigin }
      : null,
    schools: schoolOptions(),
    sessionRemainingMs,
  };
}

// ---------- session probing ----------

async function probeLoginState(school) {
  const entry = school.webvpnOrigin + "/";
  try {
    const resp = await fetch(entry, {
      credentials: "include",
      redirect: "follow",
      cache: "no-store",
    });
    const text = await resp.text();
    const hasLoginForm = /<input[^>]+type=["']?password/i.test(text);
    return { loggedIn: !hasLoginForm, url: resp.url || entry };
  } catch (e) {
    return { loggedIn: false, error: String(e) };
  }
}

// ---------- cookie handling (strict per-school whitelist) ----------

function isAllowedCookieDomain(domain, school) {
  if (typeof domain !== "string" || !domain || !school) return false;
  const root = school.allowedDomainRoot;
  if (!root) return false;
  const d = domain.startsWith(".") ? domain.slice(1) : domain;
  return d === root || d.endsWith("." + root);
}

function cookieUrl(cookie) {
  const host = cookie.domain.startsWith(".")
    ? cookie.domain.slice(1)
    : cookie.domain;
  return "https://" + host + (cookie.path || "/");
}

async function captureCookies(school) {
  const found = [];
  for (const domain of school.cookieDomains || []) {
    const cookies = await chrome.cookies.getAll({ domain });
    found.push(...cookies);
  }
  const seen = new Set();
  const out = [];
  for (const c of found) {
    if (!isAllowedCookieDomain(c.domain, school)) continue;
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

async function restoreCookies(school, snap) {
  if (!Array.isArray(snap)) return;
  for (const c of snap) {
    if (!c || typeof c.name !== "string" || !isAllowedCookieDomain(c.domain, school)) {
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

async function clearSiteCookies(school) {
  for (const domain of school.cookieDomains || []) {
    const cookies = await chrome.cookies.getAll({ domain });
    for (const c of cookies) {
      if (!isAllowedCookieDomain(c.domain, school)) continue;
      try {
        await chrome.cookies.remove({ url: cookieUrl(c), name: c.name });
      } catch (_) {
        /* ignore */
      }
    }
  }
}

// ---------- dynamic login-script injection ----------

async function injectAutoLogin(tabId, school) {
  try {
    await chrome.scripting.executeScript({
      target: { tabId: tabId },
      func: (cfg) => {
        window.__CAMPUS_WEBVPN_SCHOOL = cfg;
      },
      args: [{ webvpnHost: school.webvpnHost }],
    });
    await chrome.scripting.executeScript({
      target: { tabId: tabId },
      files: ["content/auto-login.js"],
    });
  } catch (_) {
    /* page not injectable yet; onUpdated will retry */
  }
}

if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, info) => {
    if (info.status !== "complete") return;
    (async () => {
      try {
        const stored = await storageGet([K.ARMED]);
        const armed = stored[K.ARMED];
        if (!armed || armed.armed !== true || armed.tabId !== tabId) return;
        const school = await getSchool();
        await injectAutoLogin(tabId, school);
      } catch (_) {
        /* ignore */
      }
    })();
  });
}

// ---------- connect / direct flows ----------

async function refreshSnapshot(school) {
  const snap = await captureCookies(school);
  if (snap.length) {
    const blob = await encryptJson(snap);
    await storageSet({ [K.SNAP]: blob });
  }
}

async function onConnected(detail, tabId) {
  const school = await getSchool();
  await refreshSnapshot(school);
  await storageSet({ [K.LOGIN_AT]: Date.now() });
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
      await chrome.tabs.update(tabId, { url: school.webvpnOrigin + "/", active: true });
    } catch (_) {
      /* tab may be gone */
    }
  }
}

async function connect() {
  try {
    const school = await getSchool();
    const stored = await storageGet([K.USER, K.PASS]);
    if (!stored[K.USER] || !stored[K.PASS]) {
      pendingDirectTarget = null;
      await setState("no_credentials", "请先在弹窗中保存账号凭据");
      return { ok: false };
    }

    await setState("connecting", "正在检测当前登录状态…");
    const probe1 = await probeLoginState(school);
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
        await restoreCookies(school, snap);
        const probe2 = await probeLoginState(school);
        if (probe2.loggedIn) {
          await onConnected("会话 Cookie 已恢复", null);
          return { ok: true };
        }
      }
      // snapshot did not work: server-side session expired
      await storageRemove([K.SNAP, K.LOGIN_AT]);
    }

    await setState("auto_login", "正在打开登录页并自动填写…");
    const tab = await chrome.tabs.create({
      url: school.webvpnOrigin + "/",
      active: false,
    });
    await storageSet({
      [K.ARMED]: { armed: true, at: Date.now(), tabId: tab.id },
    });
    await injectAutoLogin(tab.id, school);
    return { ok: true, autoLogin: true };
  } catch (e) {
    pendingDirectTarget = null;
    await setState("error", String((e && e.message) || e));
    return { ok: false, error: String(e) };
  }
}

async function directOpen(msg) {
  const school = await getSchool();
  const target = String((msg && msg.target) || "").trim();
  let proxyUrl;
  try {
    proxyUrl = await buildProxyUrl(target, school.webvpnOrigin, school.wrdKey);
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
  const probe = await probeLoginState(school);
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

/** 软断开:清除浏览器内 Cookie,保留快照以便一键恢复。 */
async function disconnect() {
  const school = await getSchool();
  await clearSiteCookies(school);
  await storageRemove([K.ARMED]);
  pendingDirectTarget = null;
  await setState("idle", "已断开(快照已保留,点按钮可一键恢复)");
  return { ok: true };
}

async function clearAllData() {
  const school = await getSchool();
  await clearSiteCookies(school);
  await wipeCryptoMaterial();
  await storageRemove([K.SNAP, K.ARMED, K.SITES, K.LOGIN_AT]);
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

async function setSchool(msg) {
  const id = String((msg && msg.schoolId) || "");
  const customDomain = msg && msg.customDomain;
  const school = resolveSchool(id, customDomain);
  if (!school || (id === "custom" && !school.webvpnOrigin)) {
    return { ok: false, error: "invalid_school" };
  }
  // request optional host permissions for the new school (user gesture)
  try {
    const granted = await chrome.permissions.request({
      origins: school.permissionOrigins,
    });
    if (!granted) return { ok: false, error: "permission_denied" };
  } catch (e) {
    return { ok: false, error: "permission_error" };
  }
  // school switch invalidates session data; credentials are kept but may
  // need updating for the new school.
  const old = await getSchool();
  if (old) await clearSiteCookies(old);
  await storageRemove([K.SNAP, K.ARMED, K.LOGIN_AT]);
  const toSet = { [K.SCHOOL]: school.id };
  if (school.id === "custom") toSet[K.CUSTOM] = school;
  else await storageRemove([K.CUSTOM]);
  await storageSet(toSet);
  await setState(
    hasCred(),
    "已切换到 " + school.name + ",请确认账号凭据后连接"
  );
  return { ok: true, school: { id: school.id, name: school.name } };
}

async function hasCred() {
  const stored = await storageGet([K.USER, K.PASS]);
  return stored[K.USER] && stored[K.PASS] ? "idle" : "no_credentials";
}

async function handleGetCredentials(sender) {
  const school = await getSchool();
  const stored = await storageGet([K.ARMED, K.USER, K.PASS]);
  const armed = stored[K.ARMED];
  const senderTabOk =
    !!(sender && sender.tab && armed && sender.tab.id === armed.tabId);
  let hostOk = false;
  try {
    const u = new URL(sender.url);
    const domains = school.cookieDomains || [];
    hostOk =
      u.protocol === "https:" &&
      domains.some((d) => u.hostname === d || u.hostname.endsWith("." + d));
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

async function addSite(msg) {
  const school = await getSchool();
  const url = String((msg && msg.url) || "").trim();
  const name = String((msg && msg.name) || "").trim().slice(0, 24);
  try {
    await buildProxyUrl(url, school.webvpnOrigin, school.wrdKey);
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
        case "SET_SCHOOL":
          sendResponse(await setSchool(msg));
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
        case "AUTO_LOGIN_NEED_MANUAL":
          await handleNeedManual(sender);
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

// ---------- session keepalive ----------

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

if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (!alarm || alarm.name !== "hfut-keepalive") return;
    (async () => {
      try {
        const school = await getSchool();
        const probe = await probeLoginState(school);
        if (probe.loggedIn) {
          await refreshSnapshot(school);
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
        await restoreCookies(school, snap);
        const probe2 = await probeLoginState(school);
        if (probe2.loggedIn) {
          await refreshSnapshot(school);
          await setState("connected", "WebVPN 会话已后台自动恢复");
        } else {
          await storageRemove([K.SNAP, K.LOGIN_AT]);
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
  await setState(st.status, "已安装/更新到 v1.1.0(多学校 + 会话倒计时)");
  await ensureKeepaliveAlarm();
});

if (chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(async () => {
    await ensureKeepaliveAlarm();
    try {
      const school = await getSchool();
      const stored = await storageGet([K.SNAP]);
      const snapBlob = stored[K.SNAP];
      let snap = [];
      try {
        snap = snapBlob ? await decryptJson(snapBlob) : [];
      } catch (_) {
        snap = [];
      }
      const probe1 = await probeLoginState(school);
      if (probe1.loggedIn) {
        await refreshSnapshot(school);
        await setState("connected", "会话有效(重启后保持)");
        return;
      }
      if (Array.isArray(snap) && snap.length) {
        await restoreCookies(school, snap);
        const probe2 = await probeLoginState(school);
        if (probe2.loggedIn) {
          await refreshSnapshot(school);
          await setState("connected", "浏览器重启,会话已自动恢复(免登录)");
        } else {
          await storageRemove([K.SNAP, K.LOGIN_AT]);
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
