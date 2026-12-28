/**
 * HFUT WebVPN Assistant - background service worker (Manifest V3).
 *
 * Responsibilities:
 *  - connect flow: probe session -> restore snapshot cookies -> auto login
 *  - credential encryption handoff (crypto in lib/crypto.js)
 *  - strict, whitelisted cookie snapshot / restore / clear (anti-pollution)
 *  - serve decrypted credentials ONLY to the armed login tab on HFUT hosts
 */
import {
  encryptString,
  decryptString,
  encryptJson,
  decryptJson,
  wipeCryptoMaterial,
} from "./lib/crypto.js";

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
};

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
  const stored = await storageGet([K.USER, K.PASS]);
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

/** Capture login-related cookies of the whitelisted domains only. */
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

/**
 * Restore snapshot cookies. Every cookie is validated against the HFUT
 * domain whitelist, and stale cookies of the same name are removed first
 * so no unexpected values can survive or get duplicated (anti-pollution).
 */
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

/** Delete every whitelisted-domain cookie (used by "disconnect"). */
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

// ---------- connect / disconnect flows ----------

async function onConnected(detail, tabId) {
  const snap = await captureCookies();
  if (snap.length) {
    const blob = await encryptJson(snap);
    await storageSet({ [K.SNAP]: blob });
  }
  await storageRemove([K.ARMED]);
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
      // stale snapshot: drop it entirely instead of keeping polluted data
      await storageRemove([K.SNAP]);
    }

    await setState("auto_login", "正在打开登录页并自动填写…");
    const tab = await chrome.tabs.create({ url: WEBVPN_ENTRY, active: false });
    await storageSet({
      [K.ARMED]: { armed: true, at: Date.now(), tabId: tab.id },
    });
    return { ok: true, autoLogin: true };
  } catch (e) {
    await setState("error", String((e && e.message) || e));
    return { ok: false, error: String(e) };
  }
}

async function disconnect() {
  await clearSiteCookies();
  await storageRemove([K.SNAP, K.ARMED]);
  await setState("idle", "已清除 WebVPN 会话 Cookie");
  return { ok: true };
}

async function clearAllData() {
  await clearSiteCookies();
  await wipeCryptoMaterial();
  await storageRemove([K.SNAP, K.ARMED]);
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

/**
 * Serve decrypted credentials ONLY when both checks pass:
 *  1. the asking tab is exactly the tab armed by "connect"
 *  2. the asking document is on a whitelisted HTTPS HFUT host
 * Credentials never touch disk in plaintext.
 */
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

async function handleLoginFailed(msg, sender) {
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
  // Bring the login tab to the front so the user can log in manually.
  const tabId = sender && sender.tab && sender.tab.id;
  if (typeof tabId === "number") {
    try {
      await chrome.tabs.update(tabId, { active: true });
    } catch (_) {
      /* ignore */
    }
  }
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
        default:
          sendResponse({ error: "unknown_message" });
      }
    } catch (e) {
      sendResponse({ error: String((e && e.message) || e) });
    }
  })();
  return true; // keep channel open for the async response
});

chrome.runtime.onInstalled.addListener(async () => {
  const st = await getState();
  await setState(st.status, "已安装/更新,欢迎使用 HFUT WebVPN Assistant");
});
