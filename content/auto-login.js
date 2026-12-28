/**
 * HFUT WebVPN Assistant - content script, v1.1.1.
 *
 * Runs only on whitelisted HFUT hosts. When the background worker has
 * "armed" an auto-login:
 *  - no captcha  -> fill username/password and submit automatically
 *  - captcha hit -> fill username/password ONLY, bring the tab to the
 *    front and let the user finish the captcha; the extension keeps the
 *    session snapshot flow afterwards (LOGIN_SUCCESS is still reported
 *    after the redirect).
 */
(() => {
  "use strict";

  const ARMED_KEY = "hfut.autoLogin";
  const SUBMIT_KEY = "hfutAutoLoginSubmittedAt";
  const MANUAL_KEY = "hfutAutoLoginManualAt";
  const ARMED_TTL_MS = 10 * 60 * 1000;
  const MANUAL_TTL_MS = 10 * 60 * 1000;
  const RETRY_GUARD_MS = 60 * 1000;
  const WEBVPN_HOST =
    (window.__CAMPUS_WEBVPN_SCHOOL && window.__CAMPUS_WEBVPN_SCHOOL.webvpnHost) ||
    "webvpn.hfut.edu.cn";

  const storageGet = (keys) =>
    new Promise((res) => chrome.storage.local.get(keys, (r) => res(r)));
  const storageRemove = (keys) =>
    new Promise((res) => chrome.storage.local.remove(keys, () => res()));
  const sendMsg = (msg) =>
    new Promise((res) =>
      chrome.runtime.sendMessage(msg, (r) => {
        void chrome.runtime.lastError;
        res(r || null);
      })
    );

  // ---------- form detection ----------

  function isVisible(el) {
    if (!el) return false;
    if (!el.getClientRects().length) return false;
    const st = getComputedStyle(el);
    return st.visibility !== "hidden" && st.display !== "none" && st.opacity !== "0";
  }

  function findPasswordInput() {
    const inputs = Array.from(
      document.querySelectorAll('input[type="password"]')
    ).filter(isVisible);
    return inputs[0] || null;
  }

  function findUsernameInput(pwd) {
    const scope = (pwd.closest && pwd.closest("form")) || document;
    const textInputs = Array.from(scope.querySelectorAll("input")).filter(
      (el) => {
        const t = (el.getAttribute("type") || "text").toLowerCase();
        return (
          ["text", "tel", "email", ""].includes(t) &&
          isVisible(el) &&
          !el.disabled &&
          !el.readOnly
        );
      }
    );
    const hint =
      /(user|account|login|student|staff|id_?card|学号|工号|账号|用户名|name)/i;
    const byHint = textInputs.find((el) =>
      hint.test(
        [el.id, el.name, el.placeholder, el.autocomplete, el.className].join(" ")
      )
    );
    return byHint || textInputs[textInputs.length - 1] || null;
  }

  // ---------- captcha detection (conservative) ----------

  const CAPTCHA_FIELD_RE =
    /(captcha|verifycode|verify[-_]?code|vcode|yzm|yanzhengma|checkcode|randcode|seccode|validation[-_]?code)/i;

  function detectCaptcha() {
    // 1) a visible input whose identifiers look like a captcha field
    const inputHit = Array.from(document.querySelectorAll("input")).find(
      (el) =>
        isVisible(el) &&
        CAPTCHA_FIELD_RE.test(
          [el.id, el.name, el.placeholder, el.className].join(" ")
        )
    );
    if (inputHit) return true;

    // 2) a captcha-looking image or canvas
    const imgHit = Array.from(
      document.querySelectorAll("img, canvas")
    ).find((el) =>
      CAPTCHA_FIELD_RE.test(
        [el.id, el.className, el.src, el.alt, el.title].join(" ")
      )
    );
    if (imgHit) return true;

    // 3) third-party slider widgets (geetest / tencent / netease yidun)
    const html = document.documentElement.innerHTML || "";
    if (/(geetest|tcaptcha|dun\.163\.com|gt\.js)/i.test(html)) return true;

    return false;
  }

  // ---------- filling (framework-safe) ----------

  function setNativeValue(el, value) {
    const desc = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(el),
      "value"
    );
    if (desc && desc.set) desc.set.call(el, value);
    else el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function flash(el) {
    try {
      const old = el.style.boxShadow;
      el.style.boxShadow = "0 0 0 3px rgba(64, 132, 244, 0.8)";
      setTimeout(() => {
        el.style.boxShadow = old;
      }, 1600);
    } catch (_) {
      /* cosmetic only */
    }
  }

  function submitForm(pwd) {
    const form = pwd.closest && pwd.closest("form");
    if (form) {
      if (typeof form.requestSubmit === "function") form.requestSubmit();
      else form.submit();
      return;
    }
    const candidates = Array.from(
      document.querySelectorAll(
        'button, input[type="submit"], input[type="button"], a.btn, a.button'
      )
    );
    const btn = candidates.find((b) =>
      /登录|login|submit|登 录/i.test(
        (b.textContent || "") +
          " " +
          (b.value || "") +
          " " +
          (b.className || "")
      )
    );
    if (btn) btn.click();
  }

  async function reportFailure(reason) {
    await storageRemove([ARMED_KEY]);
    await sendMsg({ type: "LOGIN_FAILED", reason: reason });
  }

  async function fillAndSubmit(cred) {
    const pwd = findPasswordInput();
    if (!pwd) return false;
    const user = findUsernameInput(pwd);
    if (!user) {
      await reportFailure("form_not_found");
      return false;
    }
    setNativeValue(user, cred.username);
    flash(user);
    setNativeValue(pwd, cred.password);
    flash(pwd);
    await new Promise((r) => setTimeout(r, 400));
    sessionStorage.setItem(SUBMIT_KEY, String(Date.now()));
    submitForm(pwd);
    return true;
  }

  // ---------- main ----------

  async function main() {
    const stored = await storageGet([ARMED_KEY]);
    const armed = stored && stored[ARMED_KEY];
    if (!armed || armed.armed !== true) return;
    if (Date.now() - (armed.at || 0) > ARMED_TTL_MS) return;

    const pwd = findPasswordInput();

    if (!pwd) {
      // No login form on a webvpn page -> treat as logged in. This also
      // completes the flow after the user finished a captcha manually.
      if (location.hostname === WEBVPN_HOST) {
        await storageRemove([ARMED_KEY]);
        await sendMsg({ type: "LOGIN_SUCCESS", url: location.href });
      }
      return;
    }

    // Credentials already filled, waiting for the user's captcha: do not
    // refill, do not report success, just wait.
    const manualAt = Number(sessionStorage.getItem(MANUAL_KEY) || 0);
    if (Date.now() - manualAt < MANUAL_TTL_MS) return;

    const submittedAt = Number(sessionStorage.getItem(SUBMIT_KEY) || 0);
    if (Date.now() - submittedAt < RETRY_GUARD_MS) return;

    const cred = await sendMsg({ type: "GET_CREDENTIALS" });
    if (!cred || cred.error || !cred.username || !cred.password) {
      await reportFailure((cred && cred.error) || "no_credentials");
      return;
    }

    if (detectCaptcha()) {
      // Semi-automatic: fill credentials, skip submitting (a blind submit
      // would just fail or lock the account), let the user finish.
      const user = findUsernameInput(pwd);
      if (!user) {
        await reportFailure("form_not_found");
        return;
      }
      setNativeValue(user, cred.username);
      flash(user);
      setNativeValue(pwd, cred.password);
      flash(pwd);
      sessionStorage.setItem(MANUAL_KEY, String(Date.now()));
      await sendMsg({ type: "AUTO_LOGIN_NEED_MANUAL" });
      return;
    }

    const ok = await fillAndSubmit(cred);
    if (ok) await sendMsg({ type: "AUTO_LOGIN_SUBMITTED" });
  }

  // SPA pages may render the form after load.
  const mo = new MutationObserver(() => {
    if (findPasswordInput()) {
      mo.disconnect();
      main();
    }
  });
  mo.observe(document.documentElement, { childList: true, subtree: true });
  setTimeout(() => mo.disconnect(), 30000);

  main();
})();
