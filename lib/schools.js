/**
 * Multi-school configuration for wengine (WRD) WebVPN deployments.
 *
 * Most WRD deployments share the same URL cipher (AES-128-CFB with
 * key = IV = "wrdvpnisthebest!"), so a school is mostly defined by its
 * webvpn origin, the related SSO cookie domains and an estimated
 * server-side session TTL (used only for the countdown hint).
 */
export const DEFAULT_SCHOOL_ID = "hfut";

export const SCHOOLS = [
  {
    id: "hfut",
    name: "合肥工业大学",
    webvpnOrigin: "https://webvpn.hfut.edu.cn",
    webvpnHost: "webvpn.hfut.edu.cn",
    cookieDomains: [
      "webvpn.hfut.edu.cn",
      "ids.hfut.edu.cn",
      "authserver.hfut.edu.cn",
    ],
    allowedDomainRoot: "hfut.edu.cn",
    wrdKey: "wrdvpnisthebest!",
    sessionTtlHours: 8,
    permissionOrigins: [
      "https://webvpn.hfut.edu.cn/*",
      "https://ids.hfut.edu.cn/*",
      "https://authserver.hfut.edu.cn/*",
    ],
  },
  {
    id: "neu",
    name: "东北大学",
    webvpnOrigin: "https://webvpn.neu.edu.cn",
    webvpnHost: "webvpn.neu.edu.cn",
    cookieDomains: ["webvpn.neu.edu.cn", "pass.neu.edu.cn"],
    allowedDomainRoot: "neu.edu.cn",
    wrdKey: "wrdvpnisthebest!",
    sessionTtlHours: 8,
    permissionOrigins: [
      "https://webvpn.neu.edu.cn/*",
      "https://pass.neu.edu.cn/*",
    ],
  },
  {
    id: "hitwh",
    name: "哈尔滨工业大学(威海)",
    webvpnOrigin: "https://webvpn.hitwh.edu.cn",
    webvpnHost: "webvpn.hitwh.edu.cn",
    cookieDomains: ["webvpn.hitwh.edu.cn", "ids.hitwh.edu.cn"],
    allowedDomainRoot: "hitwh.edu.cn",
    wrdKey: "wrdvpnisthebest!",
    sessionTtlHours: 8,
    permissionOrigins: [
      "https://webvpn.hitwh.edu.cn/*",
      "https://ids.hitwh.edu.cn/*",
    ],
  },
  {
    id: "custom",
    name: "自定义学校(网瑞达 WebVPN)",
    webvpnOrigin: null,
    webvpnHost: null,
    cookieDomains: [],
    allowedDomainRoot: null,
    wrdKey: "wrdvpnisthebest!",
    sessionTtlHours: 8,
    permissionOrigins: [],
  },
];

/**
 * Build a full school config from an id (optionally a custom
 * "webvpn.xxx.edu.cn" domain for id === "custom").
 * Returns null when the input is invalid.
 */
export function resolveSchool(id, customDomain) {
  if (id === "custom") {
    const host = String(customDomain || "")
      .trim()
      .replace(/^https?:\/\//i, "")
      .split("/")[0]
      .toLowerCase();
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) return null;
    if (!host.endsWith(".edu.cn") && host !== "edu.cn") {
      // custom schools are limited to .edu.cn hosts for safety
      if (!host.endsWith(".edu.cn")) return null;
    }
    const parts = host.split(".");
    // "edu.cn" is a two-level public suffix: the site root is the last 3 labels
    const root =
      parts.length >= 3 ? parts.slice(-3).join(".") : parts.slice(-2).join(".");
    return {
      id: "custom",
      name: "自定义(" + host + ")",
      webvpnOrigin: "https://" + host,
      webvpnHost: host,
      cookieDomains: [host],
      allowedDomainRoot: root,
      wrdKey: "wrdvpnisthebest!",
      sessionTtlHours: 8,
      permissionOrigins: ["https://" + host + "/*"],
    };
  }
  return SCHOOLS.find((s) => s.id === id) || null;
}

/** Human-readable list for the popup selector. */
export function schoolOptions() {
  return SCHOOLS.map((s) => ({ id: s.id, name: s.name }));
}
