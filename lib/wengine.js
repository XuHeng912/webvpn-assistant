/**
 * Wengine (WRD) WebVPN URL encoder for HFUT.
 *
 * Ground truth (captured from live webvpn.hfut.edu.cn, verified):
 *   encodeHost("172.31.243.207") =
 *     "77726476706e69737468656265737421a1a013d2746126022a5bc7fec802"
 *   encodeHost("cas.hfut.edu.cn") =
 *     "77726476706e69737468656265737421f3f652d22f367d44300d8db9d6562d"
 *
 * Algorithm: AES-128-CFB (CFB128, no padding), Key = IV = "wrdvpnisthebest!"
 * URL layout:  <origin>/<scheme[-port]>/<hex(key)+hex(cipher)>/<path><query>
 * Non-default ports move into the scheme segment, e.g. "http-8080".
 *
 * Web Crypto has no CFB mode, so AES-ECB is emulated with AES-CBC and a
 * zero IV (first CBC output block of a full block equals AES-ECB of it).
 */

const WRD_KEY = new TextEncoder().encode("wrdvpnisthebest!");
const DEFAULT_ORIGIN = "https://webvpn.hfut.edu.cn";

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

let cachedKeyPromise = null;

function aesCbcKey() {
  if (!cachedKeyPromise) {
    cachedKeyPromise = crypto.subtle.importKey(
      "raw",
      WRD_KEY,
      { name: "AES-CBC" },
      false,
      ["encrypt"]
    );
  }
  return cachedKeyPromise;
}

/** AES-ECB of one 16-byte block, via AES-CBC with zero IV. */
async function aesEcbBlock(block16) {
  const key = await aesCbcKey();
  const out = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-CBC", iv: new Uint8Array(16) },
      key,
      block16
    )
  );
  return out.slice(0, 16);
}

/** CFB128 keystream step shared by encrypt and decrypt. */
async function cfbProcess(cipherOrPlain) {
  const out = new Uint8Array(cipherOrPlain.length);
  let prev = WRD_KEY; // IV equals the key
  for (let off = 0; off < cipherOrPlain.length; off += 16) {
    const n = Math.min(16, cipherOrPlain.length - off);
    const ks = await aesEcbBlock(prev);
    for (let i = 0; i < n; i++) {
      out[off + i] = cipherOrPlain[off + i] ^ ks[i];
    }
    prev = out.slice(off, off + 16);
  }
  return out;
}

/** Encode an intranet host (IP or domain) into the hex segment. */
export async function encodeHost(host) {
  const plain = new TextEncoder().encode(String(host || "").trim());
  if (!plain.length) throw new Error("empty host");
  const cipher = await cfbProcess(plain);
  return bytesToHex(WRD_KEY) + bytesToHex(cipher);
}

/** Decode a hex segment back to the original host. */
export async function decodeHost(encoded) {
  const raw = hexToBytes(String(encoded || "").trim());
  if (raw.length <= 16) throw new Error("encoded host too short");
  return new TextDecoder().decode(await cfbProcess(raw.slice(16)));
}

/**
 * Build the WebVPN proxy URL for an intranet target URL such as
 * "http://222.195.7.248:8080/path?q=1" or bare "222.195.7.248:8080".
 */
export async function buildProxyUrl(targetUrl, origin) {
  const base = String(origin || DEFAULT_ORIGIN).replace(/\/+$/, "");
  let raw = String(targetUrl || "").trim();
  if (!/^https?:\/\//i.test(raw)) raw = "http://" + raw;
  let u;
  try {
    u = new URL(raw);
  } catch (_) {
    throw new Error("invalid URL: " + raw);
  }
  const host = u.hostname;
  if (!host) throw new Error("URL has no host");

  let protoSeg = u.protocol.slice(0, -1).toLowerCase();
  const port = u.port;
  if (
    port &&
    !(protoSeg === "http" && port === "80") &&
    !(protoSeg === "https" && port === "443")
  ) {
    protoSeg = protoSeg + "-" + port;
  }

  const enc = await encodeHost(host);
  let path = u.pathname || "/";
  if (path === "") path = "/";
  return base + "/" + protoSeg + "/" + enc + path + u.search + u.hash;
}
