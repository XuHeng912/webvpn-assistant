/**
 * HFUT WebVPN Assistant - local credential encryption (AES-256-GCM).
 *
 * Threat model: the stored ciphertext resists casual export / storage scans.
 * A device-random key is stored separately from the ciphertext and can be
 * wiped via "clear all data". This is browser-local protection, not a vault.
 */

const KEY_FIELD = "hfut.deviceKey";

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

async function getOrCreateDeviceKey() {
  const stored = await chrome.storage.local.get(KEY_FIELD);
  const existing = stored && stored[KEY_FIELD];
  if (typeof existing === "string" && /^[0-9a-f]{64}$/i.test(existing)) {
    return hexToBytes(existing);
  }
  const key = crypto.getRandomValues(new Uint8Array(32));
  await chrome.storage.local.set({ [KEY_FIELD]: bytesToHex(key) });
  return key;
}

async function importAesKey(raw) {
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
}

/** Encrypt a string into { v, iv, data } (hex fields). */
export async function encryptString(plaintext) {
  const key = await importAesKey(await getOrCreateDeviceKey());
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plaintext)
  );
  return { v: 1, iv: bytesToHex(iv), data: bytesToHex(new Uint8Array(data)) };
}

/** Decrypt a { v, iv, data } blob back to a string. Throws on tampering. */
export async function decryptString(blob) {
  if (
    !blob ||
    blob.v !== 1 ||
    typeof blob.iv !== "string" ||
    typeof blob.data !== "string"
  ) {
    throw new Error("Invalid ciphertext blob");
  }
  const key = await importAesKey(await getOrCreateDeviceKey());
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: hexToBytes(blob.iv) },
    key,
    hexToBytes(blob.data)
  );
  return new TextDecoder().decode(plain);
}

export async function encryptJson(value) {
  return encryptString(JSON.stringify(value));
}

export async function decryptJson(blob) {
  return JSON.parse(await decryptString(blob));
}

/** Remove key material and every field this extension owns. */
export async function wipeCryptoMaterial() {
  await chrome.storage.local.remove([
    KEY_FIELD,
    "hfut.username",
    "hfut.passwordBlob",
    "hfut.sessionSnapshot",
    "hfut.autoLogin",
  ]);
}
