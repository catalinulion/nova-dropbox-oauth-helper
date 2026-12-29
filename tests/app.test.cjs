const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");

const appSource = fs.readFileSync(path.join(__dirname, "..", "app.js"), "utf8");
const htmlSource = fs.readFileSync(path.join(__dirname, "..", "index.html"), "utf8");

class FakeElement {
  constructor(id) {
    this.id = id;
    this.value = "";
    this.textContent = "";
    this.href = "";
    this.hidden = false;
    this.disabled = false;
    this.text = "";
    this._innerHTML = "";
    this.innerHTMLAssignments = [];
    this.listeners = {};
    this.classes = new Set();
    this.classList = {
      toggle: (name, enabled) => {
        if (enabled) this.classes.add(name);
        else this.classes.delete(name);
      }
    };
  }

  addEventListener(name, callback) {
    this.listeners[name] = callback;
  }

  async dispatch(name) {
    assert.equal(typeof this.listeners[name], "function", `No ${name} handler for #${this.id}`);
    return this.listeners[name]();
  }

  get innerHTML() { return this._innerHTML; }
  set innerHTML(value) {
    this.innerHTMLAssignments.push(value);
    this._innerHTML = value;
  }

  focus() {}
  select() {}
}

function createHarness({ fetchImpl } = {}) {
  const ids = [
    "app-key", "auth-code", "prepare", "exchange", "auth-link-wrap",
    "auth-link", "token-section", "refresh-token", "prepare-status",
    "exchange-status", "copy-status", "copy-token", "clear-token"
  ];
  const elements = Object.fromEntries(ids.map(id => [id, new FakeElement(id)]));
  const storage = new Map();
  const fetchCalls = [];
  let clipboard = "";

  const context = {
    document: { getElementById: id => elements[id] },
    window: { isSecureContext: true },
    crypto: webcrypto,
    TextEncoder,
    URL,
    URLSearchParams,
    Uint8Array,
    btoa: value => Buffer.from(value, "binary").toString("base64"),
    sessionStorage: {
      getItem: key => storage.has(key) ? storage.get(key) : null,
      setItem: (key, value) => storage.set(key, String(value)),
      removeItem: key => storage.delete(key)
    },
    navigator: {
      clipboard: {
        writeText: async value => { clipboard = value; }
      }
    },
    fetch: async (...args) => {
      fetchCalls.push(args);
      if (!fetchImpl) throw new Error("Unexpected network request in test");
      return fetchImpl(...args);
    },
    console
  };

  vm.runInNewContext(appSource, context, { filename: "app.js" });

  return { elements, storage, fetchCalls, get clipboard() { return clipboard; } };
}

async function expectedChallenge(verifier) {
  const digest = await webcrypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  );
  return Buffer.from(digest).toString("base64url");
}

test("CSP and page assets keep scripts local and network access restricted", () => {
  const match = htmlSource.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/i);
  assert.ok(match, "A CSP meta policy must be present");
  const directives = Object.fromEntries(match[1].split(";").map(part => {
    const [name, ...values] = part.trim().split(/\s+/);
    return [name, values];
  }));
  assert.deepEqual(directives, {
    "default-src": ["'none'"],
    "script-src": ["'self'"],
    "style-src": ["'self'"],
    "connect-src": ["https://api.dropboxapi.com"],
    "base-uri": ["'none'"],
    "form-action": ["'none'"],
    "img-src": ["'none'"],
    "object-src": ["'none'"]
  });
  assert.match(htmlSource, /<script src="app\.js" defer><\/script>/);
  assert.match(htmlSource, /<link rel="stylesheet" href="styles\.css">/);
  assert.doesNotMatch(htmlSource, /<script\s*>/i);
  assert.doesNotMatch(htmlSource, /https:\/\/[^"'\s]+\.(?:js|css)(?:\?|$)/i);
  assert.doesNotMatch(htmlSource, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(htmlSource, /<iframe\b|<object\b|<embed\b/i);
});

test("application has no alternate network, tracking, or persistent-token storage APIs", () => {
  assert.equal((appSource.match(/\bfetch\s*\(/g) || []).length, 1);
  assert.match(appSource, /fetch\("https:\/\/api\.dropboxapi\.com\/oauth2\/token"/);
  assert.doesNotMatch(appSource, /\b(?:XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts)\b/);
  assert.doesNotMatch(appSource, /\b(?:localStorage|indexedDB|document\.cookie)\b/);
  assert.doesNotMatch(appSource, /\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/);
});

test("authorization builds an S256 PKCE URL with the intended scopes and no redirect URI", async () => {
  const h = createHarness();
  h.elements["app-key"].value = "0123456789abcdef";
  await h.elements.prepare.dispatch("click");

  assert.equal(h.elements["auth-link-wrap"].hidden, false);
  assert.equal(h.elements.exchange.disabled, false);

  const url = new URL(h.elements["auth-link"].href);
  assert.equal(url.origin + url.pathname, "https://www.dropbox.com/oauth2/authorize");
  assert.equal(url.searchParams.get("client_id"), "0123456789abcdef");
  assert.equal(url.searchParams.get("response_type"), "code");
  assert.equal(url.searchParams.get("token_access_type"), "offline");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.equal(url.searchParams.has("redirect_uri"), false);
  assert.equal(url.searchParams.has("client_secret"), false);
  assert.deepEqual(
    url.searchParams.get("scope").split(" "),
    ["account_info.read", "files.metadata.read", "files.content.read", "files.content.write"]
  );

  const verifier = h.storage.get("nova_dropbox_pkce_verifier");
  assert.equal(typeof verifier, "string");
  assert.ok(verifier.length >= 43 && verifier.length <= 128);
  assert.equal(url.searchParams.get("code_challenge"), await expectedChallenge(verifier));
  assert.equal(h.fetchCalls.length, 0);
});

test("invalid app keys are rejected before creating an authorization URL", async () => {
  const h = createHarness();
  h.elements["app-key"].value = "not valid!";
  await h.elements.prepare.dispatch("click");

  assert.match(h.elements["prepare-status"].textContent, /valid Dropbox app key/i);
  assert.equal(h.elements["auth-link-wrap"].hidden, true);
  assert.equal(h.elements.exchange.disabled, true);
  assert.equal(h.storage.size, 0);
  assert.equal(h.fetchCalls.length, 0);
});

test("successful exchange sends only the expected PKCE form to Dropbox and displays the returned token", async () => {
  const refreshToken = "sl.test-refresh-token-value-123456789";
  const h = createHarness({
    fetchImpl: async (url, options) => ({
      ok: true,
      json: async () => ({ refresh_token: refreshToken, access_token: "short-lived-access-token" })
    })
  });

  h.elements["app-key"].value = "0123456789abcdef";
  await h.elements.prepare.dispatch("click");
  const verifier = h.storage.get("nova_dropbox_pkce_verifier");
  h.elements["auth-code"].value = "one-time-authorization-code";
  await h.elements.exchange.dispatch("click");

  assert.equal(h.fetchCalls.length, 1);
  const [requestUrl, options] = h.fetchCalls[0];
  assert.equal(requestUrl, "https://api.dropboxapi.com/oauth2/token");
  assert.equal(options.method, "POST");
  assert.equal(options.headers["Content-Type"], "application/x-www-form-urlencoded");

  const form = new URLSearchParams(options.body);
  assert.equal(form.get("grant_type"), "authorization_code");
  assert.equal(form.get("code"), "one-time-authorization-code");
  assert.equal(form.get("client_id"), "0123456789abcdef");
  assert.equal(form.get("code_verifier"), verifier);
  assert.equal(form.has("client_secret"), false);
  assert.equal(form.has("redirect_uri"), false);

  assert.equal(h.elements["refresh-token"].value, refreshToken);
  assert.equal(h.elements["token-section"].hidden, false);
  assert.equal(h.elements["auth-code"].value, "");
  assert.equal(h.storage.has("nova_dropbox_pkce_verifier"), false);
  assert.match(h.elements["exchange-status"].textContent, /authorization succeeded/i);
});

test("HTTP token-exchange errors are surfaced as text and do not display a token", async () => {
  const h = createHarness({
    fetchImpl: async () => ({
      ok: false,
      json: async () => ({ error: "invalid_grant", error_description: "<img src=x onerror=alert(1)>" })
    })
  });

  h.elements["app-key"].value = "0123456789abcdef";
  await h.elements.prepare.dispatch("click");
  h.elements["auth-code"].value = "expired-code";
  await h.elements.exchange.dispatch("click");

  assert.equal(h.elements["token-section"].hidden, true);
  assert.equal(h.elements["refresh-token"].value, "");
  assert.equal(h.elements["exchange-status"].textContent, "<img src=x onerror=alert(1)>");
  assert.deepEqual(h.elements["exchange-status"].innerHTMLAssignments, []);
});

test("successful HTTP response without a refresh token is rejected", async () => {
  const h = createHarness({
    fetchImpl: async () => ({
      ok: true,
      json: async () => ({ access_token: "short-lived-access-token" })
    })
  });

  h.elements["app-key"].value = "0123456789abcdef";
  await h.elements.prepare.dispatch("click");
  h.elements["auth-code"].value = "one-time-code";
  await h.elements.exchange.dispatch("click");

  assert.equal(h.elements["token-section"].hidden, true);
  assert.equal(h.elements["refresh-token"].value, "");
  assert.match(h.elements["exchange-status"].textContent, /did not return a refresh token/i);
});

test("unreadable token endpoint response is rejected without displaying credentials", async () => {
  const h = createHarness({
    fetchImpl: async () => ({
      ok: true,
      json: async () => { throw new Error("not JSON"); }
    })
  });

  h.elements["app-key"].value = "0123456789abcdef";
  await h.elements.prepare.dispatch("click");
  h.elements["auth-code"].value = "one-time-code";
  await h.elements.exchange.dispatch("click");

  assert.equal(h.elements["token-section"].hidden, true);
  assert.equal(h.elements["refresh-token"].value, "");
  assert.match(h.elements["exchange-status"].textContent, /unreadable response/i);
});

test("clipboard action copies only the displayed token and clear removes it from the page", async () => {
  const h = createHarness();
  h.elements["refresh-token"].value = "sl.test-refresh-token-value-123456789";
  await h.elements["copy-token"].dispatch("click");
  assert.equal(h.clipboard, h.elements["refresh-token"].value);

  h.elements["token-section"].hidden = false;
  await h.elements["clear-token"].dispatch("click");
  assert.equal(h.elements["refresh-token"].value, "");
  assert.equal(h.elements["token-section"].hidden, true);
  assert.match(h.elements["copy-status"].textContent, /clipboard/i);
});

test("failed token exchange does not send credentials to any destination other than Dropbox", async () => {
  const h = createHarness({
    fetchImpl: async () => ({
      ok: false,
      json: async () => ({ error: "invalid_grant" })
    })
  });

  h.elements["app-key"].value = "0123456789abcdef";
  await h.elements.prepare.dispatch("click");
  h.elements["auth-code"].value = "bad-code";
  await h.elements.exchange.dispatch("click");

  assert.equal(h.fetchCalls.length, 1);
  assert.equal(h.fetchCalls[0][0], "https://api.dropboxapi.com/oauth2/token");
  assert.equal(h.elements["token-section"].hidden, true);
});


test("starting a new authorization attempt clears any previously displayed token", async () => {
  const h = createHarness();
  h.elements["app-key"].value = "0123456789abcdef";
  h.elements["refresh-token"].value = "sl.previous-refresh-token-value-123456";
  h.elements["token-section"].hidden = false;
  h.elements["copy-status"].textContent = "Copied previously";

  await h.elements.prepare.dispatch("click");

  assert.equal(h.elements["refresh-token"].value, "");
  assert.equal(h.elements["token-section"].hidden, true);
  assert.equal(h.elements["copy-status"].textContent, "");
});

test("starting a new code exchange clears any previously displayed token", async () => {
  const h = createHarness({
    fetchImpl: async () => ({
      ok: false,
      json: async () => ({ error: "invalid_grant" })
    })
  });
  h.elements["app-key"].value = "0123456789abcdef";
  await h.elements.prepare.dispatch("click");
  h.elements["auth-code"].value = "one-time-code";
  h.elements["refresh-token"].value = "sl.previous-refresh-token-value-123456";
  h.elements["token-section"].hidden = false;

  await h.elements.exchange.dispatch("click");

  assert.equal(h.elements["refresh-token"].value, "");
  assert.equal(h.elements["token-section"].hidden, true);
});
