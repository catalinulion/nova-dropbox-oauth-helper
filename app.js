(() => {
  "use strict";

  const SCOPES = [
    "account_info.read",
    "files.metadata.read",
    "files.content.read",
    "files.content.write"
  ];
  const VERIFIER_KEY = "nova_dropbox_pkce_verifier";
  const $ = (id) => document.getElementById(id);

  const appKey = $("app-key");
  const authCode = $("auth-code");
  const prepareButton = $("prepare");
  const exchangeButton = $("exchange");
  const authLinkWrap = $("auth-link-wrap");
  const authLink = $("auth-link");
  const tokenSection = $("token-section");
  const tokenField = $("refresh-token");

  function setStatus(id, message, isError = false) {
    const node = $(id);
    node.textContent = message;
    node.classList.toggle("error", isError);
  }

  function base64Url(bytes) {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function randomVerifier() {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return base64Url(bytes);
  }

  async function createChallenge(verifier) {
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(verifier)
    );
    return base64Url(new Uint8Array(digest));
  }

  function validAppKey(value) {
    return /^[A-Za-z0-9_-]{10,80}$/.test(value);
  }

  prepareButton.addEventListener("click", async () => {
    setStatus("prepare-status", "");
    setStatus("copy-status", "");
    tokenField.value = "";
    tokenSection.hidden = true;
    authLinkWrap.hidden = true;
    exchangeButton.disabled = true;

    const clientId = appKey.value.trim();
    if (!validAppKey(clientId)) {
      setStatus("prepare-status", "Enter a valid Dropbox app key.", true);
      return;
    }
    if (!window.isSecureContext || !crypto.subtle || !crypto.getRandomValues) {
      setStatus("prepare-status", "This browser does not provide the secure Web Crypto APIs required for PKCE. Use a current browser over HTTPS.", true);
      return;
    }

    try {
      const verifier = randomVerifier();
      const challenge = await createChallenge(verifier);
      sessionStorage.setItem(VERIFIER_KEY, verifier);

      const url = new URL("https://www.dropbox.com/oauth2/authorize");
      url.searchParams.set("client_id", clientId);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("token_access_type", "offline");
      url.searchParams.set("code_challenge", challenge);
      url.searchParams.set("code_challenge_method", "S256");
      url.searchParams.set("scope", SCOPES.join(" "));

      authLink.href = url.toString();
      authLinkWrap.hidden = false;
      exchangeButton.disabled = false;
      setStatus("prepare-status", "Ready. Open the Dropbox link, approve the requested app-folder permissions, then copy the displayed one-time code back here.");
    } catch (_error) {
      setStatus("prepare-status", "Could not prepare PKCE authorization. Check that browser storage and Web Crypto are available.", true);
    }
  });

  exchangeButton.addEventListener("click", async () => {
    setStatus("exchange-status", "");
    setStatus("copy-status", "");
    tokenField.value = "";
    tokenSection.hidden = true;

    const code = authCode.value.trim();
    const clientId = appKey.value.trim();
    let verifier;
    try {
      verifier = sessionStorage.getItem(VERIFIER_KEY);
    } catch (_error) {
      setStatus("exchange-status", "Could not read the PKCE verifier from this tab. Start again in the same tab.", true);
      return;
    }

    if (!validAppKey(clientId) || !code || !verifier) {
      setStatus("exchange-status", "The app key, one-time code, or PKCE verifier is missing. Prepare authorization again in this tab.", true);
      return;
    }

    exchangeButton.disabled = true;
    exchangeButton.textContent = "Exchanging…";
    try {
      const body = new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: clientId,
        code_verifier: verifier
      });

      const response = await fetch("https://api.dropboxapi.com/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body
      });

      let result;
      try {
        result = await response.json();
      } catch (_error) {
        throw new Error("Dropbox returned an unreadable response.");
      }

      if (!response.ok) {
        const description = typeof result.error_description === "string"
          ? result.error_description
          : (typeof result.error === "string" ? result.error : "Token exchange failed.");
        throw new Error(description);
      }

      if (typeof result.refresh_token !== "string" || result.refresh_token.length < 20) {
        throw new Error("Dropbox did not return a refresh token. Confirm offline access was granted and try again.");
      }

      tokenField.value = result.refresh_token;
      tokenSection.hidden = false;
      authCode.value = "";
      try { sessionStorage.removeItem(VERIFIER_KEY); } catch (_error) {}
      setStatus("exchange-status", "Dropbox authorization succeeded. The refresh token is displayed below. It has not been sent anywhere else.");
    } catch (error) {
      const message = error instanceof Error ? error.message : "Token exchange failed.";
      setStatus("exchange-status", message, true);
    } finally {
      exchangeButton.disabled = false;
      exchangeButton.textContent = "Exchange code for refresh token";
    }
  });

  $("copy-token").addEventListener("click", async () => {
    if (!tokenField.value) return;
    try {
      await navigator.clipboard.writeText(tokenField.value);
      setStatus("copy-status", "Copied. Paste it directly into the GitHub Actions secret.");
    } catch (_error) {
      tokenField.focus();
      tokenField.select();
      setStatus("copy-status", "Automatic copy was blocked. The token is selected; use your browser's Copy command.");
    }
  });

  $("clear-token").addEventListener("click", () => {
    tokenField.value = "";
    tokenSection.hidden = true;
    setStatus("copy-status", "Token cleared from the page. Also clear your clipboard if you copied it.");
  });
})();
