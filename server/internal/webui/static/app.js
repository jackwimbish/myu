(() => {
  "use strict";

  // --- Base64URL helpers for WebAuthn ---
  function b64urlToBytes(input) {
    const pad = input.length % 4 === 0 ? "" : "=".repeat(4 - (input.length % 4));
    const b64 = (input + pad).replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64url(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function extractError(text, fallback) {
    try {
      const parsed = JSON.parse(text);
      if (parsed && parsed.error) return parsed.error;
    } catch (_) {}
    return text.trim() || fallback;
  }

  function isPasskeySupported() {
    return typeof window.PublicKeyCredential !== "undefined" && Boolean(navigator.credentials);
  }

  // --- Island 1: Passkeys (WebAuthn) Sign-In & Enrollment ---
  window.myuPasskeyLogin = async function (btn, redirectUrl) {
    const errEl = document.getElementById("login-error");
    if (errEl) errEl.textContent = "";
    if (!isPasskeySupported()) {
      if (errEl) errEl.textContent = "Passkeys (WebAuthn) are not supported in this browser.";
      return;
    }
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Waiting for Passkey...";
    try {
      const beginRes = await fetch("/owner/auth/passkeys/login/begin", {
        method: "POST",
        credentials: "same-origin",
      });
      const beginText = await beginRes.text();
      if (!beginRes.ok) throw new Error(extractError(beginText, "Passkey sign-in failed"));
      const opts = JSON.parse(beginText);

      const cred = await navigator.credentials.get({
        publicKey: {
          challenge: b64urlToBytes(opts.challenge),
          rpId: opts.rpId,
          timeout: opts.timeout || 60000,
          userVerification: opts.userVerification || "preferred",
          allowCredentials: (opts.allowCredentials || []).map((c) => ({
            type: "public-key",
            id: b64urlToBytes(c.id),
          })),
        },
      });
      if (!cred) throw new Error("Passkey sign-in cancelled");

      const finishRes = await fetch("/owner/auth/passkeys/login/finish", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: opts.challenge,
          credentialId: bytesToB64url(cred.rawId),
          clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
          authenticatorData: bytesToB64url(cred.response.authenticatorData),
          signature: bytesToB64url(cred.response.signature),
        }),
      });
      const finishText = await finishRes.text();
      if (!finishRes.ok) throw new Error(extractError(finishText, "Passkey verification failed"));
      window.location.href = redirectUrl || "/app/";
    } catch (e) {
      if (errEl) errEl.textContent = String(e.message || e);
      btn.disabled = false;
      btn.textContent = orig;
    }
  };

  window.myuPasskeyRegister = async function (btn) {
    const labelInput = document.getElementById("passkey-label-input");
    const statusEl = document.getElementById("passkey-status");
    if (statusEl) statusEl.textContent = "";
    if (!isPasskeySupported()) {
      if (statusEl) statusEl.textContent = "Passkeys (WebAuthn) are not supported in this browser.";
      return;
    }
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Waiting for Authenticator...";
    try {
      const beginRes = await fetch("/owner/auth/passkeys/register/begin", {
        method: "POST",
        credentials: "same-origin",
      });
      const beginText = await beginRes.text();
      if (!beginRes.ok) throw new Error(extractError(beginText, "Passkey setup failed"));
      const opts = JSON.parse(beginText);

      const cred = await navigator.credentials.create({
        publicKey: {
          challenge: b64urlToBytes(opts.challenge),
          rp: opts.rp,
          user: {
            id: b64urlToBytes(opts.user.id),
            name: opts.user.name,
            displayName: opts.user.displayName,
          },
          pubKeyCredParams: opts.pubKeyCredParams,
          authenticatorSelection: opts.authenticatorSelection,
          attestation: opts.attestation || "none",
          timeout: opts.timeout || 60000,
          excludeCredentials: (opts.excludeCredentials || []).map((c) => ({
            type: "public-key",
            id: b64urlToBytes(c.id),
          })),
        },
      });
      if (!cred) throw new Error("Passkey registration cancelled");

      const finishRes = await fetch("/owner/auth/passkeys/register/finish", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: opts.challenge,
          label: labelInput ? labelInput.value.trim() : "",
          clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
          attestationObject: bytesToB64url(cred.response.attestationObject),
        }),
      });
      const finishText = await finishRes.text();
      if (!finishRes.ok) throw new Error(extractError(finishText, "Passkey registration failed"));
      if (labelInput) labelInput.value = "";
      if (window.htmx) {
        window.htmx.ajax("GET", "/app/settings", { target: "#main-viewport", swap: "innerHTML" });
      } else {
        window.location.reload();
      }
    } catch (e) {
      if (statusEl) statusEl.textContent = String(e.message || e);
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  };

  // --- Steward Drawer Toggle ---
  window.myuToggleSteward = function () {
    const shell = document.getElementById("app-shell");
    if (!shell) return;
    shell.classList.toggle("steward-closed");
    const closed = shell.classList.contains("steward-closed");
    const btn = document.getElementById("steward-toggle-btn");
    if (btn) btn.textContent = closed ? "Open Steward Drawer" : "Hide Steward Drawer";
    try {
      sessionStorage.setItem("myu_steward_closed", closed ? "1" : "0");
    } catch (_) {}
  };

  // --- Island 2: Live SSE Event Stream (/owner/events) + HTMX Event Triggers ---
  function initEventStream() {
    const badge = document.getElementById("sse-status-badge");
    if (!badge || typeof EventSource === "undefined") return;
    const es = new EventSource("/owner/events", { withCredentials: true });
    let toastTimer = null;

    const setStatus = (live) => {
      badge.textContent = live ? "Live" : "Reconnecting";
      badge.className = live ? "badge badge-green" : "badge badge-muted";
    };

    const showToast = (ev) => {
      const box = document.getElementById("live-toast");
      const kindEl = document.getElementById("live-toast-kind");
      const textEl = document.getElementById("live-toast-text");
      if (!box || !kindEl || !textEl) return;
      kindEl.textContent = "Live · " + ev.type;
      textEl.textContent = ev.summary || ev.type;
      box.dataset.target =
        ev.type === "knock"
          ? "/app/connections"
          : ev.type === "proposal"
          ? "steward"
          : "/app/updates";
      box.classList.add("visible");
      if (toastTimer) clearTimeout(toastTimer);
      toastTimer = setTimeout(() => box.classList.remove("visible"), 6000);
    };

    es.addEventListener("ready", () => setStatus(true));
    es.onopen = () => setStatus(true);
    es.onerror = () => setStatus(false);

    const types = ["knock", "message", "ping", "proposal", "peer_changed", "doc_changed"];
    for (const kind of types) {
      es.addEventListener(kind, (raw) => {
        try {
          const ev = JSON.parse(raw.data);
          if (window.htmx) {
            if (ev.type === "knock" || ev.type === "peer_changed") {
              window.htmx.trigger(document.body, "myu:connections");
            }
            if (ev.type === "ping" || ev.type === "message" || ev.type === "knock") {
              window.htmx.trigger(document.body, "myu:updates");
            }
            if (ev.type === "proposal") {
              window.htmx.trigger(document.body, "myu:proposals");
            }
            if (ev.type === "doc_changed") {
              window.htmx.trigger(document.body, "myu:docs");
            }
          }
          if (ev.type === "knock" || ev.type === "message" || ev.type === "ping" || ev.type === "proposal") {
            showToast(ev);
          }
        } catch (_) {}
      });
    }

    window.addEventListener("beforeunload", () => es.close());
  }

  // --- Island 3: Sandboxed <iframe srcdoc> 4-method postMessage bridge ---
  let lastPromptAt = 0;
  const PROMPT_COOLDOWN_MS = 3000;

  window.addEventListener("message", async (ev) => {
    const frames = document.querySelectorAll("iframe.sandbox-frame");
    let frame = null;
    for (const f of frames) {
      if (f.contentWindow === ev.source) {
        frame = f;
        break;
      }
    }
    if (!frame) return;
    const msg = ev.data;
    if (!msg || typeof msg.method !== "string") return;

    const reply = (result, error) => {
      if (msg.id && frame.contentWindow) {
        frame.contentWindow.postMessage({ id: msg.id, result, error }, "*");
      }
    };

    const handle = frame.dataset.handle || "";
    const endpoint = frame.dataset.endpoint || "";
    const rootKey = frame.dataset.rootkey || "";
    const identified = frame.dataset.identified === "1";

    const rateLimitPrompt = () => {
      const now = Date.now();
      if (now - lastPromptAt < PROMPT_COOLDOWN_MS) {
        reply(null, "rate-limited: permission prompts require cooldown");
        return false;
      }
      lastPromptAt = now;
      return true;
    };

    switch (msg.method) {
      case "navigate": {
        const target = String((msg.args && msg.args.target) || "").trim();
        if (target) {
          if (target.startsWith("/")) {
            const sub = target.replace(/^\/view\/?/, "");
            window.location.href = `/app/?visit=${encodeURIComponent(handle)}&path=${encodeURIComponent(sub)}&identify=${identified ? "1" : "0"}`;
          } else {
            const clean = target.replace(/^myu:\/\//i, "");
            window.location.href = `/app/?visit=${encodeURIComponent(clean)}`;
          }
        }
        reply({ ok: true });
        break;
      }
      case "interact": {
        try {
          const payload = msg.args || {};
          const res = await fetch("/owner/proxy/interact", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              endpoint,
              payload,
              streamSse: Boolean(payload.stream),
              anonymous: !identified,
            }),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || "interact failed");
          reply(data);
        } catch (e) {
          reply(null, String(e.message || e));
        }
        break;
      }
      case "requestIdentify": {
        if (!rateLimitPrompt()) return;
        if (window.htmx) {
          window.htmx.ajax("GET", `/app/modal/identify?handle=${encodeURIComponent(handle)}`, {
            target: "#modal-root",
            swap: "innerHTML",
          });
        }
        reply({ prompted: true });
        break;
      }
      case "requestGrant": {
        if (!rateLimitPrompt()) return;
        const path = String((msg.args && msg.args.path) || "").trim();
        if (!path) {
          reply(null, "path required");
          return;
        }
        const q = new URLSearchParams({
          handle,
          rootKey,
          path,
          reason: String((msg.args && msg.args.reason) || ""),
          expires: String((msg.args && msg.args.expires) || ""),
        });
        if (window.htmx) {
          window.htmx.ajax("GET", `/app/modal/grant?${q.toString()}`, {
            target: "#modal-root",
            swap: "innerHTML",
          });
        }
        reply({ prompted: true });
        break;
      }
      default:
        reply(null, "unsupported bridge method: " + msg.method);
    }
  });

  document.addEventListener("DOMContentLoaded", () => {
    try {
      if (sessionStorage.getItem("myu_steward_closed") === "1") {
        const shell = document.getElementById("app-shell");
        if (shell) shell.classList.add("steward-closed");
        const btn = document.getElementById("steward-toggle-btn");
        if (btn) btn.textContent = "Open Steward Drawer";
      }
    } catch (_) {}
    initEventStream();
  });
})();
