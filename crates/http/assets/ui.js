(function () {
  "use strict";

  const main = document.querySelector("main[data-page]");
  if (!main) {
    return;
  }

  const page = main.dataset.page || "";
  const statusEl = document.getElementById("ui-status");

  function setStatus(message, kind) {
    if (!statusEl) {
      return;
    }
    statusEl.textContent = message || "";
    statusEl.className = "status";
    if (message && kind) {
      statusEl.classList.add("status-" + kind);
    }
  }

  function sanitizeReturnTo(raw) {
    if (typeof raw !== "string" || raw.length === 0 || raw.length > 4096) {
      return null;
    }
    if (raw.includes("\\") || /[\u0000-\u001f\u007f]/.test(raw)) {
      return null;
    }
    if (raw === "/account/credentials" || raw.startsWith("/oauth/authorize?")) {
      return raw;
    }
    return null;
  }

  function getReturnTo() {
    return sanitizeReturnTo(main.dataset.returnTo || "");
  }

  function base64UrlToBytes(input) {
    const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
    const pad = (4 - (normalized.length % 4)) % 4;
    const binary = window.atob(normalized + "=".repeat(pad));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bytesToBase64Url(buffer) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window
      .btoa(binary)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
  }

  function assertWebAuthnSupported() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      throw new Error("Passkeys (WebAuthn) are not supported by this browser.");
    }
  }

  function prepareCreationOptions(options) {
    const pk = Object.assign({}, options.publicKey);
    pk.challenge = base64UrlToBytes(pk.challenge);
    pk.user = Object.assign({}, pk.user, {
      id: base64UrlToBytes(pk.user.id),
    });
    if (Array.isArray(pk.excludeCredentials)) {
      pk.excludeCredentials = pk.excludeCredentials.map(function (item) {
        return Object.assign({}, item, {
          id: base64UrlToBytes(item.id),
        });
      });
    }
    return { publicKey: pk };
  }

  function serializeRegistrationCredential(cred) {
    const response = {
      clientDataJSON: bytesToBase64Url(cred.response.clientDataJSON),
      attestationObject: bytesToBase64Url(cred.response.attestationObject),
    };
    if (typeof cred.response.getTransports === "function") {
      const transports = cred.response.getTransports();
      if (Array.isArray(transports) && transports.length > 0) {
        response.transports = transports;
      }
    }
    return {
      id: cred.id,
      rawId: bytesToBase64Url(cred.rawId),
      type: cred.type,
      response: response,
      extensions:
        typeof cred.getClientExtensionResults === "function"
          ? cred.getClientExtensionResults()
          : {},
    };
  }

  function prepareRequestOptions(options) {
    const pk = Object.assign({}, options.publicKey);
    pk.challenge = base64UrlToBytes(pk.challenge);
    if (Array.isArray(pk.allowCredentials)) {
      pk.allowCredentials = pk.allowCredentials.map(function (item) {
        return Object.assign({}, item, {
          id: base64UrlToBytes(item.id),
        });
      });
    }
    return { publicKey: pk };
  }

  function serializeAuthenticationCredential(cred) {
    const response = {
      authenticatorData: bytesToBase64Url(cred.response.authenticatorData),
      clientDataJSON: bytesToBase64Url(cred.response.clientDataJSON),
      signature: bytesToBase64Url(cred.response.signature),
    };
    if (cred.response.userHandle) {
      response.userHandle = bytesToBase64Url(cred.response.userHandle);
    }
    return {
      id: cred.id,
      rawId: bytesToBase64Url(cred.rawId),
      type: cred.type,
      response: response,
      extensions:
        typeof cred.getClientExtensionResults === "function"
          ? cred.getClientExtensionResults()
          : {},
    };
  }

  async function apiJson(path, opts) {
    const options = opts || {};
    const headers = {};
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (options.token) {
      headers["Authorization"] = "Bearer " + options.token;
    }

    const res = await fetch(path, {
      method: options.method || "GET",
      credentials: "same-origin",
      headers: headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });

    let data = null;
    try {
      data = await res.json();
    } catch (_) {
      data = null;
    }

    if (!res.ok) {
      const err = new Error(
        (data && typeof data.message === "string" && data.message) ||
          "Request failed (" + res.status + ")"
      );
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function setFormBusy(form, busy) {
    const controls = form.querySelectorAll("button, input");
    controls.forEach(function (el) {
      el.disabled = busy;
    });
  }

  function initLogin() {
    const form = document.getElementById("login-form");
    if (!form) {
      return;
    }
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      setStatus("", "");
      const username = (document.getElementById("username").value || "").trim();
      if (!username) {
        setStatus("Please enter your username.", "error");
        return;
      }

      setFormBusy(form, true);
      try {
        assertWebAuthnSupported();
        const begin = await apiJson("/v1/auth/login/begin", {
          method: "POST",
          body: { username: username },
        });
        const credential = await navigator.credentials.get(
          prepareRequestOptions(begin.options)
        );
        if (!credential) {
          throw new Error("Passkey sign-in was cancelled.");
        }
        await apiJson("/v1/auth/login/finish", {
          method: "POST",
          body: {
            username: username,
            session_id: begin.session_id,
            credentials: serializeAuthenticationCredential(credential),
          },
        });
        setStatus("Signed in. Redirecting...", "success");
        window.location.assign(getReturnTo() || "/account/credentials");
      } catch (err) {
        setStatus(err.message || "Sign-in failed.", "error");
        setFormBusy(form, false);
      }
    });
  }

  function initRegister() {
    const form = document.getElementById("register-form");
    if (!form) {
      return;
    }
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      setStatus("", "");
      const username = (document.getElementById("username").value || "").trim();
      const nameInput = document.getElementById("passkey-name");
      const passkeyName = nameInput ? nameInput.value.trim() : "";
      if (!username) {
        setStatus("Please enter a username.", "error");
        return;
      }

      setFormBusy(form, true);
      try {
        assertWebAuthnSupported();
        const begin = await apiJson("/v1/auth/register/begin", {
          method: "POST",
          body: { username: username },
        });
        const credential = await navigator.credentials.create(
          prepareCreationOptions(begin.options)
        );
        if (!credential) {
          throw new Error("Passkey creation was cancelled.");
        }
        const payload = {
          username: username,
          session_id: begin.session_id,
          credentials: serializeRegistrationCredential(credential),
        };
        if (passkeyName) {
          payload.name = passkeyName;
        }
        await apiJson("/v1/auth/register/finish", {
          method: "POST",
          body: payload,
        });
        setStatus("Account created. Redirecting...", "success");
        window.location.assign(getReturnTo() || "/account/credentials");
      } catch (err) {
        if (err && err.status === 503) {
          setStatus(
            "Service temporarily unavailable while finishing sign-in. If your passkey was created, try signing in.",
            "error"
          );
        } else {
          setStatus(err.message || "Registration failed.", "error");
        }
        setFormBusy(form, false);
      }
    });
  }

  function initRecovery() {
    const form = document.getElementById("recovery-form");
    if (!form) {
      return;
    }
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      setStatus("", "");
      const username = (document.getElementById("username").value || "").trim();
      const recoveryCode = (
        document.getElementById("recovery-code").value || ""
      ).trim();
      const nameInput = document.getElementById("passkey-name");
      const passkeyName = nameInput ? nameInput.value.trim() : "";
      if (!username || !recoveryCode) {
        setStatus("Please enter your username and recovery code.", "error");
        return;
      }

      setFormBusy(form, true);
      try {
        assertWebAuthnSupported();
        const begin = await apiJson("/v1/auth/recovery/begin", {
          method: "POST",
          body: {
            username: username,
            recovery_code: recoveryCode,
          },
        });
        const credential = await navigator.credentials.create(
          prepareCreationOptions(begin.options)
        );
        if (!credential) {
          throw new Error("Passkey enrollment was cancelled.");
        }
        const payload = {
          username: username,
          session_id: begin.session_id,
          credentials: serializeRegistrationCredential(credential),
        };
        if (passkeyName) {
          payload.name = passkeyName;
        }
        await apiJson("/v1/auth/recovery/finish", {
          method: "POST",
          body: payload,
        });
        const params = new URLSearchParams();
        params.set("recovered", "1");
        params.set("username", username);
        const returnTo = getReturnTo();
        if (returnTo) {
          params.set("return_to", returnTo);
        }
        window.location.assign("/login?" + params.toString());
      } catch (err) {
        setStatus(err.message || "Account recovery failed.", "error");
        setFormBusy(form, false);
      }
    });
  }

  function initCredentials() {
    const listEl = document.getElementById("credentials-list");
    const addForm = document.getElementById("add-credential-form");
    const generateBtn = document.getElementById("generate-recovery-btn");
    const rotateBtn = document.getElementById("rotate-recovery-btn");
    const copyCodesBtn = document.getElementById("copy-codes-btn");
    const codesPanel = document.getElementById("recovery-codes-panel");
    const codesList = document.getElementById("recovery-codes-list");
    const logoutBtn = document.getElementById("logout-btn");

    let accessToken = null;
    let refreshInFlight = null;
    let latestCodes = [];

    function setPageInteractive(enabled) {
      if (addForm) {
        setFormBusy(addForm, !enabled);
      }
      if (generateBtn) {
        generateBtn.disabled = !enabled;
      }
      if (rotateBtn) {
        rotateBtn.disabled = !enabled;
      }
    }

    function redirectToLogin() {
      window.location.assign(
        "/login?return_to=" + encodeURIComponent("/account/credentials")
      );
    }

    function refreshAccessToken() {
      if (refreshInFlight) {
        return refreshInFlight;
      }
      refreshInFlight = apiJson("/v1/auth/refresh", { method: "POST" })
        .then(function (data) {
          accessToken = data.access_token;
          return accessToken;
        })
        .finally(function () {
          refreshInFlight = null;
        });
      return refreshInFlight;
    }

    async function authedJson(path, opts) {
      let tokenUsed = accessToken;
      if (!tokenUsed) {
        try {
          tokenUsed = await refreshAccessToken();
        } catch (err) {
          if (err.status === 401) {
            redirectToLogin();
          }
          throw err;
        }
      }
      try {
        return await apiJson(
          path,
          Object.assign({}, opts, { token: tokenUsed })
        );
      } catch (err) {
        if (err.status !== 401) {
          throw err;
        }
        try {
          // If another concurrent call already rotated the token while our
          // request was in flight, reuse it instead of refreshing again.
          if (!accessToken || accessToken === tokenUsed) {
            tokenUsed = await refreshAccessToken();
          } else {
            tokenUsed = accessToken;
          }
        } catch (refreshErr) {
          if (refreshErr.status === 401) {
            redirectToLogin();
          }
          throw refreshErr;
        }
        return apiJson(path, Object.assign({}, opts, { token: tokenUsed }));
      }
    }

    function formatDate(iso) {
      if (!iso) {
        return "Never";
      }
      const d = new Date(iso);
      return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
    }

    function renderCredentials(items) {
      listEl.replaceChildren();
      if (!Array.isArray(items) || items.length === 0) {
        const empty = document.createElement("li");
        empty.className = "hint";
        empty.textContent = "No passkeys registered.";
        listEl.appendChild(empty);
        return;
      }

      items.forEach(function (cred) {
        const li = document.createElement("li");
        li.className = "cred-item";

        const meta = document.createElement("div");
        meta.className = "cred-meta";

        const nameEl = document.createElement("div");
        nameEl.className = "cred-name";
        nameEl.textContent = cred.name || "Passkey";

        const datesEl = document.createElement("div");
        datesEl.className = "cred-dates";
        datesEl.textContent =
          "Added " +
          formatDate(cred.created_at) +
          " · Last used " +
          formatDate(cred.last_used_at);

        meta.appendChild(nameEl);
        meta.appendChild(datesEl);

        const removeBtn = document.createElement("button");
        removeBtn.type = "button";
        removeBtn.className = "btn btn-danger";
        removeBtn.textContent = "Remove";
        removeBtn.addEventListener("click", async function () {
          setStatus("", "");
          removeBtn.disabled = true;
          try {
            await authedJson(
              "/v1/auth/credentials/" + encodeURIComponent(cred.id),
              { method: "DELETE" }
            );
            setStatus("Passkey removed.", "success");
            await loadCredentials();
          } catch (err) {
            setStatus(err.message || "Failed to remove passkey.", "error");
            removeBtn.disabled = false;
          }
        });

        li.appendChild(meta);
        li.appendChild(removeBtn);
        listEl.appendChild(li);
      });
    }

    async function loadCredentials() {
      const items = await authedJson("/v1/auth/credentials", { method: "GET" });
      renderCredentials(items);
    }

    function showRecoveryCodes(codes) {
      latestCodes = Array.isArray(codes) ? codes : [];
      codesList.replaceChildren();
      latestCodes.forEach(function (code) {
        const li = document.createElement("li");
        li.textContent = code;
        codesList.appendChild(li);
      });
      codesPanel.hidden = latestCodes.length === 0;
    }

    if (addForm) {
      addForm.addEventListener("submit", async function (event) {
        event.preventDefault();
        setStatus("", "");
        const nameInput = document.getElementById("new-passkey-name");
        const passkeyName = nameInput ? nameInput.value.trim() : "";
        setFormBusy(addForm, true);
        try {
          assertWebAuthnSupported();
          const begin = await authedJson("/v1/auth/credentials/begin", {
            method: "POST",
          });
          const credential = await navigator.credentials.create(
            prepareCreationOptions(begin.options)
          );
          if (!credential) {
            throw new Error("Passkey enrollment was cancelled.");
          }
          const payload = {
            session_id: begin.session_id,
            credentials: serializeRegistrationCredential(credential),
          };
          if (passkeyName) {
            payload.name = passkeyName;
          }
          await authedJson("/v1/auth/credentials/finish", {
            method: "POST",
            body: payload,
          });
          if (nameInput) {
            nameInput.value = "";
          }
          setStatus("Passkey added.", "success");
          await loadCredentials();
        } catch (err) {
          setStatus(err.message || "Failed to add passkey.", "error");
        } finally {
          setFormBusy(addForm, false);
        }
      });
    }

    if (generateBtn) {
      generateBtn.addEventListener("click", async function () {
        setStatus("", "");
        generateBtn.disabled = true;
        try {
          const data = await authedJson("/v1/auth/recovery/generate", {
            method: "POST",
          });
          showRecoveryCodes(data.codes);
          setStatus(
            "Recovery codes generated. Save them offline now; they will not be shown again.",
            "success"
          );
        } catch (err) {
          setStatus(
            err.message || "Failed to generate recovery codes.",
            "error"
          );
        } finally {
          generateBtn.disabled = false;
        }
      });
    }

    if (rotateBtn) {
      rotateBtn.addEventListener("click", async function () {
        setStatus("", "");
        rotateBtn.disabled = true;
        try {
          const data = await authedJson("/v1/auth/recovery/rotate", {
            method: "POST",
          });
          showRecoveryCodes(data.codes);
          setStatus(
            "Recovery codes rotated. Previous codes are now invalid.",
            "success"
          );
        } catch (err) {
          setStatus(
            err.message || "Failed to rotate recovery codes.",
            "error"
          );
        } finally {
          rotateBtn.disabled = false;
        }
      });
    }

    if (copyCodesBtn) {
      copyCodesBtn.addEventListener("click", async function () {
        if (latestCodes.length === 0 || !navigator.clipboard) {
          return;
        }
        try {
          await navigator.clipboard.writeText(latestCodes.join("\n"));
          setStatus("Recovery codes copied to clipboard.", "success");
        } catch (_) {
          setStatus("Unable to copy codes automatically.", "error");
        }
      });
    }

    if (logoutBtn) {
      logoutBtn.addEventListener("click", async function () {
        setStatus("", "");
        logoutBtn.disabled = true;
        try {
          await apiJson("/v1/auth/logout", { method: "POST" });
          accessToken = null;
          window.location.assign("/login");
        } catch (err) {
          setStatus(err.message || "Sign-out failed.", "error");
          logoutBtn.disabled = false;
        }
      });
    }

    setPageInteractive(false);
    loadCredentials()
      .then(function () {
        setPageInteractive(true);
      })
      .catch(function (err) {
        if (err && err.status !== 401) {
          setStatus(err.message || "Unable to load passkeys.", "error");
          setPageInteractive(true);
        }
      });
  }

  if (page === "login") {
    initLogin();
  } else if (page === "register") {
    initRegister();
  } else if (page === "recovery") {
    initRecovery();
  } else if (page === "credentials") {
    initCredentials();
  }
})();
