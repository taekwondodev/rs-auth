// @ts-check

/**
 * @typedef {{
 *   type: PublicKeyCredentialType;
 *   id: string;
 *   transports?: AuthenticatorTransport[];
 * }} CredentialDescriptorJson
 *
 * @typedef {{
 *   publicKey: {
 *     rp: PublicKeyCredentialRpEntity;
 *     user: { id: string; name: string; displayName: string };
 *     challenge: string;
 *     pubKeyCredParams: PublicKeyCredentialParameters[];
 *     timeout?: number;
 *     excludeCredentials?: CredentialDescriptorJson[];
 *     authenticatorSelection?: AuthenticatorSelectionCriteria;
 *     attestation?: AttestationConveyancePreference;
 *     extensions?: AuthenticationExtensionsClientInputs;
 *   };
 * }} CreationOptionsJson
 *
 * @typedef {{
 *   publicKey: {
 *     challenge: string;
 *     timeout?: number;
 *     rpId?: string;
 *     allowCredentials?: CredentialDescriptorJson[];
 *     userVerification?: UserVerificationRequirement;
 *     extensions?: AuthenticationExtensionsClientInputs;
 *   };
 * }} RequestOptionsJson
 *
 * @typedef {{
 *   session_id: string;
 *   options: CreationOptionsJson;
 * }} BeginCreationResponse
 *
 * @typedef {{
 *   session_id: string;
 *   options: RequestOptionsJson;
 * }} BeginRequestResponse
 *
 * @typedef {{
 *   access_token: string;
 * }} TokenResponse
 *
 * @typedef {{
 *   id: string;
 *   name?: string | null;
 *   created_at: string;
 *   last_used_at?: string | null;
 * }} CredentialItem
 *
 * @typedef {{
 *   codes?: string[];
 * }} RecoveryCodesResponse
 *
 * @typedef {{
 *   method?: string;
 *   body?: Record<string, unknown>;
 *   token?: string;
 * }} ApiOptions
 */

(() => {
  const mainEl = document.querySelector("main[data-page]");
  if (!(mainEl instanceof HTMLElement)) {
    return;
  }
  const main = mainEl;

  const page = main.dataset.page || "";
  const statusEl = document.getElementById("ui-status");

  class ApiError extends Error {
    /**
     * @param {string} message
     * @param {number} status
     */
    constructor(message, status) {
      super(message);
      this.name = "ApiError";
      this.status = status;
    }
  }

  /**
   * @param {unknown} err
   * @param {string} fallback
   * @returns {string}
   */
  function errorMessage(err, fallback) {
    return err instanceof Error && err.message ? err.message : fallback;
  }

  /**
   * @param {unknown} err
   * @returns {number | undefined}
   */
  function errorStatus(err) {
    return err instanceof ApiError ? err.status : undefined;
  }

  /**
   * @param {string} message
   * @param {string} kind
   */
  function setStatus(message, kind) {
    if (!statusEl) {
      return;
    }
    statusEl.textContent = message || "";
    statusEl.className = "status";
    if (message && kind) {
      statusEl.classList.add(`status-${kind}`);
    }
  }

  /**
   * @param {string} value
   * @returns {boolean}
   */
  function hasControlChar(value) {
    for (let i = 0; i < value.length; i += 1) {
      const code = value.codePointAt(i);
      if (code !== undefined && (code <= 0x1f || code === 0x7f)) {
        return true;
      }
    }
    return false;
  }

  /**
   * @param {string} value
   * @param {string} ch
   * @returns {string}
   */
  function stripTrailingChar(value, ch) {
    let end = value.length;
    while (end > 0 && value[end - 1] === ch) {
      end -= 1;
    }
    return end === value.length ? value : value.slice(0, end);
  }

  /**
   * @param {unknown} raw
   * @returns {string | null}
   */
  function sanitizeReturnTo(raw) {
    if (typeof raw !== "string" || raw.length === 0 || raw.length > 4096) {
      return null;
    }
    if (raw.includes("\\") || hasControlChar(raw)) {
      return null;
    }
    if (
      raw === "/account" ||
      raw === "/account/credentials" ||
      raw.startsWith("/oauth/authorize?")
    ) {
      return raw;
    }
    return null;
  }

  /**
   * @returns {string | null}
   */
  function getReturnTo() {
    return sanitizeReturnTo(main.dataset.returnTo || "");
  }

  /**
   * @param {string} input
   * @returns {Uint8Array<ArrayBuffer>}
   */
  function base64UrlToBytes(input) {
    const normalized = input.replaceAll("-", "+").replaceAll("_", "/");
    const pad = (4 - (normalized.length % 4)) % 4;
    const binary = window.atob(normalized + "=".repeat(pad));
    const buffer = new ArrayBuffer(binary.length);
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.codePointAt(i) ?? 0;
    }
    return bytes;
  }

  /**
   * @param {ArrayBuffer | Uint8Array} buffer
   * @returns {string}
   */
  function bytesToBase64Url(buffer) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    let binary = "";
    for (const byte of bytes) {
      binary += String.fromCodePoint(byte);
    }
    return stripTrailingChar(window.btoa(binary).replaceAll("+", "-").replaceAll("/", "_"), "=");
  }

  function assertWebAuthnSupported() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      throw new Error("Passkeys (WebAuthn) are not supported by this browser.");
    }
  }

  /**
   * @param {CreationOptionsJson} options
   * @returns {CredentialCreationOptions}
   */
  function prepareCreationOptions(options) {
    const src = options.publicKey;
    /** @type {PublicKeyCredentialCreationOptions} */
    const publicKey = {
      rp: src.rp,
      user: {
        id: base64UrlToBytes(src.user.id),
        name: src.user.name,
        displayName: src.user.displayName,
      },
      challenge: base64UrlToBytes(src.challenge),
      pubKeyCredParams: src.pubKeyCredParams,
      ...(src.timeout !== undefined ? { timeout: src.timeout } : {}),
      ...(Array.isArray(src.excludeCredentials)
        ? {
            excludeCredentials: src.excludeCredentials.map((item) => ({
              type: item.type,
              id: base64UrlToBytes(item.id),
              ...(item.transports !== undefined ? { transports: item.transports } : {}),
            })),
          }
        : {}),
      ...(src.authenticatorSelection !== undefined
        ? { authenticatorSelection: src.authenticatorSelection }
        : {}),
      ...(src.attestation !== undefined ? { attestation: src.attestation } : {}),
      ...(src.extensions !== undefined ? { extensions: src.extensions } : {}),
    };
    return { publicKey };
  }

  /**
   * @param {PublicKeyCredential} cred
   */
  function serializeRegistrationCredential(cred) {
    const attestation = /** @type {AuthenticatorAttestationResponse} */ (cred.response);
    /** @type {{ clientDataJSON: string; attestationObject: string; transports?: string[] }} */
    const response = {
      clientDataJSON: bytesToBase64Url(attestation.clientDataJSON),
      attestationObject: bytesToBase64Url(attestation.attestationObject),
    };
    if (typeof attestation.getTransports === "function") {
      const transports = attestation.getTransports();
      if (Array.isArray(transports) && transports.length > 0) {
        response.transports = transports;
      }
    }
    return {
      id: cred.id,
      rawId: bytesToBase64Url(cred.rawId),
      type: cred.type,
      response,
      extensions:
        typeof cred.getClientExtensionResults === "function"
          ? cred.getClientExtensionResults()
          : {},
    };
  }

  /**
   * @param {RequestOptionsJson} options
   * @returns {CredentialRequestOptions}
   */
  function prepareRequestOptions(options) {
    const src = options.publicKey;
    /** @type {PublicKeyCredentialRequestOptions} */
    const publicKey = {
      challenge: base64UrlToBytes(src.challenge),
      ...(src.timeout !== undefined ? { timeout: src.timeout } : {}),
      ...(src.rpId !== undefined ? { rpId: src.rpId } : {}),
      ...(Array.isArray(src.allowCredentials)
        ? {
            allowCredentials: src.allowCredentials.map((item) => ({
              type: item.type,
              id: base64UrlToBytes(item.id),
              ...(item.transports !== undefined ? { transports: item.transports } : {}),
            })),
          }
        : {}),
      ...(src.userVerification !== undefined ? { userVerification: src.userVerification } : {}),
      ...(src.extensions !== undefined ? { extensions: src.extensions } : {}),
    };
    return { publicKey };
  }

  /**
   * @param {PublicKeyCredential} cred
   */
  function serializeAuthenticationCredential(cred) {
    const assertion = /** @type {AuthenticatorAssertionResponse} */ (cred.response);
    /** @type {{ authenticatorData: string; clientDataJSON: string; signature: string; userHandle?: string }} */
    const response = {
      authenticatorData: bytesToBase64Url(assertion.authenticatorData),
      clientDataJSON: bytesToBase64Url(assertion.clientDataJSON),
      signature: bytesToBase64Url(assertion.signature),
    };
    if (assertion.userHandle && assertion.userHandle.byteLength > 0) {
      response.userHandle = bytesToBase64Url(assertion.userHandle);
    }
    return {
      id: cred.id,
      rawId: bytesToBase64Url(cred.rawId),
      type: cred.type,
      response,
      extensions:
        typeof cred.getClientExtensionResults === "function"
          ? cred.getClientExtensionResults()
          : {},
    };
  }

  /**
   * @template T
   * @param {string} path
   * @param {ApiOptions} [opts]
   * @returns {Promise<T>}
   */
  async function apiJson(path, opts) {
    const options = opts || {};
    /** @type {Record<string, string>} */
    const headers = {};
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (options.token) {
      headers.Authorization = `Bearer ${options.token}`;
    }

    const res = await fetch(path, {
      method: options.method || "GET",
      credentials: "same-origin",
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });

    /** @type {unknown} */
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }

    if (!res.ok) {
      const serverMessage =
        data && typeof data === "object" && "message" in data && typeof data.message === "string"
          ? data.message
          : "";
      throw new ApiError(serverMessage || `Request failed (${res.status})`, res.status);
    }
    return /** @type {T} */ (data);
  }

  /**
   * @param {string} id
   * @returns {string}
   */
  function getInputValue(id) {
    const el = document.getElementById(id);
    return el instanceof HTMLInputElement ? el.value.trim() : "";
  }

  /**
   * @param {HTMLElement} form
   * @param {boolean} busy
   */
  function setFormBusy(form, busy) {
    const controls = form.querySelectorAll("button, input");
    for (const el of controls) {
      if (el instanceof HTMLButtonElement || el instanceof HTMLInputElement) {
        el.disabled = busy;
      }
    }
  }

  function initLogin() {
    const form = document.getElementById("login-form");
    if (!(form instanceof HTMLFormElement)) {
      return;
    }
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setStatus("", "");
      const username = getInputValue("username");
      if (!username) {
        setStatus("Please enter your username.", "error");
        return;
      }

      setFormBusy(form, true);
      try {
        assertWebAuthnSupported();
        /** @type {BeginRequestResponse} */
        const begin = await apiJson("/v1/auth/login/begin", {
          method: "POST",
          body: { username },
        });
        const credential = await navigator.credentials.get(prepareRequestOptions(begin.options));
        if (!(credential instanceof PublicKeyCredential)) {
          throw new TypeError("Passkey sign-in was cancelled.");
        }
        await apiJson("/v1/auth/login/finish", {
          method: "POST",
          body: {
            username,
            session_id: begin.session_id,
            credentials: serializeAuthenticationCredential(credential),
          },
        });
        setStatus("Signed in. Redirecting...", "success");
        window.location.assign(getReturnTo() || "/account/credentials");
      } catch (err) {
        setStatus(errorMessage(err, "Sign-in failed."), "error");
        setFormBusy(form, false);
      }
    });
  }

  function initRegister() {
    const form = document.getElementById("register-form");
    if (!(form instanceof HTMLFormElement)) {
      return;
    }
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setStatus("", "");
      const username = getInputValue("username");
      const passkeyName = getInputValue("passkey-name");
      if (!username) {
        setStatus("Please enter a username.", "error");
        return;
      }

      setFormBusy(form, true);
      try {
        assertWebAuthnSupported();
        /** @type {BeginCreationResponse} */
        const begin = await apiJson("/v1/auth/register/begin", {
          method: "POST",
          body: { username },
        });
        const credential = await navigator.credentials.create(
          prepareCreationOptions(begin.options),
        );
        if (!(credential instanceof PublicKeyCredential)) {
          throw new TypeError("Passkey creation was cancelled.");
        }
        /** @type {Record<string, unknown>} */
        const payload = {
          username,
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
        if (errorStatus(err) === 503) {
          setStatus(
            "Service temporarily unavailable while finishing sign-in. If your passkey was created, try signing in.",
            "error",
          );
        } else {
          setStatus(errorMessage(err, "Registration failed."), "error");
        }
        setFormBusy(form, false);
      }
    });
  }

  function initRecovery() {
    const form = document.getElementById("recovery-form");
    if (!(form instanceof HTMLFormElement)) {
      return;
    }
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      setStatus("", "");
      const username = getInputValue("username");
      const recoveryCode = getInputValue("recovery-code");
      const passkeyName = getInputValue("passkey-name");
      if (!username || !recoveryCode) {
        setStatus("Please enter your username and recovery code.", "error");
        return;
      }

      setFormBusy(form, true);
      try {
        assertWebAuthnSupported();
        /** @type {BeginCreationResponse} */
        const begin = await apiJson("/v1/auth/recovery/begin", {
          method: "POST",
          body: {
            username,
            recovery_code: recoveryCode,
          },
        });
        const credential = await navigator.credentials.create(
          prepareCreationOptions(begin.options),
        );
        if (!(credential instanceof PublicKeyCredential)) {
          throw new TypeError("Passkey enrollment was cancelled.");
        }
        /** @type {Record<string, unknown>} */
        const payload = {
          username,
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
        window.location.assign(`/login?${params.toString()}`);
      } catch (err) {
        setStatus(errorMessage(err, "Account recovery failed."), "error");
        setFormBusy(form, false);
      }
    });
  }

  function redirectToLogin() {
    const returnTo = window.location.pathname === "/account" ? "/account" : "/account/credentials";
    window.location.assign(`/login?return_to=${encodeURIComponent(returnTo)}`);
  }

  /**
   * @param {string | null | undefined} iso
   * @returns {string}
   */
  function formatDate(iso) {
    if (!iso) {
      return "Never";
    }
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
  }

  function initCredentials() {
    const listEl = document.getElementById("credentials-list");
    const addForm = document.getElementById("add-credential-form");
    const generateBtn = document.getElementById("generate-recovery-btn");
    const rotateBtn = document.getElementById("rotate-recovery-btn");
    const copyCodesBtn = document.getElementById("copy-codes-btn");
    const codesPanel = document.getElementById("recovery-codes-panel");
    const codesList = document.getElementById("recovery-codes-list");
    const exportAccountBtn = document.getElementById("export-account-btn");
    const deleteOpenBtn = document.getElementById("delete-account-open-btn");
    const deleteConfirmPanel = document.getElementById("delete-account-confirm-panel");
    const deleteConfirmBtn = document.getElementById("delete-account-confirm-btn");
    const deleteCancelBtn = document.getElementById("delete-account-cancel-btn");
    const logoutBtn = document.getElementById("logout-btn");

    /** @type {string | null} */
    let accessToken = null;
    /** @type {Promise<string> | null} */
    let refreshInFlight = null;
    /** @type {string[]} */
    let latestCodes = [];

    /**
     * @param {boolean} enabled
     */
    function setPageInteractive(enabled) {
      if (addForm instanceof HTMLElement) {
        setFormBusy(addForm, !enabled);
      }
      if (generateBtn instanceof HTMLButtonElement) {
        generateBtn.disabled = !enabled;
      }
      if (rotateBtn instanceof HTMLButtonElement) {
        rotateBtn.disabled = !enabled;
      }
      if (exportAccountBtn instanceof HTMLButtonElement) {
        exportAccountBtn.disabled = !enabled;
      }
      if (deleteOpenBtn instanceof HTMLButtonElement) {
        deleteOpenBtn.disabled = !enabled;
      }
      if (deleteConfirmBtn instanceof HTMLButtonElement) {
        deleteConfirmBtn.disabled = !enabled;
      }
      if (deleteCancelBtn instanceof HTMLButtonElement) {
        deleteCancelBtn.disabled = !enabled;
      }
    }

    /**
     * @returns {Promise<string>}
     */
    function refreshAccessToken() {
      if (refreshInFlight) {
        return refreshInFlight;
      }
      refreshInFlight = /** @type {Promise<TokenResponse>} */ (
        apiJson("/v1/auth/refresh", { method: "POST" })
      )
        .then((data) => {
          accessToken = data.access_token;
          return accessToken;
        })
        .finally(() => {
          refreshInFlight = null;
        });
      return refreshInFlight;
    }

    /**
     * @returns {Promise<string>}
     */
    async function refreshOrRedirect() {
      try {
        return await refreshAccessToken();
      } catch (err) {
        if (errorStatus(err) === 401) {
          redirectToLogin();
        }
        throw err;
      }
    }

    /**
     * @template T
     * @param {string} path
     * @param {ApiOptions} [opts]
     * @returns {Promise<T>}
     */
    async function authedJson(path, opts) {
      let tokenUsed = accessToken || (await refreshOrRedirect());
      try {
        return await apiJson(path, { ...opts, token: tokenUsed });
      } catch (err) {
        if (errorStatus(err) !== 401) {
          throw err;
        }
        const latestAccessToken = accessToken;
        const rotatedByConcurrentCall = latestAccessToken && latestAccessToken !== tokenUsed;
        tokenUsed = rotatedByConcurrentCall ? latestAccessToken : await refreshOrRedirect();
        return apiJson(path, { ...opts, token: tokenUsed });
      }
    }

    /**
     * @param {CredentialItem[]} items
     */
    function renderCredentials(items) {
      if (!listEl) {
        return;
      }
      listEl.replaceChildren();
      if (!Array.isArray(items) || items.length === 0) {
        const empty = document.createElement("li");
        empty.className = "hint";
        empty.textContent = "No passkeys registered.";
        listEl.appendChild(empty);
        return;
      }

      for (const cred of items) {
        const li = document.createElement("li");
        li.className = "cred-item";

        const meta = document.createElement("div");
        meta.className = "cred-meta";

        const nameEl = document.createElement("div");
        nameEl.className = "cred-name";
        nameEl.textContent = cred.name || "Passkey";

        const datesEl = document.createElement("div");
        datesEl.className = "cred-dates";
        datesEl.textContent = `Added ${formatDate(cred.created_at)} · Last used ${formatDate(cred.last_used_at)}`;

        meta.appendChild(nameEl);
        meta.appendChild(datesEl);

        const removeBtn = document.createElement("button");
        removeBtn.type = "button";
        removeBtn.className = "btn btn-danger";
        removeBtn.textContent = "Remove";
        removeBtn.addEventListener("click", async () => {
          setStatus("", "");
          removeBtn.disabled = true;
          try {
            await authedJson(`/v1/auth/credentials/${encodeURIComponent(cred.id)}`, {
              method: "DELETE",
            });
            setStatus("Passkey removed.", "success");
            await loadCredentials();
          } catch (err) {
            setStatus(errorMessage(err, "Failed to remove passkey."), "error");
            removeBtn.disabled = false;
          }
        });

        li.appendChild(meta);
        li.appendChild(removeBtn);
        listEl.appendChild(li);
      }
    }

    async function loadCredentials() {
      /** @type {CredentialItem[]} */
      const items = await authedJson("/v1/auth/credentials", { method: "GET" });
      renderCredentials(items);
    }

    /**
     * @param {string[] | undefined} codes
     */
    function showRecoveryCodes(codes) {
      latestCodes = Array.isArray(codes) ? codes : [];
      if (codesList) {
        codesList.replaceChildren();
        for (const code of latestCodes) {
          const li = document.createElement("li");
          li.textContent = code;
          codesList.appendChild(li);
        }
      }
      if (codesPanel) {
        codesPanel.hidden = latestCodes.length === 0;
      }
    }

    if (addForm instanceof HTMLFormElement) {
      addForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        setStatus("", "");
        const nameInput = document.getElementById("new-passkey-name");
        const passkeyName = nameInput instanceof HTMLInputElement ? nameInput.value.trim() : "";
        setFormBusy(addForm, true);
        try {
          assertWebAuthnSupported();
          /** @type {BeginCreationResponse} */
          const begin = await authedJson("/v1/auth/credentials/begin", {
            method: "POST",
          });
          const credential = await navigator.credentials.create(
            prepareCreationOptions(begin.options),
          );
          if (!(credential instanceof PublicKeyCredential)) {
            throw new TypeError("Passkey enrollment was cancelled.");
          }
          /** @type {Record<string, unknown>} */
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
          if (nameInput instanceof HTMLInputElement) {
            nameInput.value = "";
          }
          setStatus("Passkey added.", "success");
          await loadCredentials();
        } catch (err) {
          setStatus(errorMessage(err, "Failed to add passkey."), "error");
        } finally {
          setFormBusy(addForm, false);
        }
      });
    }

    if (generateBtn instanceof HTMLButtonElement) {
      generateBtn.addEventListener("click", async () => {
        setStatus("", "");
        generateBtn.disabled = true;
        try {
          /** @type {RecoveryCodesResponse} */
          const data = await authedJson("/v1/auth/recovery/generate", {
            method: "POST",
          });
          showRecoveryCodes(data.codes);
          setStatus(
            "Recovery codes generated. Save them offline now; they will not be shown again.",
            "success",
          );
        } catch (err) {
          setStatus(errorMessage(err, "Failed to generate recovery codes."), "error");
        } finally {
          generateBtn.disabled = false;
        }
      });
    }

    if (rotateBtn instanceof HTMLButtonElement) {
      rotateBtn.addEventListener("click", async () => {
        setStatus("", "");
        rotateBtn.disabled = true;
        try {
          /** @type {RecoveryCodesResponse} */
          const data = await authedJson("/v1/auth/recovery/rotate", {
            method: "POST",
          });
          showRecoveryCodes(data.codes);
          setStatus("Recovery codes rotated. Previous codes are now invalid.", "success");
        } catch (err) {
          setStatus(errorMessage(err, "Failed to rotate recovery codes."), "error");
        } finally {
          rotateBtn.disabled = false;
        }
      });
    }

    if (copyCodesBtn instanceof HTMLButtonElement) {
      copyCodesBtn.addEventListener("click", async () => {
        if (latestCodes.length === 0 || !navigator.clipboard) {
          return;
        }
        try {
          await navigator.clipboard.writeText(latestCodes.join("\n"));
          setStatus("Recovery codes copied to clipboard.", "success");
        } catch {
          setStatus("Unable to copy codes automatically.", "error");
        }
      });
    }

    if (exportAccountBtn instanceof HTMLButtonElement) {
      exportAccountBtn.addEventListener("click", async () => {
        setStatus("", "");
        exportAccountBtn.disabled = true;
        try {
          /** @type {Record<string, unknown> | null} */
          const data = await authedJson("/v1/auth/account/export", { method: "GET" });
          if (!data || typeof data !== "object") {
            throw new Error("Invalid export response.");
          }
          const blob = new Blob([JSON.stringify(data, null, 2)], {
            type: "application/json",
          });
          const url = URL.createObjectURL(blob);
          const link = document.createElement("a");
          link.href = url;
          link.download = "rs-auth-account-export.json";
          document.body.appendChild(link);
          try {
            link.click();
          } finally {
            link.remove();
            window.setTimeout(() => URL.revokeObjectURL(url), 1000);
          }
          setStatus("Account data downloaded.", "success");
        } catch (err) {
          setStatus(errorMessage(err, "Failed to export account data."), "error");
        } finally {
          exportAccountBtn.disabled = false;
        }
      });
    }

    if (deleteOpenBtn instanceof HTMLButtonElement && deleteConfirmPanel instanceof HTMLElement) {
      deleteOpenBtn.addEventListener("click", () => {
        setStatus("", "");
        deleteConfirmPanel.hidden = false;
        deleteOpenBtn.hidden = true;
        if (deleteCancelBtn instanceof HTMLButtonElement) {
          deleteCancelBtn.focus();
        }
      });
    }

    if (
      deleteCancelBtn instanceof HTMLButtonElement &&
      deleteOpenBtn instanceof HTMLButtonElement &&
      deleteConfirmPanel instanceof HTMLElement
    ) {
      deleteCancelBtn.addEventListener("click", () => {
        setStatus("", "");
        deleteConfirmPanel.hidden = true;
        deleteOpenBtn.hidden = false;
        deleteOpenBtn.focus();
      });
    }

    if (deleteConfirmBtn instanceof HTMLButtonElement) {
      deleteConfirmBtn.addEventListener("click", async () => {
        setStatus("", "");
        deleteConfirmBtn.disabled = true;
        if (deleteCancelBtn instanceof HTMLButtonElement) {
          deleteCancelBtn.disabled = true;
        }
        try {
          assertWebAuthnSupported();
          /** @type {BeginRequestResponse} */
          const begin = await authedJson("/v1/auth/account/delete/begin", {
            method: "POST",
          });
          const credential = await navigator.credentials.get(prepareRequestOptions(begin.options));
          if (!(credential instanceof PublicKeyCredential)) {
            throw new TypeError("Account deletion was cancelled.");
          }
          const token = accessToken || (await refreshOrRedirect());
          await apiJson("/v1/auth/account/delete/finish", {
            method: "POST",
            token,
            body: {
              session_id: begin.session_id,
              credentials: serializeAuthenticationCredential(credential),
            },
          });
          accessToken = null;
          window.location.assign("/login?deleted=1");
        } catch (err) {
          setStatus(errorMessage(err, "Failed to delete account."), "error");
          deleteConfirmBtn.disabled = false;
          if (deleteCancelBtn instanceof HTMLButtonElement) {
            deleteCancelBtn.disabled = false;
          }
        }
      });
    }

    if (logoutBtn instanceof HTMLButtonElement) {
      logoutBtn.addEventListener("click", async () => {
        setStatus("", "");
        logoutBtn.disabled = true;
        try {
          await apiJson("/v1/auth/logout", { method: "POST" });
          accessToken = null;
          window.location.assign("/login");
        } catch (err) {
          setStatus(errorMessage(err, "Sign-out failed."), "error");
          logoutBtn.disabled = false;
        }
      });
    }

    setPageInteractive(false);
    loadCredentials()
      .then(() => {
        setPageInteractive(true);
      })
      .catch((err) => {
        if (errorStatus(err) !== 401) {
          setStatus(errorMessage(err, "Unable to load passkeys."), "error");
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
