const state = {
  config: null,
  policy: {},
  busy: false,
};

const $ = (selector) => document.querySelector(selector);
const controlsElement = $("#controls");
const registerButton = $("#register");

function decodeBase64url(value) {
  const normalized = value.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function encodeBase64url(value) {
  const bytes = new Uint8Array(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

async function request(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "content-type": "application/json", ...(options.headers ?? {}) },
  });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error ?? `HTTP ${response.status}`);
  return body;
}

function renderControls() {
  controlsElement.replaceChildren();
  for (const control of state.config.controls) {
    const label = document.createElement("label");
    label.className = "control-row";
    label.innerHTML = `
      <input type="checkbox" data-id="${control.id}" ${state.policy[control.id] ? "checked" : ""}>
      <span class="switch" aria-hidden="true"></span>
      <span class="control-copy">
        <strong><code>${control.id}</code> ${control.name}</strong>
        <small>${control.description}</small>
      </span>
    `;
    controlsElement.append(label);
  }
  controlsElement.querySelectorAll("input").forEach((input) => {
    input.addEventListener("change", () => {
      state.policy[input.dataset.id] = input.checked;
      document.querySelectorAll("[data-preset]").forEach((button) => button.classList.remove("selected"));
      updateToggleAll();
    });
  });
  updateToggleAll();
}

function updateToggleAll() {
  const allOn = Object.values(state.policy).every(Boolean);
  $("#toggle-all").textContent = allOn ? "Disable all" : "Enable all";
}

function setPreset(name) {
  state.policy = { ...state.config.presets[name] };
  document.querySelectorAll("[data-preset]").forEach((button) => {
    button.classList.toggle("selected", button.dataset.preset === name);
  });
  renderControls();
}

function serializeCredential(credential) {
  return {
    id: credential.id,
    rawId: encodeBase64url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: encodeBase64url(credential.response.clientDataJSON),
      attestationObject: encodeBase64url(credential.response.attestationObject),
      transports: credential.response.getTransports?.() ?? [],
    },
  };
}

function checkRow(check, policy = false) {
  const row = document.createElement("div");
  const skipped = policy && !check.enforced;
  row.className = `check-row ${skipped ? "skipped" : check.passed ? "passed" : "failed"}`;
  row.innerHTML = `
    <div class="check-icon">${skipped ? "–" : check.passed ? "✓" : "×"}</div>
    <div>
      <strong>${check.id} ${check.name ?? ""}</strong>
      <p>${check.detail}</p>
    </div>
    ${policy ? `<span class="enforcement">${check.enforced ? "Enforced" : "Observed"}</span>` : ""}
  `;
  return row;
}

function renderResult(report) {
  $("#error").classList.add("hidden");
  $("#result").classList.remove("hidden");
  $("#result").classList.toggle("accepted", report.accepted);
  $("#result").classList.toggle("rejected", !report.accepted);
  $("#result-title").textContent = report.accepted ? "Registration accepted" : "Registration rejected";
  $("#result-description").textContent = report.accepted
    ? "Every enforced control passed. A production server would store this credential."
    : "At least one enforced control failed. The credential was not stored.";
  $("#result-mark").textContent = report.accepted ? "✓" : "×";

  const observed = report.observed;
  $("#observed").innerHTML = [
    ["Format", observed.fmt],
    ["AAGUID", observed.aaguid ?? "Unavailable"],
    ["Certificates", String(observed.certificateCount)],
    ["User verified", observed.userVerified ? "Yes" : "No"],
    ["MDS model", observed.metadataDescription ?? "No matching entry"],
  ].map(([label, value]) => `<div><span>${label}</span><strong>${value}</strong></div>`).join("");

  $("#base-checks").replaceChildren(...report.baseChecks.map((check) => checkRow(check)));
  $("#policy-checks").replaceChildren(...report.checks.map((check) => checkRow(check, true)));
  $("#result").scrollIntoView({ behavior: "smooth", block: "start" });
}

function showError(error) {
  $("#result").classList.add("hidden");
  $("#error").classList.remove("hidden");
  $("#error-message").textContent = error.message;
}

async function runRegistration() {
  if (state.busy) return;
  state.busy = true;
  registerButton.disabled = true;
  registerButton.textContent = "Waiting for security key…";
  $("#error").classList.add("hidden");
  try {
    const start = await request("/api/register/options", {
      method: "POST",
      body: JSON.stringify({
        policy: state.policy,
        userVerification: $("#user-verification").value,
      }),
    });
    const publicKey = start.publicKey;
    publicKey.challenge = decodeBase64url(publicKey.challenge);
    publicKey.user.id = decodeBase64url(publicKey.user.id);
    const credential = await navigator.credentials.create({ publicKey });
    if (!credential) throw new Error("The browser returned no credential.");
    const report = await request("/api/register/verify", {
      method: "POST",
      body: JSON.stringify({
        ceremonyId: start.ceremonyId,
        credential: serializeCredential(credential),
      }),
    });
    renderResult(report);
  } catch (error) {
    showError(error);
  } finally {
    state.busy = false;
    registerButton.disabled = false;
    registerButton.textContent = "Run registration test";
  }
}

async function initialize() {
  try {
    state.config = await request("/api/config", { headers: {} });
    state.policy = { ...state.config.defaultPolicy };
    $("#rp-id").textContent = state.config.rpId;
    $("#origin").textContent = state.config.origin;
    $("#mds").textContent = `serial ${state.config.mdsSerial} · ${state.config.mdsEntryCount} entries`;
    $("#server-state").innerHTML = "<span></span> Ready";
    $("#server-state").classList.add("ready");
    renderControls();
  } catch (error) {
    showError(error);
    $("#server-state").textContent = "Server unavailable";
  }
}

document.querySelectorAll("[data-preset]").forEach((button) => {
  button.addEventListener("click", () => setPreset(button.dataset.preset));
});
$("#toggle-all").addEventListener("click", () => {
  const enable = !Object.values(state.policy).every(Boolean);
  state.policy = Object.fromEntries(state.config.controls.map(({ id }) => [id, enable]));
  document.querySelectorAll("[data-preset]").forEach((button) => button.classList.remove("selected"));
  renderControls();
});
registerButton.addEventListener("click", runRegistration);
initialize();
