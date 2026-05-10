/**
 * app.js — Cliente principal
 * - Estado isolado por versão (V1/V2/V3)
 * - Logs compartilhados com /tools
 * - Setup obrigatório da V3 (chave privada + certificado)
 */

(() => {
  "use strict";

  let socket = null;
  let myUsername = null;
  let myToken = null;
  let caPubKey = null;
  let caCert = null;
  let currentVersion = 1;
  let lastVersionBeforeModal = 1;

  const LOG_KEY = "cryptochat_network_logs";
  const EVENT_KEY = "cryptochat_tools_event";
  const MY_CERT_KEY = "cryptochat_my_cert";
  const ACTIVE_USER_KEY = "cryptochat_active_username";
  const CA_CERT_KEY = "cryptochat_ca_cert";
  const V3_PRIV_RAW_KEY = "cryptochat_v3_priv_raw";
  const V3_CERT_RAW_KEY = "cryptochat_v3_cert_raw";
  const V3_CONFIGURED_KEY = "cryptochat_v3_configured";
  const V3_SESSION_KEYS_KEY = "cryptochat_v3_session_keys";

  const toolsChannel = "BroadcastChannel" in window
    ? new BroadcastChannel("cryptochat-tools")
    : null;

  const versionState = {
    1: { openChat: null, history: {} },
    2: { openChat: null, history: {} },
    3: { openChat: null, history: {} },
  };

  const pskKeys = {};
  const v3SessionKeys = {};

  let myPrivKeys = null;
  let myCert = null;
  let lastUsers = [];

  const $ = id => document.getElementById(id);

  const screenLogin = $("screen-login");
  const screenMain = $("screen-main");
  const loginInput = $("login-username");
  const btnJoin = $("btn-join");
  const loginError = $("login-error");
  const headerUser = $("header-username");
  const userListEl = $("user-list");
  const chatArea = $("chat-area");
  const btnLogout = $("btn-logout");
  const btnTools = $("btn-tools");
  const notifBar = $("notification-bar");

  function show(el) { el.classList.remove("hidden"); el.classList.add("active"); }
  function hide(el) { el.classList.add("hidden"); el.classList.remove("active"); }

  function showError(el, msg) {
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function ts() {
    return new Date().toLocaleTimeString("pt-BR");
  }

  function escHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/\"/g, "&quot;");
  }

  function clearAllStorage() {
    sessionStorage.clear();
    localStorage.clear();
  }

  function historyStorageKey(version, peer) {
    return `cryptochat_history_v${version}_${peer}`;
  }

  function loadHistory(version, peer) {
    const state = versionState[version];
    if (state.history[peer]) return;
    try {
      const raw = localStorage.getItem(historyStorageKey(version, peer));
      state.history[peer] = raw ? JSON.parse(raw) : [];
    } catch (_) {
      state.history[peer] = [];
    }
  }

  function saveHistory(version, peer) {
    const state = versionState[version];
    try {
      localStorage.setItem(historyStorageKey(version, peer), JSON.stringify(state.history[peer] || []));
    } catch (_) {}
  }

  function saveV3SessionKeys() {
    try {
      const keys = {};
      for (const [peer, key] of Object.entries(v3SessionKeys)) {
        if (key && key.words) {
          keys[peer] = CryptoJS.enc.Base64.stringify(key);
        }
      }
      localStorage.setItem(V3_SESSION_KEYS_KEY, JSON.stringify(keys));
    } catch (_) {}
  }

  function loadV3SessionKeys() {
    try {
      const raw = localStorage.getItem(V3_SESSION_KEYS_KEY);
      if (!raw) return;
      const keys = JSON.parse(raw);
      for (const [peer, b64] of Object.entries(keys)) {
        v3SessionKeys[peer] = CryptoJS.enc.Base64.parse(b64);
      }
    } catch (_) {}
  }

  function clearV3SessionKey(peer) {
    delete v3SessionKeys[peer];
    saveV3SessionKeys();
  }

  function setV3SessionKey(peer, sessionKey) {
    v3SessionKeys[peer] = sessionKey;
    saveV3SessionKeys();
  }

  function publishToolsEvent(type, payload = {}) {
    const evt = { type, payload, at: Date.now() };
    localStorage.setItem(EVENT_KEY, JSON.stringify(evt));
    if (toolsChannel) toolsChannel.postMessage(evt);
  }

  function addLog(direction, packet) {
    const entry = { direction, packet, time: ts(), at: Date.now() };
    let logs = [];
    try {
      logs = JSON.parse(localStorage.getItem(LOG_KEY) || "[]");
      if (!Array.isArray(logs)) logs = [];
    } catch (_) {
      logs = [];
    }
    logs.push(entry);
    if (logs.length > 500) logs = logs.slice(logs.length - 500);
    localStorage.setItem(LOG_KEY, JSON.stringify(logs));
    publishToolsEvent("network_log", entry);
  }

  function updateSharedSessionData() {
    if (myUsername) localStorage.setItem(ACTIVE_USER_KEY, myUsername);
    if (caCert) localStorage.setItem(CA_CERT_KEY, JSON.stringify(caCert));
    if (myCert) localStorage.setItem(MY_CERT_KEY, JSON.stringify(myCert));
    publishToolsEvent("session_update", { username: myUsername, hasCert: !!myCert });
  }

  function showNotification(from, text, version) {
    const state = versionState[version];
    if (currentVersion === version && state.openChat === from) return;

    notifBar.innerHTML = `💬 <strong>${escHtml(from)}</strong> (V${version}): ${escHtml(text)} — <a href="#">Abrir</a>`;
    notifBar.classList.remove("hidden");
    notifBar.querySelector("a").addEventListener("click", e => {
      e.preventDefault();
      switchVersion(version);
      openChatWith(from, version);
      notifBar.classList.add("hidden");
    });
    setTimeout(() => notifBar.classList.add("hidden"), 6000);
  }

  function setVersionButtons(version) {
    document.querySelectorAll(".version-btn").forEach(btn => {
      btn.classList.toggle("active", parseInt(btn.dataset.version, 10) === version);
    });
  }

  function isV3Configured() {
    return localStorage.getItem(V3_CONFIGURED_KEY) === "true" && !!myPrivKeys && !!myCert;
  }

  async function importCACert(cert) {
    try {
      caPubKey = await CryptoChat.importCAPublicKey(cert.public_key_ecdsa);
    } catch (e) {
      console.error("Falha ao importar CA:", e);
    }
  }

  async function restoreV3FromStorage() {
    const privRaw = localStorage.getItem(V3_PRIV_RAW_KEY);
    const certRaw = localStorage.getItem(V3_CERT_RAW_KEY);
    if (!privRaw || !certRaw) return;

    try {
      const privObj = JSON.parse(privRaw);
      const certObj = JSON.parse(certRaw);
      myPrivKeys = await CryptoChat.importPrivateKeys(privObj);
      myCert = certObj;
      localStorage.setItem(V3_CONFIGURED_KEY, "true");
      updateSharedSessionData();
    } catch (_) {
      localStorage.removeItem(V3_CONFIGURED_KEY);
      localStorage.removeItem(V3_PRIV_RAW_KEY);
      localStorage.removeItem(V3_CERT_RAW_KEY);
    }
  }

  function showV3SetupModal() {
    lastVersionBeforeModal = currentVersion;
    $("v3-privkey-file").value = "";
    $("v3-cert-file").value = "";
    $("v3-key-error").classList.add("hidden");
    show($("modal-v3keys"));
  }

  async function configureV3FromFiles() {
    const privFile = $("v3-privkey-file").files[0];
    const certFile = $("v3-cert-file").files[0];

    if (!privFile || !certFile) {
      showError($("v3-key-error"), "Selecione os dois arquivos: chave privada e certificado.");
      return false;
    }

    try {
      const privRaw = await privFile.text();
      const certRaw = await certFile.text();
      const privObj = JSON.parse(privRaw);
      const certObj = JSON.parse(certRaw);

      if (privObj.type !== "private_keys") throw new Error("Arquivo de chave privada inválido.");
      if (certObj.type !== "certificate") throw new Error("Arquivo de certificado inválido.");
      if (!myUsername || certObj.username !== myUsername) {
        throw new Error("O certificado não pertence ao usuário autenticado nesta sessão.");
      }

      myPrivKeys = await CryptoChat.importPrivateKeys(privObj);
      myCert = certObj;

      localStorage.setItem(V3_PRIV_RAW_KEY, privRaw);
      localStorage.setItem(V3_CERT_RAW_KEY, certRaw);
      localStorage.setItem(V3_CONFIGURED_KEY, "true");
      localStorage.setItem(MY_CERT_KEY, JSON.stringify(certObj));

      updateSharedSessionData();
      return true;
    } catch (e) {
      showError($("v3-key-error"), `Erro na configuração V3: ${e.message}`);
      return false;
    }
  }

  async function switchVersion(version) {
    if (version === 3 && !isV3Configured()) {
      showV3SetupModal();
      setVersionButtons(currentVersion);
      return;
    }

    currentVersion = version;
    setVersionButtons(version);
    renderUserList(lastUsers);
    renderCurrentChatPane();
  }

  document.querySelectorAll(".version-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const requested = parseInt(btn.dataset.version, 10);
      switchVersion(requested);
    });
  });

  function connectSocket() {
    if (socket) return;

    socket = io({ transports: ["websocket"] });

    socket.on("connect", () => {
      const savedToken = sessionStorage.getItem("token");
      const savedUser = sessionStorage.getItem("username");
      if (savedToken && savedUser) {
        socket.emit("session_validate", { token: savedToken });
      }
    });

    socket.on("session_ok", async data => {
      myUsername = data.username;
      myToken = sessionStorage.getItem("token");
      if (data.ca_cert) {
        caCert = data.ca_cert;
        sessionStorage.setItem("ca_cert", JSON.stringify(caCert));
      }
      const savedCA = sessionStorage.getItem("ca_cert");
      if (savedCA) {
        caCert = JSON.parse(savedCA);
        await importCACert(caCert);
      }

      await restoreV3FromStorage();
      updateSharedSessionData();
      onJoined();
    });

    socket.on("session_invalid", () => {
      clearAllStorage();
      myUsername = null;
      myToken = null;
      myPrivKeys = null;
      myCert = null;
      show(screenLogin);
      hide(screenMain);
    });

    socket.on("join_ok", async data => {
      myUsername = data.username;
      myToken = data.token;
      caCert = data.ca_cert;

      sessionStorage.setItem("username", myUsername);
      sessionStorage.setItem("token", myToken);
      sessionStorage.setItem("ca_cert", JSON.stringify(caCert));
      loadV3SessionKeys();

      await importCACert(caCert);
      await restoreV3FromStorage();
      updateSharedSessionData();
      onJoined();
    });

    socket.on("join_error", data => {
      showError(loginError, data.message || "Erro ao entrar.");
    });

    socket.on("user_list", data => {
      renderUserList(data.users || []);
    });

    socket.on("user_left", data => {
      const state = versionState[currentVersion];
      if (state.openChat === data.username) {
        appendSystemMessage(currentVersion, data.username, `${data.username} saiu.`);
      }
    });

    socket.on("message", async packet => {
      await handleIncomingMessage(packet);
    });

    socket.on("network_log", data => {
      addLog(data.direction, data.packet);
    });

    socket.on("relay_error", data => {
      const state = versionState[currentVersion];
      appendSystemMessage(currentVersion, state.openChat, data.message || "Falha no envio.");
    });
  }

  function onJoined() {
    headerUser.textContent = myUsername;
    hide(screenLogin);
    show(screenMain);
    renderCurrentChatPane();
  }

  btnJoin.addEventListener("click", doJoin);
  loginInput.addEventListener("keydown", e => {
    if (e.key === "Enter") doJoin();
  });

  function doJoin() {
    const name = loginInput.value.trim();
    if (!name) {
      showError(loginError, "Informe um nome.");
      return;
    }

    loginError.classList.add("hidden");
    connectSocket();

    if (socket.connected) {
      socket.emit("join", { username: name });
    } else {
      socket.once("connect", () => socket.emit("join", { username: name }));
    }
  }

  btnLogout.addEventListener("click", () => {
    if (!socket) return;
    socket.emit("leave");
    clearAllStorage();
    location.reload();
  });

  function renderUserList(users) {
    lastUsers = users;
    const state = versionState[currentVersion];
    userListEl.innerHTML = "";

    users.forEach(u => {
      if (u.username === myUsername) return;

      const li = document.createElement("li");
      li.className = "user-item";
      if (state.openChat === u.username) li.classList.add("active");

      const hasCert = !!u.has_certificate;
      const certBadge = hasCert
        ? '<span class="cert-badge cert-ok">cert</span>'
        : '<span class="cert-badge cert-missing">sem cert</span>';

      li.innerHTML = `<span class="user-name">${escHtml(u.username)}</span>${certBadge}`;

      if (currentVersion === 3 && !hasCert) {
        li.classList.add("user-item-disabled");
      }

      li.addEventListener("click", () => startConversation(u));
      userListEl.appendChild(li);
    });
  }

  function startConversation(userObj) {
    const peer = userObj.username;

    if (currentVersion === 1) {
      openChatWith(peer, 1);
      return;
    }

    if (currentVersion === 2) {
      showPSKModal(peer);
      return;
    }

    if (!isV3Configured()) {
      showV3SetupModal();
      return;
    }

    if (!userObj.has_certificate) {
      appendSystemMessage(3, versionState[3].openChat, `Não é possível iniciar V3 com ${peer}: usuário sem certificado.`);
      return;
    }

    openChatWith(peer, 3);
    
    // Se já existe uma chave de sessão estabelecida, não inicia novo handshake
    if (!v3SessionKeys[peer]) {
      startV3Handshake(peer);
    }
  }

  function showPSKModal(peer) {
    $("psk-target").textContent = peer;
    $("psk-input").value = "";
    show($("modal-psk"));

    $("btn-psk-ok").onclick = () => {
      const psk = $("psk-input").value;
      if (!psk) return;
      pskKeys[peer] = CryptoChat.deriveKeyFromPSK(psk);
      hide($("modal-psk"));
      openChatWith(peer, 2);
    };

    $("btn-psk-cancel").onclick = () => hide($("modal-psk"));
    $("psk-input").onkeydown = e => {
      if (e.key === "Enter") $("btn-psk-ok").click();
    };
  }

  $("btn-v3keys-ok").addEventListener("click", async () => {
    const ok = await configureV3FromFiles();
    if (!ok) return;
    hide($("modal-v3keys"));
    await switchVersion(3);
  });

  $("btn-v3keys-cancel").addEventListener("click", () => {
    hide($("modal-v3keys"));
    setVersionButtons(lastVersionBeforeModal);
  });

  async function startV3Handshake(peer) {
    if (!myPrivKeys || !myCert || !caPubKey) return;

    try {
      const sessionKey = await Handshake.initiate(socket, peer, myPrivKeys, myCert, caPubKey);
      setV3SessionKey(peer, sessionKey);
      appendSystemMessage(3, peer, "✅ Canal seguro V3 estabelecido!");
    } catch (e) {
      appendSystemMessage(3, peer, `Handshake falhou: ${e.message}`);
    }
  }

  function renderCurrentChatPane() {
    const state = versionState[currentVersion];
    if (!state.openChat) {
      chatArea.innerHTML = `
        <div class="chat-placeholder">
          <p>Versão V${currentVersion}: selecione um usuário para conversar.</p>
        </div>`;
      return;
    }

    openChatWith(state.openChat, currentVersion, true);
  }

  function openChatWith(peer, version, fromRender = false) {
    const state = versionState[version];
    state.openChat = peer;
    loadHistory(version, peer);

    if (version !== currentVersion && !fromRender) {
      switchVersion(version);
    }

    if (version !== currentVersion) return;

    chatArea.innerHTML = `
      <div class="chat-header">
        <strong>${escHtml(peer)}</strong>
        <span class="chat-version-badge">V${version}</span>
        <div id="handshake-status-bar" class="hs-status hidden"></div>
      </div>
      <div class="chat-messages" id="chat-messages"></div>
      <form class="chat-input-row" id="chat-form">
        <input type="text" id="chat-input" placeholder="Digite uma mensagem..." autocomplete="off" />
        <button type="submit">Enviar</button>
      </form>`;

    const msgs = $("chat-messages");
    (state.history[peer] || []).forEach(m => appendMsg(msgs, m));
    msgs.scrollTop = msgs.scrollHeight;

    $("chat-form").addEventListener("submit", e => {
      e.preventDefault();
      sendMessage(peer, version);
    });

    renderUserList(lastUsers);
  }

  function appendMsg(container, msg) {
    const div = document.createElement("div");
    div.className = `msg ${msg.from === myUsername ? "msg-out" : "msg-in"}`;

    let rawHint = "";
    if (msg.raw) {
      rawHint = `<span class="msg-raw" title="Payload cifrado">[cifrado: ${escHtml(msg.raw.slice(0, 30))}...]</span>`;
    }

    div.innerHTML = `<span class="msg-sender">${escHtml(msg.from)}</span>`
      + `<span class="msg-text">${escHtml(msg.text)}</span>`
      + rawHint
      + `<span class="msg-ts">${msg.ts}</span>`;

    container.appendChild(div);
    container.scrollTop = container.scrollHeight;
  }

  function appendSystemMessage(version, peer, text) {
    if (version !== currentVersion) return;
    const state = versionState[version];
    if (!peer || state.openChat !== peer) return;

    const msgs = $("chat-messages");
    if (!msgs) return;

    const div = document.createElement("div");
    div.className = "msg msg-system";
    div.textContent = text;
    msgs.appendChild(div);
    msgs.scrollTop = msgs.scrollHeight;
  }

  async function sendMessage(peer, version) {
    const input = $("chat-input");
    if (!input) return;

    const text = input.value.trim();
    if (!text) return;
    input.value = "";

    let conteudo;
    let rawPayload = null;

    if (version === 1) {
      conteudo = { text };
    } else if (version === 2) {
      const key = pskKeys[peer];
      if (!key) {
        appendSystemMessage(2, peer, "PSK não definida para este usuário.");
        return;
      }
      const enc = CryptoChat.encryptAES(key, text);
      rawPayload = enc.ciphertext;
      conteudo = { iv: enc.iv, ciphertext: enc.ciphertext };
    } else {
      const key = v3SessionKeys[peer];
      if (!key) {
        appendSystemMessage(3, peer, "Canal V3 ainda não estabelecido. Aguarde o handshake.");
        return;
      }
      const enc = CryptoChat.encryptAES(key, text);
      rawPayload = enc.ciphertext;
      conteudo = { iv: enc.iv, ciphertext: enc.ciphertext };
    }

    const packet = {
      origem: myUsername,
      destino: peer,
      versao: version,
      tipo_mensagem: "chat",
      conteudo,
    };

    socket.emit("relay_message", packet);

    const state = versionState[version];
    const entry = { from: myUsername, text, ts: ts(), version, raw: rawPayload };
    if (!state.history[peer]) state.history[peer] = [];
    state.history[peer].push(entry);
    saveHistory(version, peer);

    if (version === currentVersion) {
      const msgs = $("chat-messages");
      if (msgs) appendMsg(msgs, entry);
    }
  }

  async function handleIncomingMessage(packet) {
    const { origem, versao, tipo_mensagem, conteudo } = packet;

    if (versao === 3 && tipo_mensagem !== "chat") {
      if ((!myPrivKeys || !myCert) && localStorage.getItem(V3_CONFIGURED_KEY) === "true") {
        await restoreV3FromStorage();
      }

      if (myPrivKeys && myCert && caPubKey) {
        await Handshake.handlePacket(socket, packet, myPrivKeys, myCert, caPubKey);
      } else if (tipo_mensagem === "auth_request") {
        addLog("received", {
          ...packet,
          tipo_mensagem: "auth_request_ignored",
          conteudo: { reason: "destinatario_sem_setup_v3" },
        });
        return;
      }
      addLog("received", packet);
      return;
    }

    let text = "";
    let rawPayload = null;

    if (versao === 1) {
      text = conteudo.text || String(conteudo);
    } else if (versao === 2) {
      const key = pskKeys[origem];
      rawPayload = conteudo.ciphertext;
      if (!key) {
        text = "[mensagem cifrada — PSK não configurada para este usuário]";
      } else {
        try {
          text = CryptoChat.decryptAES(key, conteudo.iv, conteudo.ciphertext);
        } catch (_) {
          text = "[erro ao decifrar — PSK incorreta?]";
        }
      }
    } else {
      const key = v3SessionKeys[origem];
      rawPayload = conteudo.ciphertext;
      if (!key) {
        text = "[mensagem cifrada — canal seguro não estabelecido]";
      } else {
        try {
          text = CryptoChat.decryptAES(key, conteudo.iv, conteudo.ciphertext);
        } catch (_) {
          text = "[erro ao decifrar mensagem V3]";
        }
      }
    }

    const state = versionState[versao];
    if (!state.history[origem]) state.history[origem] = [];
    const entry = { from: origem, text, ts: ts(), version: versao, raw: rawPayload };
    state.history[origem].push(entry);
    saveHistory(versao, origem);

    if (currentVersion === versao && state.openChat === origem) {
      const msgs = $("chat-messages");
      if (msgs) appendMsg(msgs, entry);
    } else {
      showNotification(origem, text, versao);
    }

    addLog("received", packet);
  }

  document.addEventListener("handshake_status", e => {
    const { peer, message, type } = e.detail;
    if (currentVersion !== 3) return;
    const state = versionState[3];
    if (state.openChat !== peer) return;

    const bar = $("handshake-status-bar");
    if (!bar) return;

    bar.textContent = message;
    bar.className = `hs-status hs-${type}`;
    bar.classList.remove("hidden");
  });

  document.addEventListener("handshake_complete", e => {
    const { peer, sessionKey } = e.detail;
    setV3SessionKey(peer, sessionKey);
    appendSystemMessage(3, peer, "✅ Canal seguro V3 estabelecido!");
  });

  btnTools.addEventListener("click", () => {
    window.open("/tools", "_blank", "noopener");
  });

  // Carrega chaves de sessão V3 na inicialização
  loadV3SessionKeys();

  const savedToken = sessionStorage.getItem("token");
  const savedUser = sessionStorage.getItem("username");
  if (savedToken && savedUser) {
    connectSocket();
  }

  setVersionButtons(1);
  renderCurrentChatPane();
})();
