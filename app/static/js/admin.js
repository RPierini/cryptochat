/**
 * admin.js — Painel de administração / MitM (RF10–RF12, RNF8, RNF11)
 */

(() => {
  "use strict";

  let socket = null;
  let isAdmin = false;
  let retainedList = []; // {packet, index}
  let allLogs = [];
  let logFilter = "";

  const $ = id => document.getElementById(id);

  // --------------------------------------------------------------------------
  // Login
  // --------------------------------------------------------------------------
  $("btn-admin-login").addEventListener("click", doAdminLogin);
  $("admin-password").addEventListener("keydown", e => { if (e.key === "Enter") doAdminLogin(); });

  function doAdminLogin() {
    const pw = $("admin-password").value;
    if (!pw) return;
    connectSocket(pw);
  }

  function connectSocket(password) {
    socket = io({ transports: ["websocket"] });
    socket.on("connect", () => {
      socket.emit("admin_login", { password });
    });

    socket.on("admin_login_ok", data => {
      isAdmin = true;
      hide($("admin-login-screen"));
      show($("admin-main-screen"));
      renderUserList(data.users);
      allLogs = Array.isArray(data.log_history) ? data.log_history.slice() : [];
      renderAdminLogs();
    });

    socket.on("admin_login_error", data => {
      const el = $("admin-login-error");
      el.textContent = data.message;
      el.classList.remove("hidden");
    });

    socket.on("user_list", data => renderUserList(data.users));

    socket.on("admin_log", data => {
      allLogs.push(data);
      if (allLogs.length > 1000) {
        allLogs = allLogs.slice(allLogs.length - 1000);
      }
      renderAdminLogs();
    });

    socket.on("mitm_retained", data => {
      retainedList.push(data);
      renderRetained();
    });

    socket.on("intercept_status", data => {
      const disp = $("intercept-status-display");
      const active = data.active;
      disp.textContent = active
        ? `✅ Interceptando: ${data.userA} ↔ ${data.userB}`
        : `⬛ Interceptação desativada: ${data.userA} ↔ ${data.userB}`;
      disp.className = `status-msg ${active ? "status-ok" : ""}`;
      disp.classList.remove("hidden");
      $("btn-toggle-intercept").textContent = active ? "Desativar Interceptação" : "Ativar Interceptação";
    });
  }

  // --------------------------------------------------------------------------
  // Lista de usuários
  // --------------------------------------------------------------------------
  function renderUserList(users) {
    const ul = $("admin-user-list");
    ul.innerHTML = "";
    const selA = $("intercept-user-a");
    const selB = $("intercept-user-b");
    const prevA = selA.value, prevB = selB.value;
    selA.innerHTML = `<option value="">—Usuário A—</option>`;
    selB.innerHTML = `<option value="">—Usuário B—</option>`;

    users.forEach(u => {
      const li = document.createElement("li");
      li.className = "user-item";
      li.textContent = u.username;
      ul.appendChild(li);

      const optA = document.createElement("option");
      optA.value = optA.textContent = u.username;
      if (prevA === u.username) optA.selected = true;
      selA.appendChild(optA);

      const optB = document.createElement("option");
      optB.value = optB.textContent = u.username;
      if (prevB === u.username) optB.selected = true;
      selB.appendChild(optB);
    });
  }

  // --------------------------------------------------------------------------
  // Interceptação (RF12)
  // --------------------------------------------------------------------------
  $("btn-toggle-intercept").addEventListener("click", () => {
    if (!isAdmin) return;
    const userA = $("intercept-user-a").value;
    const userB = $("intercept-user-b").value;
    if (!userA || !userB || userA === userB) {
      alert("Selecione dois usuários diferentes.");
      return;
    }
    socket.emit("admin_intercept_toggle", { userA, userB });
  });

  // --------------------------------------------------------------------------
  // Mensagens Retidas
  // --------------------------------------------------------------------------
  function renderRetained() {
    const container = $("retained-messages");
    container.innerHTML = "";
    if (retainedList.length === 0) {
      container.innerHTML = "<em>Nenhuma mensagem retida.</em>";
      return;
    }
    retainedList.forEach((item, idx) => {
      const { packet, index: retainedIndex } = item;
      const v = packet.versao;
      const div = document.createElement("div");
      div.className = "retained-msg";

      const contentStr = typeof packet.conteudo === "object"
        ? JSON.stringify(packet.conteudo)
        : String(packet.conteudo);

      div.innerHTML = `
        <div class="retained-header">
          <strong>V${v}</strong> — ${escHtml(packet.origem)} → ${escHtml(packet.destino)}
        </div>
        <div class="retained-content">
          <label>Conteúdo original:</label>
          <code>${escHtml(contentStr)}</code>
        </div>
        ${v === 2 ? `
        <div class="retained-psk">
          <label>PSK vazada:</label>
          <input type="password" class="psk-field" placeholder="Senha PSK..." />
          <button class="btn-decrypt-msg" data-index="${retainedIndex}">Decifrar</button>
          <div class="decrypted-preview hidden"></div>
          <label>Mensagem forjada (texto claro):</label>
          <input type="text" class="forge-plain" placeholder="Digite a mensagem que deseja injetar" />
          <button class="btn-v2-forge" data-index="${retainedIndex}">Re-cifrar e Injetar</button>
        </div>` : ""}
        ${v === 3 ? `
        <div class="v3-note">
          🔒 V3: Pacote do handshake. A ausência da chave privada do destinatário
          impede o comprometimento da chave de sessão.
        </div>` : ""}
        <div class="retained-actions">
          ${v !== 3 ? `
          <label>Editar conteúdo (${v === 2 ? "JSON cifrado" : "JSON"}):</label>
          <textarea class="inject-textarea">${escHtml(contentStr)}</textarea>
          <button class="btn-inject" data-index="${retainedIndex}">💉 Injetar Modificada</button>` : ""}
          <button class="btn-release" data-index="${retainedIndex}">▶ Liberar Original</button>
        </div>`;

      container.appendChild(div);
    });

    // Bind eventos
    container.querySelectorAll(".btn-inject").forEach(btn => {
      btn.addEventListener("click", () => {
        const retainedIndex = parseInt(btn.dataset.index);
        const textarea = btn.closest(".retained-actions").querySelector(".inject-textarea");
        let conteudo;
        try { conteudo = JSON.parse(textarea.value); } catch (_) { conteudo = textarea.value; }
        socket.emit("admin_inject", { index: retainedIndex, conteudo });
        removeRetained(retainedIndex);
      });
    });

    container.querySelectorAll(".btn-release").forEach(btn => {
      btn.addEventListener("click", () => {
        const retainedIndex = parseInt(btn.dataset.index);
        socket.emit("admin_release", { index: retainedIndex });
        removeRetained(retainedIndex);
      });
    });

    container.querySelectorAll(".btn-decrypt-msg").forEach(btn => {
      btn.addEventListener("click", () => {
        const retainedIndex = parseInt(btn.dataset.index);
        const pskInput = btn.closest(".retained-psk").querySelector(".psk-field");
        const preview  = btn.closest(".retained-psk").querySelector(".decrypted-preview");
        const psk = pskInput.value;
        if (!psk) return;
        const item = retainedList.find(it => it.index === retainedIndex);
        if (!item) return;
        const { packet } = item;
        try {
          const key = CryptoJS.SHA256(psk);
          const iv  = packet.conteudo.iv;
          const ct  = packet.conteudo.ciphertext;
          const plain = CryptoJS.AES.decrypt(ct, key, {
            iv: CryptoJS.enc.Base64.parse(iv),
            mode: CryptoJS.mode.CBC,
            padding: CryptoJS.pad.Pkcs7,
          }).toString(CryptoJS.enc.Utf8);
          preview.textContent = plain ? `Decifrado: "${plain}"` : "❌ PSK incorreta ou dado inválido.";
        } catch (_) {
          preview.textContent = "❌ Erro ao decifrar.";
        }
        preview.classList.remove("hidden");
      });
    });

    container.querySelectorAll(".btn-v2-forge").forEach(btn => {
      btn.addEventListener("click", () => {
        const retainedIndex = parseInt(btn.dataset.index);
        const block = btn.closest(".retained-psk");
        const psk = block.querySelector(".psk-field").value;
        const plain = block.querySelector(".forge-plain").value;
        const preview = block.querySelector(".decrypted-preview");

        if (!psk || !plain) {
          preview.textContent = "Informe PSK e mensagem forjada.";
          preview.classList.remove("hidden");
          return;
        }

        const item = retainedList.find(it => it.index === retainedIndex);
        if (!item) return;

        try {
          const key = CryptoJS.SHA256(psk);
          const iv = CryptoJS.lib.WordArray.random(16);
          const encrypted = CryptoJS.AES.encrypt(plain, key, {
            iv,
            mode: CryptoJS.mode.CBC,
            padding: CryptoJS.pad.Pkcs7,
          });

          const forgedPayload = {
            iv: iv.toString(CryptoJS.enc.Base64),
            ciphertext: encrypted.toString(),
          };

          socket.emit("admin_inject", { index: retainedIndex, conteudo: forgedPayload });
          removeRetained(retainedIndex);
        } catch (_) {
          preview.textContent = "Erro ao cifrar mensagem forjada.";
          preview.classList.remove("hidden");
        }
      });
    });
  }

  function removeRetained(retainedIndex) {
    retainedList = retainedList.filter(item => item.index !== retainedIndex);
    renderRetained();
  }

  // --------------------------------------------------------------------------
  // Log global (RF11)
  // --------------------------------------------------------------------------
  function renderAdminLogs() {
    const logArea = $("admin-log-entries");
    logArea.innerHTML = "";

    const filtered = allLogs.filter(data => {
      const packet = data.packet || {};
      const content = typeof packet.conteudo === "object"
        ? JSON.stringify(packet.conteudo)
        : String(packet.conteudo || "");
      const status = data.status || "delivered";
      const line = `${packet.origem || ""} ${packet.destino || ""} ${packet.versao || ""} ${packet.tipo_mensagem || ""} ${status} ${content}`.toLowerCase();
      return !logFilter || line.includes(logFilter.toLowerCase());
    });

    filtered.slice().reverse().forEach(data => {
      const packet = data.packet || {};
      const content = typeof packet.conteudo === "object"
        ? JSON.stringify(packet.conteudo)
        : String(packet.conteudo || "");
      const status = data.status || "delivered";

      const div = document.createElement("div");
      div.className = "admin-log-entry"
        + (status === "injected" ? " log-injected" : "")
        + (status === "released" ? " log-released" : "");

      const statusLabel = status.toUpperCase();
      div.innerHTML = `<span class="log-time">[${new Date().toLocaleTimeString("pt-BR")}]</span> `
        + `<strong>${escHtml(statusLabel)}</strong> `
        + escHtml(`${packet.origem || "?"} → ${packet.destino || "?"} | V${packet.versao || "?"} [${packet.tipo_mensagem || "?"}] | ${content}`);
      logArea.appendChild(div);
    });
  }

  $("log-filter-input").addEventListener("input", e => {
    logFilter = e.target.value;
    renderAdminLogs();
  });

  $("btn-clear-admin-logs").addEventListener("click", () => {
    allLogs = [];
    renderAdminLogs();
  });

  // --------------------------------------------------------------------------
  // Utilitários
  // --------------------------------------------------------------------------
  function show(el) { el.classList.remove("hidden"); el.classList.add("active"); }
  function hide(el) { el.classList.add("hidden"); el.classList.remove("active"); }

  function escHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

})();
