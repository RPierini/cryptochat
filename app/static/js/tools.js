(() => {
  "use strict";

  const $ = id => document.getElementById(id);
  const LOG_KEY = "cryptochat_network_logs";
  const EVENT_KEY = "cryptochat_tools_event";

  let pendingKeyFiles = null;
  let downloadedPub = false;
  let downloadedPriv = false;

  const toolsChannel = "BroadcastChannel" in window
    ? new BroadcastChannel("cryptochat-tools")
    : null;

  function escHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/\"/g, "&quot;");
  }

  function updateUsernameBadge() {
    const user = localStorage.getItem("cryptochat_active_username");
    $("tools-username").textContent = user || "Sem sessão ativa";
  }

  function loadCACert() {
    const certRaw = localStorage.getItem("cryptochat_ca_cert");
    if (!certRaw) return;
    $("ca-cert-display").textContent = JSON.stringify(JSON.parse(certRaw), null, 2);
  }

  function readAllLogs() {
    try {
      return JSON.parse(localStorage.getItem(LOG_KEY) || "[]");
    } catch (_) {
      return [];
    }
  }

  function renderLogs() {
    const logs = readAllLogs();
    const container = $("tools-log-entries");
    container.innerHTML = "";
    if (logs.length === 0) {
      container.innerHTML = "<em>Nenhum log registrado ainda.</em>";
      return;
    }

    logs.slice().reverse().forEach(entry => {
      const div = document.createElement("div");
      div.className = `log-entry log-${entry.direction}`;
      const packet = entry.packet || {};
      const content = typeof packet.conteudo === "object"
        ? JSON.stringify(packet.conteudo)
        : String(packet.conteudo || "");
      div.innerHTML = `<span class="log-time">[${escHtml(entry.time || "--:--:--")}]</span> `
        + `<strong>V${escHtml(packet.versao || "?")} [${escHtml(packet.tipo_mensagem || "?")}]</strong> `
        + `${escHtml(packet.origem || "")} → ${escHtml(packet.destino || "")}: `
        + `<code>${escHtml(content)}</code>`;
      container.appendChild(div);
    });
  }

  function setStatus(el, msg, isError = false) {
    el.textContent = msg;
    el.classList.remove("hidden");
    el.style.color = isError ? "#e05252" : "";
  }

  function resetDownloadState() {
    downloadedPub = false;
    downloadedPriv = false;
    $("download-status").textContent = "Arquivos prontos para download.";
  }

  function updateDownloadStatus() {
    const parts = [];
    parts.push(downloadedPub ? "✅ Público" : "⬜ Público");
    parts.push(downloadedPriv ? "✅ Privado" : "⬜ Privado");
    const done = downloadedPub && downloadedPriv;
    $("download-status").textContent = done
      ? "Downloads concluídos. Você pode fechar o modal."
      : `Status: ${parts.join(" | ")}`;
  }

  // --------------------------------------------------------------------------
  // Geração de chaves com download separado
  // --------------------------------------------------------------------------
  $("btn-gen-keys").addEventListener("click", async () => {
    const status = $("gen-keys-status");
    setStatus(status, "Gerando par de chaves...");

    try {
      const kp = await CryptoChat.generateKeyPair();
      const exported = await CryptoChat.exportKeyPair(kp);
      pendingKeyFiles = exported;
      resetDownloadState();
      $("modal-download-keys").classList.remove("hidden");
      setStatus(status, "✅ Chaves geradas. Faça os downloads no modal.");
    } catch (e) {
      setStatus(status, "❌ Erro ao gerar chaves: " + e.message, true);
    }
  });

  $("btn-download-pub").addEventListener("click", () => {
    if (!pendingKeyFiles) return;
    CryptoChat.downloadJSON(pendingKeyFiles.pub, "chaves_publicas.json");
    downloadedPub = true;
    updateDownloadStatus();
  });

  $("btn-download-priv").addEventListener("click", () => {
    if (!pendingKeyFiles) return;
    CryptoChat.downloadJSON(pendingKeyFiles.priv, "chaves_privadas.json");
    downloadedPriv = true;
    updateDownloadStatus();
  });

  $("btn-download-close").addEventListener("click", () => {
    $("modal-download-keys").classList.add("hidden");
  });

  // --------------------------------------------------------------------------
  // Solicitação de certificado
  // --------------------------------------------------------------------------
  $("btn-request-cert").addEventListener("click", async () => {
    const status = $("cert-status");
    const file = $("cert-pubkey-file").files[0];
    const username = localStorage.getItem("cryptochat_active_username");

    if (!username) {
      setStatus(status, "❌ Não há sessão ativa no navegador. Abra/entre no chat principal primeiro.", true);
      return;
    }
    if (!file) {
      setStatus(status, "Selecione o arquivo chaves_publicas.json.", true);
      return;
    }

    try {
      const text = await file.text();
      const pubObj = JSON.parse(text);
      if (pubObj.type !== "public_keys") throw new Error("Arquivo inválido.");

      setStatus(status, "Enviando para a CA...");
      const resp = await fetch("/api/request_cert", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username,
          public_key_rsa: pubObj.public_key_rsa,
          public_key_ecdsa: pubObj.public_key_ecdsa,
        }),
      });
      if (!resp.ok) throw new Error(`Servidor retornou ${resp.status}`);

      const cert = await resp.json();
      localStorage.setItem("cryptochat_my_cert", JSON.stringify(cert));
      CryptoChat.downloadJSON(cert, "certificado.json");
      setStatus(status, "✅ Certificado emitido e salvo no navegador.");
    } catch (e) {
      setStatus(status, "❌ Erro: " + e.message, true);
    }
  });

  // --------------------------------------------------------------------------
  // Logs
  // --------------------------------------------------------------------------
  $("btn-clear-logs").addEventListener("click", () => {
    localStorage.setItem(LOG_KEY, "[]");
    renderLogs();
  });

  if (toolsChannel) {
    toolsChannel.onmessage = () => {
      updateUsernameBadge();
      loadCACert();
      renderLogs();
    };
  }

  window.addEventListener("storage", e => {
    if (e.key === LOG_KEY || e.key === EVENT_KEY || e.key === "cryptochat_ca_cert" || e.key === "cryptochat_active_username") {
      updateUsernameBadge();
      loadCACert();
      renderLogs();
    }
  });

  updateUsernameBadge();
  loadCACert();
  renderLogs();
})();
