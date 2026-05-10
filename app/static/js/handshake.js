/**
 * handshake.js — Protocolo de handshake V3 (PKI + Autenticação)
 * Implementa RNF5: auth_request → auth_reply → challenge_reply
 */

const Handshake = (() => {

  // Estado dos handshakes em andamento: destino → {resolve, reject, sessionKey, myPrivKeys, myCert}
  const _pending = {};

  /**
   * Inicia handshake como remetente.
   * @param {object} socket  — instância SocketIO
   * @param {string} destino — username do destinatário
   * @param {object} myPrivKeys — {rsa, ecdsa} importados
   * @param {object} myCert — certificado JSON do remetente
   * @param {CryptoKey} caPubKey — chave pública ECDSA da CA
   * @returns {Promise<CryptoJS.lib.WordArray>} chave simétrica AES-256
   */
  function initiate(socket, destino, myPrivKeys, myCert, caPubKey) {
    return new Promise((resolve, reject) => {
      _pending[destino] = { resolve, reject, myPrivKeys, myCert, caPubKey, role: "initiator" };

      socket.emit("relay_message", {
        origem: myCert.username,
        destino,
        versao: 3,
        tipo_mensagem: "auth_request",
        conteudo: { certificate: myCert },
      });

      _updateHandshakeStatus(destino, "Autenticando — aguardando resposta do destinatário...", "progresso");

      // Timeout de 30 s
      setTimeout(() => {
        if (_pending[destino]) {
          _pending[destino].reject(new Error("Timeout no handshake."));
          delete _pending[destino];
          _updateHandshakeStatus(destino, "Handshake expirou.", "erro");
        }
      }, 30000);
    });
  }

  /**
   * Processa pacotes de handshake recebidos (chame no handler "message" do socket).
   * @param {object} socket
   * @param {object} packet — {origem, destino, versao, tipo_mensagem, conteudo}
   * @param {object} myPrivKeys — chaves privadas do usuário local
   * @param {object} myCert — certificado do usuário local
   * @param {CryptoKey} caPubKey
   * @returns {Promise<void>}
   */
  async function handlePacket(socket, packet, myPrivKeys, myCert, caPubKey) {
    const { origem, tipo_mensagem, conteudo } = packet;

    if (tipo_mensagem === "auth_request") {
      await _handleAuthRequest(socket, origem, conteudo, myPrivKeys, myCert, caPubKey);
    } else if (tipo_mensagem === "auth_reply") {
      await _handleAuthReply(socket, origem, conteudo, caPubKey);
    } else if (tipo_mensagem === "challenge_reply") {
      await _handleChallengeReply(origem, conteudo);
    } else if (tipo_mensagem === "auth_error") {
      _handleAuthError(origem, conteudo);
    }
  }

  // ---- Destinatário recebe auth_request ----
  async function _handleAuthRequest(socket, origem, conteudo, myPrivKeys, myCert, caPubKey) {
    try {
      _updateHandshakeStatus(origem, "Handshake V3 — validando certificado do iniciador...", "progresso");

      const remoteCert = conteudo.certificate;
      const valid = await CryptoChat.validateCert(remoteCert, caPubKey);
      if (!valid) {
        socket.emit("relay_message", {
          origem: myCert.username,
          destino: origem,
          versao: 3,
          tipo_mensagem: "auth_error",
          conteudo: { reason: "certificado_invalido" },
        });
        _updateHandshakeStatus(origem, "❌ Certificado inválido! Conexão recusada.", "erro");
        return;
      }

      _updateHandshakeStatus(origem, "✅ Certificado válido. Gerando desafio...", "progresso");

    // Gera string aleatória de 256 bits (chave de sessão candidata)
      const sessionBytes = CryptoChat.randomBytes32();
      // Armazena para comparar na challenge_reply
      _pending[origem] = { sessionBytes, myCert, myPrivKeys, role: "responder" };

    // Cifra a string com a chave RSA pública do iniciador
      const remoteRSAPub = await CryptoChat.importRSAPublicKey(remoteCert.public_key_rsa);
      const challengeEncrypted = await CryptoChat.encryptRSA(remoteRSAPub, sessionBytes);

      socket.emit("relay_message", {
        origem: myCert.username,
        destino: origem,
        versao: 3,
        tipo_mensagem: "auth_reply",
        conteudo: {
          certificate: myCert,
          challenge: challengeEncrypted, // cifrado com RSA pub do iniciador
        },
      });

      _updateHandshakeStatus(origem, "Desafio enviado. Aguardando resposta...", "progresso");
    } catch (e) {
      socket.emit("relay_message", {
        origem: myCert.username,
        destino: origem,
        versao: 3,
        tipo_mensagem: "auth_error",
        conteudo: { reason: "falha_ao_processar_auth_request", detail: String(e && e.message ? e.message : e) },
      });
      _updateHandshakeStatus(origem, "❌ Falha interna ao responder auth_request.", "erro");
    }
  }

  function _handleAuthError(origem, conteudo) {
    const state = _pending[origem];
    const reason = conteudo && conteudo.reason ? conteudo.reason : "erro_desconhecido";
    if (state && state.role === "initiator" && state.reject) {
      state.reject(new Error(`Auth error do destinatário: ${reason}`));
      delete _pending[origem];
    }
    _updateHandshakeStatus(origem, `❌ Destinatário recusou autenticação (${reason}).`, "erro");
  }

  // ---- Iniciador recebe auth_reply ----
  async function _handleAuthReply(socket, origem, conteudo, caPubKey) {
    const state = _pending[origem];
    if (!state || state.role !== "initiator") return;

    _updateHandshakeStatus(origem, "Resposta recebida — validando certificado do destinatário...", "progresso");

    const remoteCert = conteudo.certificate;
    const valid = await CryptoChat.validateCert(remoteCert, caPubKey);
    if (!valid) {
      state.reject(new Error("Certificado do destinatário inválido."));
      delete _pending[origem];
      _updateHandshakeStatus(origem, "❌ Certificado do destinatário inválido! Conexão encerrada.", "erro");
      return;
    }

    _updateHandshakeStatus(origem, "✅ Certificado válido. Decifrando desafio...", "progresso");

    // Decifra o desafio com minha chave privada RSA
    let sessionBytes;
    try {
      const decrypted = await CryptoChat.decryptRSA(state.myPrivKeys.rsa.privateKey, conteudo.challenge);
      sessionBytes = new Uint8Array(decrypted);
    } catch (e) {
      state.reject(new Error("Falha ao decifrar desafio RSA."));
      delete _pending[origem];
      _updateHandshakeStatus(origem, "❌ Falha ao decifrar desafio. Handshake encerrado.", "erro");
      return;
    }

    _updateHandshakeStatus(origem, "Desafio decifrado. Re-cifrando para o destinatário...", "progresso");

    // Re-cifra a mesma string com a chave pública RSA do destinatário
    const remoteRSAPub = await CryptoChat.importRSAPublicKey(remoteCert.public_key_rsa);
    const challengeForDest = await CryptoChat.encryptRSA(remoteRSAPub, sessionBytes);

    socket.emit("relay_message", {
      origem: state.myCert.username,
      destino: origem,
      versao: 3,
      tipo_mensagem: "challenge_reply",
      conteudo: { challenge: challengeForDest },
    });

    // A chave simétrica é derivada dos 32 bytes via SHA-256 (CryptoJS)
    const hexKey = Array.from(sessionBytes).map(b => b.toString(16).padStart(2, "0")).join("");
    const sessionKey = CryptoJS.enc.Hex.parse(hexKey);

    state.sessionKey = sessionKey;
    state.remoteCert = remoteCert;
    _updateHandshakeStatus(origem, "✅ Canal seguro estabelecido!", "ok");
    
    // Resolve a Promise do iniciador com a chave estabelecida
    if (state.resolve) {
      state.resolve(sessionKey);
      delete _pending[origem];
    }
  }

  // ---- Destinatário recebe challenge_reply ----
  async function _handleChallengeReply(origem, conteudo) {
    const state = _pending[origem];
    if (!state || state.role !== "responder") return;

    _updateHandshakeStatus(origem, "Validando resposta ao desafio...", "progresso");

    let receivedBytes;
    try {
      const decrypted = await CryptoChat.decryptRSA(state.myPrivKeys.rsa.privateKey, conteudo.challenge);
      receivedBytes = new Uint8Array(decrypted);
    } catch (e) {
      _updateHandshakeStatus(origem, "❌ Falha ao decifrar challenge_reply. Handshake encerrado.", "erro");
      delete _pending[origem];
      return;
    }

    // Verifica que os bytes correspondem ao desafio original
    const original = state.sessionBytes;
    if (original.length !== receivedBytes.length ||
        !original.every((b, i) => b === receivedBytes[i])) {
      _updateHandshakeStatus(origem, "❌ Resposta ao desafio incorreta! Possível ataque detectado.", "erro");
      delete _pending[origem];
      return;
    }

    // Deriva chave simétrica
    const hexKey = Array.from(original).map(b => b.toString(16).padStart(2, "0")).join("");
    const sessionKey = CryptoJS.enc.Hex.parse(hexKey);

    _updateHandshakeStatus(origem, "✅ Autenticação concluída! Canal seguro estabelecido.", "ok");

    // Resolve via evento (o app.js irá ouvir)
    document.dispatchEvent(new CustomEvent("handshake_complete", {
      detail: { peer: origem, sessionKey },
    }));

    delete _pending[origem];
  }

  // --------------------------------------------------------------------------
  // Atualiza indicador visual no chat (RF13)
  // --------------------------------------------------------------------------
  function _updateHandshakeStatus(peer, message, type) {
    document.dispatchEvent(new CustomEvent("handshake_status", {
      detail: { peer, message, type },
    }));
  }

  return { initiate, handlePacket };
})();
