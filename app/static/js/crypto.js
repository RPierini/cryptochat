/**
 * crypto.js — Funções criptográficas do cliente
 * Usa Web Crypto API (RSA, ECDSA) + CryptoJS (AES, SHA-256)
 * RNF3, RNF6
 */

const CryptoChat = (() => {

  // --------------------------------------------------------------------------
  // Utilitários Base64 ↔ ArrayBuffer
  // --------------------------------------------------------------------------
  function ab2b64(buf) {
    return btoa(String.fromCharCode(...new Uint8Array(buf)));
  }

  function b642ab(b64) {
    const bin = atob(b64);
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
  }

  function _readAsn1Len(bytes, offsetObj) {
    let len = bytes[offsetObj.offset++];
    if ((len & 0x80) === 0) return len;
    const count = len & 0x7f;
    len = 0;
    for (let i = 0; i < count; i++) {
      len = (len << 8) | bytes[offsetObj.offset++];
    }
    return len;
  }

  function normalizeEcdsaSignatureToRawB64(sigB64) {
    const sig = new Uint8Array(b642ab(sigB64));
    if (sig.length === 64) return sigB64;

    try {
      const off = { offset: 0 };
      if (sig[off.offset++] !== 0x30) return sigB64;
      _readAsn1Len(sig, off);

      if (sig[off.offset++] !== 0x02) return sigB64;
      const rLen = _readAsn1Len(sig, off);
      const r = sig.slice(off.offset, off.offset + rLen);
      off.offset += rLen;

      if (sig[off.offset++] !== 0x02) return sigB64;
      const sLen = _readAsn1Len(sig, off);
      const s = sig.slice(off.offset, off.offset + sLen);

      const rNorm = r.length > 32 ? r.slice(r.length - 32) : r;
      const sNorm = s.length > 32 ? s.slice(s.length - 32) : s;

      const raw = new Uint8Array(64);
      raw.set(rNorm, 32 - rNorm.length);
      raw.set(sNorm, 64 - sNorm.length);
      return ab2b64(raw.buffer);
    } catch (_) {
      return sigB64;
    }
  }

  // --------------------------------------------------------------------------
  // AES-CBC-256 com CryptoJS (RNF6)
  // --------------------------------------------------------------------------

  /**
   * Deriva uma chave AES-256 a partir de uma PSK usando SHA-256.
   * @param {string} psk
   * @returns {CryptoJS.lib.WordArray} chave de 256 bits
   */
  function deriveKeyFromPSK(psk) {
    return CryptoJS.SHA256(psk);
  }

  /**
   * Cifra plaintext com AES-CBC-256. Gera IV aleatório por mensagem.
   * @param {CryptoJS.lib.WordArray} key
   * @param {string} plaintext
   * @returns {{iv: string, ciphertext: string}} Base64
   */
  function encryptAES(key, plaintext) {
    const iv = CryptoJS.lib.WordArray.random(16);
    const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
      iv,
      mode: CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7,
    });
    return {
      iv: iv.toString(CryptoJS.enc.Base64),
      ciphertext: encrypted.toString(), // Base64
    };
  }

  /**
   * Decifra ciphertext AES-CBC-256.
   * @param {CryptoJS.lib.WordArray} key
   * @param {string} ivB64
   * @param {string} ciphertextB64
   * @returns {string} plaintext
   */
  function decryptAES(key, ivB64, ciphertextB64) {
    const iv = CryptoJS.enc.Base64.parse(ivB64);
    const decrypted = CryptoJS.AES.decrypt(ciphertextB64, key, {
      iv,
      mode: CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7,
    });
    return decrypted.toString(CryptoJS.enc.Utf8);
  }

  // --------------------------------------------------------------------------
  // RSA-OAEP 2048 + ECDSA P-256 (RNF3)
  // --------------------------------------------------------------------------

  /**
   * Gera um par de chaves RSA-OAEP 2048 e outro ECDSA P-256.
   * @returns {Promise<{rsa: {publicKey, privateKey}, ecdsa: {publicKey, privateKey}}>}
   */
  async function generateKeyPair() {
    const [rsa, ecdsa] = await Promise.all([
      crypto.subtle.generateKey(
        { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
        true,
        ["encrypt", "decrypt"]
      ),
      crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"]
      ),
    ]);
    return { rsa, ecdsa };
  }

  /**
   * Exporta o par de chaves em dois objetos JSON (público e privado).
   * Usa formato JWK (RNF3).
   * @param {{rsa, ecdsa}} keyPair
   * @returns {Promise<{pub: object, priv: object}>}
   */
  async function exportKeyPair(keyPair) {
    const [rsaPub, rsaPriv, ecdsaPub, ecdsaPriv] = await Promise.all([
      crypto.subtle.exportKey("jwk", keyPair.rsa.publicKey),
      crypto.subtle.exportKey("jwk", keyPair.rsa.privateKey),
      crypto.subtle.exportKey("jwk", keyPair.ecdsa.publicKey),
      crypto.subtle.exportKey("jwk", keyPair.ecdsa.privateKey),
    ]);
    return {
      pub: {
        type: "public_keys",
        public_key_rsa: btoa(JSON.stringify(rsaPub)),
        public_key_ecdsa: btoa(JSON.stringify(ecdsaPub)),
      },
      priv: {
        type: "private_keys",
        private_key_rsa: btoa(JSON.stringify(rsaPriv)),
        private_key_ecdsa: btoa(JSON.stringify(ecdsaPriv)),
        public_key_rsa: btoa(JSON.stringify(rsaPub)),
        public_key_ecdsa: btoa(JSON.stringify(ecdsaPub)),
      },
    };
  }

  /**
   * Importa chaves privadas a partir do JSON (chaves_privadas.json).
   * @param {object} privObj
   * @returns {Promise<{rsa: {privateKey, publicKey}, ecdsa: {privateKey, publicKey}}>}
   */
  async function importPrivateKeys(privObj) {
    const rsaPrivJwk = JSON.parse(atob(privObj.private_key_rsa));
    const rsaPubJwk  = JSON.parse(atob(privObj.public_key_rsa));
    const ecPrivJwk  = JSON.parse(atob(privObj.private_key_ecdsa));
    const ecPubJwk   = JSON.parse(atob(privObj.public_key_ecdsa));

    const [rsaPriv, rsaPub, ecPriv, ecPub] = await Promise.all([
      crypto.subtle.importKey("jwk", rsaPrivJwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"]),
      crypto.subtle.importKey("jwk", rsaPubJwk,  { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]),
      crypto.subtle.importKey("jwk", ecPrivJwk,  { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]),
      crypto.subtle.importKey("jwk", ecPubJwk,   { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]),
    ]);
    return {
      rsa: { privateKey: rsaPriv, publicKey: rsaPub },
      ecdsa: { privateKey: ecPriv, publicKey: ecPub },
    };
  }

  /**
   * Importa chave pública RSA de um certificado (campo public_key_rsa = base64(JWK)).
   * @param {string} b64jwk
   * @returns {Promise<CryptoKey>}
   */
  async function importRSAPublicKey(b64jwk) {
    const jwk = JSON.parse(atob(b64jwk));
    return crypto.subtle.importKey("jwk", jwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  }

  /**
   * Importa chave pública ECDSA de um certificado.
   * @param {string} b64jwk
   * @returns {Promise<CryptoKey>}
   */
  async function importECDSAPublicKey(b64jwk) {
    const jwk = JSON.parse(atob(b64jwk));
    return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  }

  /**
   * Importa chave pública ECDSA da CA — recebida como DER em Base64.
   * @param {string} derB64
   * @returns {Promise<CryptoKey>}
   */
  async function importCAPublicKey(derB64) {
    const der = b642ab(derB64);
    return crypto.subtle.importKey(
      "spki", der,
      { name: "ECDSA", namedCurve: "P-256" },
      false, ["verify"]
    );
  }

  // --------------------------------------------------------------------------
  // RSA-OAEP — cifrar / decifrar
  // --------------------------------------------------------------------------

  /**
   * @param {CryptoKey} publicKey RSA-OAEP
   * @param {ArrayBuffer|Uint8Array} data
   * @returns {Promise<string>} Base64
   */
  async function encryptRSA(publicKey, data) {
    const buf = data instanceof ArrayBuffer ? data : data.buffer;
    const encrypted = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, buf);
    return ab2b64(encrypted);
  }

  /**
   * @param {CryptoKey} privateKey RSA-OAEP
   * @param {string} ciphertextB64
   * @returns {Promise<ArrayBuffer>}
   */
  async function decryptRSA(privateKey, ciphertextB64) {
    const buf = b642ab(ciphertextB64);
    return crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, buf);
  }

  // --------------------------------------------------------------------------
  // ECDSA — assinar / verificar
  // --------------------------------------------------------------------------

  /**
   * @param {CryptoKey} privateKey ECDSA P-256
   * @param {string} message string a assinar
   * @returns {Promise<string>} assinatura em Base64
   */
  async function signECDSA(privateKey, message) {
    const enc = new TextEncoder().encode(message);
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, enc);
    return ab2b64(sig);
  }

  /**
   * @param {CryptoKey} publicKey ECDSA P-256
   * @param {string} sigB64
   * @param {string} message
   * @returns {Promise<boolean>}
   */
  async function verifyECDSA(publicKey, sigB64, message) {
    const enc = new TextEncoder().encode(message);
    const sig = b642ab(sigB64);
    return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, sig, enc);
  }

  // --------------------------------------------------------------------------
  // Validação de Certificado (RNF5)
  // --------------------------------------------------------------------------

  /**
   * Valida a assinatura do certificado usando a chave pública da CA.
   * A CA assina com ECDSA. A assinatura cobre o JSON canônico de
   * {username, public_key_rsa, public_key_ecdsa}.
   *
   * @param {object} cert — certificado JSON retornado pelo servidor
   * @param {CryptoKey} caPubKey — chave pública ECDSA da CA (importada)
   * @returns {Promise<boolean>}
   */
  async function validateCert(cert, caPubKey) {
    const payload = {
      username: cert.username,
      public_key_rsa: cert.public_key_rsa,
      public_key_ecdsa: cert.public_key_ecdsa,
    };
    const keys = Object.keys(payload).sort();

    const compactCanonical = JSON.stringify(payload, keys);
    const digestHex = CryptoJS.SHA256(compactCanonical).toString(CryptoJS.enc.Hex);

    if (cert.hash_sha256 && cert.hash_sha256 !== digestHex) {
      return false;
    }

    const normalizedSig = normalizeEcdsaSignatureToRawB64(cert.ca_signature);

    // Formato alinhado ao RNF4 atual: assinatura sobre o hash hex do payload.
    if (await verifyECDSA(caPubKey, normalizedSig, digestHex)) {
      return true;
    }

    // Compatibilidade com a implementação anterior: assinatura direta do payload canônico.
    if (await verifyECDSA(caPubKey, normalizedSig, compactCanonical)) {
      return true;
    }

    // Compatibilidade retroativa: certificados emitidos quando o servidor
    // assinava com json.dumps default (com espaços após "," e ":").
    const withSpacesCanonical = "{" + keys
      .map((k) => `\"${k}\": ${JSON.stringify(payload[k])}`)
      .join(", ") + "}";

    return verifyECDSA(caPubKey, normalizedSig, withSpacesCanonical);
  }

  // --------------------------------------------------------------------------
  // Utilitário: gera 32 bytes aleatórios (chave de sessão V3)
  // --------------------------------------------------------------------------
  function randomBytes32() {
    return crypto.getRandomValues(new Uint8Array(32));
  }

  // --------------------------------------------------------------------------
  // Download de arquivo JSON no navegador
  // --------------------------------------------------------------------------
  function downloadJSON(obj, filename) {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  // Exporta API pública
  return {
    deriveKeyFromPSK,
    encryptAES,
    decryptAES,
    generateKeyPair,
    exportKeyPair,
    importPrivateKeys,
    importRSAPublicKey,
    importECDSAPublicKey,
    importCAPublicKey,
    encryptRSA,
    decryptRSA,
    signECDSA,
    verifyECDSA,
    validateCert,
    randomBytes32,
    downloadJSON,
    ab2b64,
    b642ab,
  };
})();
