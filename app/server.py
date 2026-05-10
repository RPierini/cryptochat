"""
CryptoChat — Backend Flask + SocketIO
Servidor relay com CA embutida para a oficina de criptografia.
"""

import os
import json
import random
import base64
import hashlib
import time

from flask import Flask, request, jsonify, render_template, abort
from flask_socketio import SocketIO, emit, join_room, leave_room, disconnect

from cryptography.hazmat.primitives.asymmetric.ec import (
    generate_private_key, SECP256R1, ECDSA,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature,
)
from cryptography.exceptions import InvalidSignature
from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# Configuração
# ---------------------------------------------------------------------------
ADMIN_PASSWORD = os.environ.get("ADMIN_MITM_PASSWORD", "")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.urandom(32).hex()
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="eventlet")

# ---------------------------------------------------------------------------
# Estado em memória
# ---------------------------------------------------------------------------
# sid → {username, token}
sessions: dict = {}
# token → {username}
token_index: dict = {}
# username → sid
username_to_sid: dict = {}
# username → bool (certificado emitido pela CA)
user_cert_status: dict = {}
# set de sids autenticados como admin
admin_sids: set = set()
# conversa interceptada: frozenset({userA, userB}) → True/False
intercepted: dict = {}
# mensagens retidas para MitM: lista de {msg_data, from_sid}
retained_messages: list = []
# histórico global de tráfego para admin
admin_log_history: list = []

# ---------------------------------------------------------------------------
# CA — persistida em disco para manter validade entre reinícios
# ---------------------------------------------------------------------------
CA_DIR = os.path.join(os.path.dirname(__file__), "ca")
CA_KEY_PATH = os.path.join(CA_DIR, "ca_private_key.pem")


def _load_or_create_ca_private_key():
    os.makedirs(CA_DIR, exist_ok=True)

    if os.path.exists(CA_KEY_PATH):
        with open(CA_KEY_PATH, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)

    private_key = generate_private_key(SECP256R1())
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(CA_KEY_PATH, "wb") as f:
        f.write(pem)
    return private_key


_ca_private_key = _load_or_create_ca_private_key()
_ca_public_key = _ca_private_key.public_key()

def _ca_public_key_b64() -> str:
    der = _ca_public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(der).decode()

CA_CERT = {
    "type": "ca_certificate",
    "subject": "CryptoChat-CA",
    "public_key_ecdsa": _ca_public_key_b64(),
}

def _sign_with_ca(data_bytes: bytes) -> str:
    # cryptography gera ECDSA em DER; o WebCrypto valida em formato raw (r||s).
    sig_der = _ca_private_key.sign(data_bytes, ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(sig_der)
    sig_raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return base64.b64encode(sig_raw).decode()


def _certificate_payload(username: str, rsa_pub_b64: str, ecdsa_pub_b64: str) -> dict:
    return {
        "username": username,
        "public_key_rsa": rsa_pub_b64,
        "public_key_ecdsa": ecdsa_pub_b64,
    }


def _certificate_canonical_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _certificate_hash_hex(payload: dict) -> str:
    return hashlib.sha256(_certificate_canonical_bytes(payload)).hexdigest()


def issue_certificate(username: str, rsa_pub_b64: str, ecdsa_pub_b64: str) -> dict:
    """Cria e assina um certificado JSON customizado (RNF3/RNF4)."""
    payload = _certificate_payload(username, rsa_pub_b64, ecdsa_pub_b64)
    digest = _certificate_hash_hex(payload)
    # RNF4: a CA assina o hash SHA-256 do payload do certificado.
    signature = _sign_with_ca(digest.encode())
    return {
        "type": "certificate",
        **payload,
        "hash_sha256": digest,
        "ca_signature": signature,
        "issuer": "CryptoChat-CA",
    }

# ---------------------------------------------------------------------------
# Rotas HTTP
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/admin_mitm")
def admin_mitm():
    return render_template("admin.html")


@app.route("/tools")
def tools_page():
    return render_template("tools.html")


@app.route("/api/ca_cert")
def api_ca_cert():
    return jsonify(CA_CERT)


@app.route("/api/request_cert", methods=["POST"])
def api_request_cert():
    """Recebe chaves_publicas.json e devolve certificado assinado pela CA."""
    data = request.get_json(silent=True)
    if not data:
        abort(400)
    username = data.get("username", "").strip()
    rsa_pub = data.get("public_key_rsa", "").strip()
    ecdsa_pub = data.get("public_key_ecdsa", "").strip()
    if not (username and rsa_pub and ecdsa_pub):
        abort(400)
    # Verifica que o username está na sessão ativa
    if username not in username_to_sid:
        abort(403)
    cert = issue_certificate(username, rsa_pub, ecdsa_pub)
    user_cert_status[username] = True
    _broadcast_user_list()
    return jsonify(cert)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _user_list() -> list:
    return [
        {
            "username": info["username"],
            "has_certificate": bool(user_cert_status.get(info["username"], False)),
        }
        for info in sessions.values()
    ]

def _broadcast_user_list():
    socketio.emit("user_list", {"users": _user_list()})

def _is_intercepted(user_a: str, user_b: str) -> bool:
    key = frozenset({user_a, user_b})
    return intercepted.get(key, False)


def _append_admin_log(packet: dict, status: str = "routed"):
    entry = {
        "packet": packet,
        "status": status,
        "timestamp": time.time(),
    }
    admin_log_history.append(entry)
    if len(admin_log_history) > 1000:
        del admin_log_history[: len(admin_log_history) - 1000]
    socketio.emit("admin_log", entry, room="admins")


def _remove_client_session(sid: str, invalidate_token: bool = False):
    """Remove vínculo de um cliente por sid. Pode invalidar token em logoff explícito."""
    info = sessions.pop(sid, None)
    if not info:
        return

    username = info["username"]
    token = info["token"]

    current_sid = username_to_sid.get(username)
    if current_sid == sid:
        username_to_sid.pop(username, None)

    if invalidate_token:
        token_index.pop(token, None)
        user_cert_status.pop(username, None)

# ---------------------------------------------------------------------------
# Eventos SocketIO — Clientes
# ---------------------------------------------------------------------------

@socketio.on("connect")
def on_connect():
    pass  # sessão tratada em "join"


@socketio.on("disconnect")
def on_disconnect():
    sid = request.sid
    if sid in admin_sids:
        admin_sids.discard(sid)
        return
    info = sessions.get(sid)
    if info:
        username = info["username"]
        _remove_client_session(sid, invalidate_token=False)
        _broadcast_user_list()
        # Notifica outros sobre desconexão
        socketio.emit("user_left", {"username": username})


@socketio.on("join")
def on_join(data):
    """Registra usuário. Responde com username completo + cert da CA."""
    sid = request.sid
    raw_name = str(data.get("username", "")).strip()[:16]
    if not raw_name:
        emit("join_error", {"message": "Username inválido."})
        return

    # RNF1 — sufixo numérico aleatório por sessão
    suffix = str(random.randint(1000, 9999))
    username = f"{raw_name}@{suffix}"
    # Garante unicidade (improvável, mas possível)
    while username in username_to_sid:
        suffix = str(random.randint(1000, 9999))
        username = f"{raw_name}@{suffix}"

    token = base64.b64encode(os.urandom(24)).decode()
    sessions[sid] = {"username": username, "token": token}
    token_index[token] = {"username": username}
    username_to_sid[username] = sid
    user_cert_status[username] = False

    emit("join_ok", {
        "username": username,
        "token": token,
        "ca_cert": CA_CERT,
    })
    _broadcast_user_list()


@socketio.on("session_validate")
def on_session_validate(data):
    """RNF10 — valida token e reata sessão em novo sid (ex.: F5)."""
    sid = request.sid
    token = data.get("token", "")
    token_info = token_index.get(token)

    if not token_info:
        emit("session_invalid")
        return

    username = token_info["username"]

    # Remove sessão antiga do mesmo usuário (se houver) e vincula ao novo sid.
    old_sid = username_to_sid.get(username)
    if old_sid and old_sid != sid:
        _remove_client_session(old_sid, invalidate_token=False)

    sessions[sid] = {"username": username, "token": token}
    username_to_sid[username] = sid

    emit("session_ok", {"username": username, "ca_cert": CA_CERT})
    _broadcast_user_list()


@socketio.on("leave")
def on_leave():
    sid = request.sid
    info = sessions.get(sid)
    if not info:
        return

    username = info["username"]
    _remove_client_session(sid, invalidate_token=True)
    _broadcast_user_list()
    socketio.emit("user_left", {"username": username})


@socketio.on("relay_message")
def on_relay_message(data):
    """RNF5 — repassa pacote para o destinatário. Aplica MitM se ativo."""
    sid = request.sid
    sender_info = sessions.get(sid)
    if not sender_info:
        return

    origem = data.get("origem", "")
    destino = data.get("destino", "")
    versao = data.get("versao", 1)
    tipo = data.get("tipo_mensagem", "chat")
    conteudo = data.get("conteudo", "")

    if origem != sender_info["username"]:
        return  # Rejeita spoofing de origem

    dest_sid = username_to_sid.get(destino)
    if not dest_sid:
        emit("relay_error", {"message": f"Usuário {destino} não encontrado."})
        return

    packet = {
        "origem": origem,
        "destino": destino,
        "versao": versao,
        "tipo_mensagem": tipo,
        "conteudo": conteudo,
    }

    # RNF11 — log para o próprio remetente
    emit("network_log", {"direction": "sent", "packet": packet})

    # RF12 — verifica interceptação ativa
    if tipo == "chat" and _is_intercepted(origem, destino):
        # Retém mensagem e notifica admins
        retained_messages.append({"packet": packet, "dest_sid": dest_sid})
        _append_admin_log(packet, status="retained")
        socketio.emit(
            "mitm_retained",
            {"packet": packet, "index": len(retained_messages) - 1},
            room="admins",
        )
        return  # Não entrega ao destinatário ainda

    # Entrega normal
    socketio.emit("message", packet, room=dest_sid)
    # Log global para admins (RF11)
    _append_admin_log(packet, status="delivered")


# ---------------------------------------------------------------------------
# Eventos SocketIO — Admin
# ---------------------------------------------------------------------------

@socketio.on("admin_login")
def on_admin_login(data):
    """RF10 — autentica admin por senha."""
    if not ADMIN_PASSWORD:
        emit("admin_login_error", {"message": "Senha de admin não configurada no servidor."})
        return
    if data.get("password", "") == ADMIN_PASSWORD:
        admin_sids.add(request.sid)
        join_room("admins")
        emit("admin_login_ok", {
            "users": _user_list(),
            "sessions": [
                {"userA": list(k)[0], "userB": list(k)[1], "intercepted": v}
                for k, v in intercepted.items()
            ],
            "log_history": admin_log_history,
        })
        _broadcast_user_list()
    else:
        emit("admin_login_error", {"message": "Senha incorreta."})


@socketio.on("admin_intercept_toggle")
def on_admin_intercept_toggle(data):
    """RF12 — ativa/desativa interceptação entre dois usuários."""
    if request.sid not in admin_sids:
        return
    user_a = data.get("userA", "")
    user_b = data.get("userB", "")
    key = frozenset({user_a, user_b})
    intercepted[key] = not intercepted.get(key, False)
    emit("intercept_status", {
        "userA": user_a,
        "userB": user_b,
        "active": intercepted[key],
    })


@socketio.on("admin_inject")
def on_admin_inject(data):
    """RF12 — injeta mensagem modificada para o destinatário."""
    if request.sid not in admin_sids:
        return
    index = data.get("index")
    modified_content = data.get("conteudo")
    if index is None or index >= len(retained_messages):
        return
    entry = retained_messages[index]
    packet = dict(entry["packet"])
    packet["conteudo"] = modified_content
    dest_sid = entry["dest_sid"]
    socketio.emit("message", packet, room=dest_sid)
    _append_admin_log(packet, status="injected")


@socketio.on("admin_release")
def on_admin_release(data):
    """Libera mensagem retida sem modificação."""
    if request.sid not in admin_sids:
        return
    index = data.get("index")
    if index is None or index >= len(retained_messages):
        return
    entry = retained_messages[index]
    dest_sid = entry["dest_sid"]
    socketio.emit("message", entry["packet"], room=dest_sid)
    _append_admin_log(entry["packet"], status="released")


@socketio.on("admin_get_users")
def on_admin_get_users():
    if request.sid not in admin_sids:
        return
    emit("user_list", {"users": _user_list()})


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    socketio.run(app, host="0.0.0.0", port=port, debug=False)
