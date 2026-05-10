# CryptoChat

Sistema de chat web para ensino de fundamentos de **criptografia simétrica e assimétrica**, desenvolvido como ferramenta auxiliar de oficina prática sobre confidencialidade, integridade e autenticação.

---

## Visão Geral

A aplicação demonstra o que acontece com mensagens em três cenários diferentes, selecionáveis diretamente na interface:

| Versão | Modo | O que é demonstrado |
|--------|------|---------------------|
| **V1** | Texto Claro | Mensagens sem cifração — tráfego legível ao servidor e ao professor (MitM) |
| **V2** | Simétrica (PSK) | Cifração AES-CBC-256 com senha pré-compartilhada; professor consegue ler/alterar se souber a PSK |
| **V3** | PKI + Autenticação | Handshake com certificados digitais customizados (RSA-OAEP + ECDSA P-256); professor vê o tráfego mas não consegue comprometer a chave de sessão |

---

## Stack Tecnológica

- **Backend:** Python + Flask + Flask-SocketIO (WebSockets)
- **Frontend:** HTML, CSS e JavaScript vanilla (sem frameworks)
- **Criptografia no cliente:** Web Crypto API (RSA-OAEP, ECDSA) + CryptoJS (AES-CBC, SHA-256)
- **Infraestrutura:** Docker + Docker Compose

---

## Início Rápido

### 1. Configure o ambiente

```bash
cp .env.example .env
# Edite .env e defina ADMIN_MITM_PASSWORD
```

### 2. Suba com Docker

```bash
docker compose up --build
```

Acesse em: **http://localhost:5000**

Para parar e recriar o container (útil após mudanças no código):

```bash
docker compose down
docker compose up --build
```

### 3. Painel do professor (MitM)

Acesse **http://localhost:5000/admin_mitm** com a senha configurada em `ADMIN_MITM_PASSWORD`.

---

## Fluxo da Oficina

### Versão 1 — Texto Claro

1. Dois alunos entram com usernames distintos
2. Um seleciona o outro e abre o chat diretamente
3. Os logs de rede exibem o conteúdo em texto claro
4. O professor, no painel admin, pode interceptar e injetar mensagens forjadas

### Versão 2 — Criptografia Simétrica (PSK)

1. Alunos combinam uma senha previamente (out-of-band)
2. Ao clicar em um usuário com V2 ativo, inserem a PSK
3. As mensagens aparecem cifradas nos logs (Base64)
4. No painel admin, o professor informa a PSK para decifrar, alterar e re-cifrar a mensagem

### Versão 3 — PKI + Autenticação

**Pré-requisitos por aluno:**
1. Acesse o **Painel de Certificados** (botão "📜 Certificados")
2. Clique em **Gerar Par de Chaves** → baixe `chaves_publicas.json` e `chaves_privadas.json`
3. Faça upload do `chaves_publicas.json` em **Solicitar Certificado** → baixe `certificado.json`

**Conversa:**
1. Com V3 selecionado, clique em um usuário
2. Carregue `chaves_privadas.json` quando solicitado
3. O handshake ocorre automaticamente:
   - `auth_request` → `auth_reply` (desafio RSA) → `challenge_reply`
4. Os indicadores visuais mostram o progresso
5. No painel admin, o professor vê os pacotes do handshake mas não consegue comprometer a chave de sessão sem as chaves privadas dos alunos

---

## Estrutura do Projeto

```
cryptochat/
├── app/
│   ├── server.py          # Backend Flask + SocketIO + CA
│   ├── templates/
│   │   ├── index.html     # Interface do aluno
│   │   └── admin.html     # Painel do professor
│   └── static/
│       ├── css/style.css
│       └── js/
│           ├── crypto.js     # Funções criptográficas (Web Crypto + CryptoJS)
│           ├── handshake.js  # Protocolo de handshake V3
│           ├── app.js        # Lógica principal do cliente
│           └── admin.js      # Lógica do painel admin
├── docs/                  # Documentos de requisitos
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

---

## Segurança e Notas de Implementação

 - **Sem banco de dados:** todo o estado é efêmero (memória do processo). Reiniciar o servidor invalida todas as sessões.
 - **CA persistente:** a autoridade certificadora (CA) é persistida em disco em `app/ca/ca_private_key.pem` para manter a validade dos certificados entre reinícios. Se o arquivo for removido, uma nova CA será gerada e os certificados emitidos anteriormente se tornarão inválidos.
 - **Certificados customizados:** formato JSON pedagógico (não X.509) para facilitar leitura e compreensão.
 - **Persistência de sessão V3 no cliente:** as chaves de sessão estabelecidas pelo handshake V3 são salvas no `localStorage` do navegador (chave `cryptochat_v3_session_keys`) para que conversas retomadas não precisem refazer o handshake. Para limpar sessões salvas, remova essa chave do `localStorage`.
 - **PSK não é transmitida:** a senha nunca sai do cliente; apenas o texto cifrado trafega.
 - **Senha admin via variável de ambiente:** nunca hardcoded no código.

