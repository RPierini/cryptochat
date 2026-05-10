# Histórico de Desenvolvimento — CryptoChat

Resumo das alterações e correções realizadas durante a implementação e depuração do protocolo V3 e funcionalidades de aula.

Principais mudanças:

- Correções gerais
  - Corrigida duplicação de logs de rede no backend e unificação do registro de eventos.
  - Implementado histórico global de tráfego para o painel admin (limite de retenção configurável).

- V2 (PSK)
  - Adicionada funcionalidade de forjar mensagens via PSK na interface de MitM para fins pedagógicos.

- V3 (PKI + Handshake)
  - Implementado modal de configuração V3 que torna obrigatório o upload de `chaves_privadas.json` e `certificado.json` para usar V3.
  - Adicionado indicador visual na lista de usuários mostrando se o usuário tem certificado emitido pela CA.
  - Persistência da CA em `app/ca/ca_private_key.pem` para manter validade dos certificados entre reinícios do servidor.
  - Ajuste no formato das assinaturas ECDSA: o backend agora emite assinaturas no formato raw (r||s, 64 bytes) compatível com WebCrypto.
  - Cliente (frontend) agora normaliza assinaturas ECDSA em DER legacy para raw (fallback), garantindo compatibilidade retroativa.
  - Corrigido fluxo de handshake V3 (auth_request → auth_reply → challenge_reply): validação de certificados, mensagens de erro `auth_error`, e resolução correta da Promise do iniciador.
  - Adicionada persistência de chaves de sessão V3 no `localStorage` do navegador (`cryptochat_v3_session_keys`) para evitar handshakes repetidos e manter a mesma chave por conversa.

- Testes e verificação
  - Adicionado teste Python (`test/test_v3_certificate_and_handshake.py`) para validar geração, assinatura e verificação de certificados e simular o handshake V3.
  - Testes manuais e verificações com Node/WebCrypto para garantir compatibilidade de assinatura (DER vs raw).

Observações operacionais:

- A CA é persistida entre reinícios; se quiser forçar a geração de uma nova CA, remova o arquivo `app/ca/ca_private_key.pem` e reinicie o servidor.
- Para limpar chaves de sessão salvas no cliente, remova a chave `cryptochat_v3_session_keys` do `localStorage` do navegador.

Se precisar, posso gerar um changelog mais detalhado com diffs por commit sugeridos para inclusão no histórico git.
