# **Documento de Requisitos Funcionais (RF)**

**Projeto:** Aplicação Web de Chat com Foco em Segurança da Informação

**Objetivo:** Oficina prática sobre confidencialidade, integridade e autenticação.

### **RF1 \- Listagem de Usuários**

O sistema deve apresentar uma tela com a listagem atualizada de usuários disponíveis online para que o usuário possa selecionar e iniciar um chat.

### **RF2 \- Identificação de Entrada**

A tela inicial deve solicitar a identificação do usuário antes de permitir o acesso ao sistema.

* Não haverá sistema de login com senha.  
* O usuário informará apenas um nome (username) de até 16 caracteres.  
* Após a confirmação, o usuário não poderá alterar essa identificação durante a sessão ativa.

### **RF3 \- Seleção de Versão do Protocolo**

O sistema trabalhará com 3 versões de segurança. A interface deve disponibilizar um menu superior (ou similar) que permita ao usuário alternar livremente entre as versões ativas para a próxima comunicação.

### **RF4 \- Logoff e Remoção da Lista**

O usuário deve ter uma opção clara para "sair" do sistema. Esta ação informará ao servidor o encerramento da sessão, e o username do usuário será removido da lista de usuários disponíveis para todos os outros clientes conectados.

### **RF5 \- Fluxo de Conexão por Versão**

O comportamento ao iniciar um chat com outro usuário dependerá da versão selecionada no momento (RF3):

* **Versão 1 (Texto Claro):** A janela de chat com o destino será aberta diretamente, sem exigências.  
* **Versão 2 (Criptografia Simétrica):** O sistema solicitará que o usuário insira uma senha (PSK \- Pre-Shared Key). Esta senha será utilizada para derivar a chave de cifração da comunicação com aquele usuário específico.  
* **Versão 3 (Infraestrutura de Chaves Públicas e Autenticação):** O sistema solicitará que o usuário forneça sua chave privada e seu certificado digital. Estes dados serão utilizados para identificação perante o destino e para o encapsulamento seguro da senha (chave de sessão).

### **RF6 \- Gestão de Certificados e Chaves (V3)**

O sistema deve fornecer uma interface dedicada (Painel de Certificados) contendo:

* Uma opção para gerar um novo par de chaves ECDSA (curva P-256) localmente no navegador e fazer o download ou armazenamento destas.  
* Uma interface para enviar a chave pública recém-gerada ao servidor (que atua como Autoridade Certificadora \- CA), solicitando a assinatura e recebendo o certificado estruturado em resposta.

### **RF7 \- Notificações Reativas**

O sistema deve possuir uma interface reativa que alerte o usuário de forma clara e não-obstrutiva quando novas mensagens chegarem, permitindo fácil acesso ao chat com o remetente.

### **RF8 \- Histórico Local Efêmero**

O histórico de mensagens das conversas ficará salvo estritamente no armazenamento local do navegador do usuário (localStorage ou sessionStorage).

* Se o usuário realizar logoff, limpar os dados do navegador, ou acessar o sistema por outro computador, o histórico não será recuperado, mesmo utilizando a mesma identificação.

### **RF9 \- Painel de Logs do Cliente**

O usuário deve ter acesso a uma tela/área de "Logs de Rede" que exiba o tráfego bruto enviado e recebido:

* **Versão 1 e 2:** Exibirá as mensagens capturadas contendo origem, destino e o payload de conteúdo. Na V2, o conteúdo aparecerá cifrado (Base64/Hex).  
* **Versão 3:** Exibirá adicionalmente os logs do *handshake* de segurança, incluindo o tráfego de autenticação, desafio-resposta e a subsequente troca de mensagens cifradas.

### **RF10 \- Painel de Administração / MitM**

O sistema deve possuir uma rota exclusiva (/admin\_mitm) destinada ao professor. O acesso a esta rota deve ser protegido por uma senha pré-configurada no servidor.

### **RF11 \- Monitoramento Central (Admin)**

A interface de administração deve exibir todas as sessões ativas (quem está conversando com quem) e permitir que o professor aplique filtros para visualizar, em tempo real, os logs de roteamento de qualquer conversa em andamento.

### **RF12 \- Interceptação Ativa (Ataque MitM)**

A interface de administração deve possuir a funcionalidade de "Interceptar Comunicação", com comportamentos distintos por versão:

* **Versão 1:** O professor retém as mensagens do remetente e pode injetar mensagens forjadas (alteradas) para o destinatário, simulando o ataque.  
* **Versão 2:** Além da retenção, o professor deve poder informar no painel a senha (PSK) combinada pelos alunos. O painel utilizará essa senha para decifrar a mensagem retida, permitindo ao professor lê-la, alterá-la e re-cifrá-la antes do envio.  
* **Versão 3:** O painel exibirá os pacotes do processo de autenticação (troca de certificados e desafios). A interface deve demonstrar que, mesmo interceptando a comunicação, a ausência da chave privada do destinatário impede o comprometimento da chave simétrica de sessão.

### **RF13 \- Indicadores de Estado de Conexão Segura**

Particularmente na Versão 3, a interface do chat deve fornecer feedback visual do progresso do estabelecimento da conexão segura (ex: "Negociando chaves", "Validando certificado").

* Se houver falha na validação da assinatura do certificado pela CA ou falha no desafio-resposta, a conexão deve ser interrompida e um alerta visual crítico deve ser exibido ao usuário.