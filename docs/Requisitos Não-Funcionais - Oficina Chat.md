# **Documento de Requisitos Não-Funcionais (RNF)**

**Projeto:** Aplicação Web de Chat com Foco em Segurança da Informação

**Objetivo:** Oficina prática sobre confidencialidade, integridade e autenticação.

### **RNF1 \- Prevenção de Colisão e Personificação**

Para impedir conflitos de identificação e que um usuário possa personificar outro, o servidor deve anexar automaticamente um sufixo @XXXX ao username escolhido, onde XXXX são 4 números.

* *Nota de Implementação:* Os números devem ser gerados aleatoriamente pelo servidor e atrelados à sessão do usuário (e não baseados no IP), visto que máquinas em um laboratório técnico geralmente compartilham o mesmo IP externo via NAT.

### **RNF2 \- Handshake Inicial e Distribuição da CA**

No momento da identificação inicial, o cliente envia o username escolhido. O servidor responde confirmando o username completo (com o sufixo numérico) e envia imediatamente o Certificado da Autoridade Certificadora (CA) do servidor. Este certificado da CA será utilizado como âncora de confiança pelo cliente durante toda a sessão.

### **RNF3 \- Algoritmos de Chave Pública e Padrão de Arquivos (Customizado)**

Para maximizar a compreensão pedagógica e reduzir a complexidade técnica, a aplicação utilizará uma abordagem híbrida de criptografia assimétrica baseada em arquivos JSON customizados, evitando o padrão X.509:

* **RSA-OAEP (2048 bits):** Utilizado exclusivamente para o **encapsulamento/cifração** da chave de sessão e dos desafios.  
* **ECDSA (Curva P-256):** Utilizado exclusivamente para **assinatura digital** e validação de integridade/autoria.  
* **Formato das Chaves:** Os pares de chaves serão salvos e lidos pelo cliente em formato JSON.  
  * *Arquivo Público (chaves\_publicas.json):* Indica que é um par público e contém as chaves públicas RSA e ECDSA em Base64/JWK.  
  * *Arquivo Privado (chaves\_privadas.json):* Indica que é um par privado e contém as chaves privadas RSA e ECDSA em Base64/JWK.

### **RNF4 \- Estrutura do Certificado Digital Customizado**

O servidor atuará como Autoridade Certificadora (CA). O cliente enviará seu chaves\_publicas.json para o servidor. O servidor processará a requisição e devolverá um Certificado Digital em formato JSON contendo:

1. A identificação do usuário (Username).  
2. As chaves públicas do usuário (RSA e ECDSA).  
3. O Hash SHA-256 do conjunto (Username \+ Chaves Públicas).  
4. A assinatura digital deste Hash, realizada utilizando a chave privada ECDSA da CA.

### **RNF5 \- Comportamento de Relay do Servidor**

O servidor atuará apenas como um roteador de mensagens (relay). Os pacotes de protocolo devem transitar em JSON contendo: origem, destino, versao, tipo\_mensagem e conteudo.

* **V1 e V2:** Pacotes de chat diretos. O servidor apenas repassa. Na V2, o conteudo estará cifrado na origem, sendo ilegível ao servidor.  
* **V3 (Handshake):**  
  1. auth\_request: Remetente envia seu certificado e solicita o do destinatário.  
  2. auth\_reply: Destinatário responde enviando seu certificado e uma string aleatória de 256 bits cifrada com a chave **pública RSA** do remetente (a partir do certificado recebido).  
  3. challenge\_reply: Remetente usa sua chave privada RSA para decifrar a string. Em seguida, cifra a mesma string aleatória de 256 bits usando a chave **pública RSA** do destinatário, enviando a resposta.  
  * *Validação:* Sempre que um cliente recebe um certificado, ele deve obrigatoriamente validar a assinatura contida nele contra a chave pública do certificado da CA (recebido no RNF2).

### **RNF6 \- Criptografia Simétrica de Sessão**

Para as versões 2 e 3, a cifração das mensagens de chat utilizará o algoritmo **AES-CBC-256**.

* A chave simétrica na V2 é derivada da PSK (senha combinada) via SHA-256. Na V3, a chave simétrica é a string aleatória do RNF5.  
* Para garantir a segurança semântica, o cliente deverá gerar um Vetor de Inicialização (IV) aleatório de 16 bytes para *cada* nova mensagem.  
* O IV deve ser enviado no corpo do JSON da mensagem (em Base64/Hex) junto com o texto cifrado para que o destinatário possa realizar a decifragem.

### **RNF7 \- Stack Tecnológica e Arquitetura Monolítica**

* **Backend e Servidor Web:** Python com a framework Flask servindo tanto a API quanto os arquivos estáticos (HTML/CSS/JS). A comunicação em tempo real será gerida pela biblioteca Flask-SocketIO (WebSockets).  
* **Frontend:** Interface em HTML, CSS e JavaScript puros (vanilla), sem frameworks como React/Vue/Angular, para manter o código-fonte simples e livre de problemas de CORS.  
* **Criptografia no Cliente:** Utilização da Web Crypto API nativa dos navegadores (para geração de chaves ECDSA/RSA e assinaturas) em conjunto com a biblioteca CryptoJS (para manipulação facilitada de AES e Hashes).

### **RNF8 \- Segurança Administrativa (Variáveis de Ambiente)**

A proteção da rota de administração (/admin\_mitm) estipulada no RF10 **não** deve ter a senha escrita diretamente no código-fonte (hardcoded). A senha de acesso deve ser obrigatória e carregada exclusivamente através de variáveis de ambiente do sistema operacional (ex: ADMIN\_MITM\_PASSWORD).

### **RNF9 \- Portabilidade e Infraestrutura (Docker)**

A aplicação (backend Flask) deverá ser conteinerizada.

* O projeto deve incluir os arquivos de configuração necessários (Dockerfile) e o arquivo de dependências (requirements.txt).  
* O container deve expor as portas corretamente e possuir instruções claras para inicialização, garantindo que o laboratório possa subir o servidor em qualquer máquina com Docker de forma imediata e reprodutível.

### **RNF10 \- Gestão de Estado Efêmero e Reconciliação (Reinicialização)**

Como o servidor não utilizará banco de dados (estado em memória), a aplicação deve lidar proativamente com reinicializações do servidor:

* O cliente armazena um token de sessão no sessionStorage.  
* Ao perder a conexão e tentar reconectar, o cliente valida sua sessão.  
* Se o servidor rejeitar a sessão (pois sua memória foi limpa no restart), o cliente emitirá um evento de session\_invalid.  
* O frontend reagirá apagando o sessionStorage e o localStorage (destruindo históricos e chaves antigas) e redirecionará o usuário para a tela inicial de identificação, exigindo um novo username.

### **RNF11 \- Segregação e Visibilidade de Logs**

A visualização do tráfego de rede e roteamento obedecerá a regras rígidas de segregação por tipo de usuário:

* **Visão do Aluno (Cliente):** O cliente receberá via WebSocket estritamente as mensagens e os pacotes de handshake onde ele figura como origem ou destino. A interface de logs do aluno exibirá apenas a sua própria atividade, nunca a de terceiros.  
* **Visão do Professor (Admin MitM):** O servidor, atuando como relay, terá acesso a todo o tráfego. A interface do professor listará todas as sessões globais e permitirá aplicar filtros para isolar e monitorar visualmente o log de conversas específicas entre quaisquer duplas de alunos em tempo real.