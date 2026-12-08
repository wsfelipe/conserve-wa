# WhatsApp Connector

Serviço único de WhatsApp para o painel `consultorio`. O `wa-akg` é a referência histórica dos contratos; o painel não deve chamar esse projeto.

## API

As rotas de sessão e envio validam o token Supabase e a propriedade da sessão WhatsApp. As rotas de agenda validam o mesmo access token diretamente contra Supabase Auth e usam o UUID autenticado como `professional_id`. O painel envia `Authorization: Bearer <Supabase access token>`; o `SUPABASE_URL` do connector deve corresponder ao projeto que autentica o painel. O navegador não envia chave de serviço nem service-role.

| Método e rota | Uso |
|---|---|
| `GET /api/sessions` | Listar sessões do profissional autenticado |
| `POST /api/sessions` | Criar ou reutilizar sessão por profissional |
| `GET /api/sessions/{sessionId}` | Consultar estado persistido |
| `POST /api/sessions/{sessionId}/start` | Iniciar ou reutilizar conexão |
| `POST /api/sessions/{sessionId}/restart` | Reiniciar conexão e gerar novo QR quando necessário |
| `POST /api/sessions/{sessionId}/stop` | Parar sem apagar credenciais |
| `POST /api/sessions/{sessionId}/logout` | Desconectar e apagar credenciais pareadas |
| `GET /api/sessions/{sessionId}/qr` | Obter QR temporário; `404` significa aguardando e `400` significa conectado |
| `POST /api/messages/{sessionId}/{jid}/send` | Enviar mensagem de texto ou conteúdo Baileys aceito |
| `POST /api/messages/{sessionId}/{jid}/interactive` | Enviar Native Flow: resposta rápida, URL, chamada, cópia e lista |
| `POST /api/webhooks/{sessionId}` | Configurar webhook adicional, com URL HTTPS e eventos |
| `POST /api/appointments` | Criar cliente/agendamento e sincronizar com Google Agenda quando conectado |
| `POST /api/google-calendar/connect` | Conectar (`{"action":"connect"}`) ou desconectar (`{"action":"disconnect"}`) Google Agenda |
| `GET /api/google-calendar/callback` | Callback OAuth do Google; redireciona para `APP_URL` |

O QR fica apenas em memória, não é reutilizado depois de reiniciar o serviço. A sincronização completa e recente de mensagens fica desativada: `syncFullHistory: false` e `shouldSyncHistoryMessage` só permite `INITIAL_BOOTSTRAP`, necessário para a inicialização das sessões Baileys. O serviço processa mensagens novas recebidas após a conexão. Os estados `CONNECTING`, `SCAN_QR`, `CONNECTED`, `DISCONNECTED`, `STOPPED` e `LOGGED_OUT` são salvos na tabela `Session`. Credenciais e chaves Baileys ficam criptografadas em `AuthState`; no início, sessões com credenciais salvas são recuperadas, exceto as explicitamente paradas (`STOPPED`) ou desconectadas por logout (`LOGGED_OUT`). O desligamento gracioso salva `DISCONNECTED` para permitir recuperação no próximo início. Execute uma única réplica por banco/sessão.

### Mensagens interativas

O corpo segue o contrato anterior do `wa-akg`: `title`, `body`, `footer` e `buttons`. `quick_reply` usa `displayText` e `id`; `cta_url` usa URL HTTP(S); `cta_call` usa telefone; `cta_copy` usa código; `single_select` usa `title`, `sections` e `rows`. O serviço valida os campos, limites e tipos antes de montar um Native Flow do Baileys. Uma mensagem aceita não garante que a versão do WhatsApp do destinatário renderize a interação; o painel deve manter texto legível como alternativa.

O Baileys 7 instalado contém os protos Native Flow e permite nós binários customizados, mas removeu o suporte embutido para botões/listas; o connector monta o proto e acrescenta os nós de relay manualmente ([decisão upstream](https://github.com/WhiskeySockets/Baileys/pull/956)). Isso é um protocolo não documentado e depende da versão do cliente WhatsApp. A rota retorna erro HTTP em payload incompatível ou falha no relay, mas uma resposta aceita pelo socket ainda precisa ser validada em WhatsApp real para confirmar renderização. Não há fallback silencioso para texto.

### Recebimento e assinatura

O connector recebe eventos `message.received` diretamente do socket WhatsApp. Não grava histórico de conversas. Se um consumidor externo precisar receber eventos, pode configurar uma rota de webhook autenticada por sessão; a entrega tem tentativas em processo (não duráveis), e o destino deve deduplicar pelo identificador da mensagem.

Mensagens recebidas incluem JID/remetente, ID, tipo, texto/caption, grupo/individual, participante, timestamp, mensagem citada e respostas interativas (`interactiveResponse`) no evento interno e em webhooks externos configurados. O serviço não baixa mídia; para imagem/áudio/documento, preserva tipo e caption. O Supabase não participa da entrega de mensagens do WhatsApp.

## Configuração

Copie `.env.example` para `.env` e configure no ambiente do serviço:

| Variável | Descrição |
|---|---|
| `PORT` | Porta HTTP, padrão `3000` |
| `CORS_ORIGINS` | Origens exatas do painel, separadas por vírgula (ex.: `http://localhost:5173`) |
| `SUPABASE_URL` | Projeto Supabase que contém as tabelas legadas `Session`, `AuthState` e `Webhook` |
| `SUPABASE_SERVICE_ROLE_KEY` | Credencial exclusivamente servidor do projeto acima |
| `SERVICE_API_KEY` | Chave aleatória para chamadas privadas servidor-servidor |
| `CREDENTIALS_ENCRYPTION_KEY` | 32 bytes em hexadecimal; mantenha estável para preservar pareamentos existentes |
| `BAILEYS_LOG_LEVEL` | Nível de log do Baileys, padrão `info` |
| `GOOGLE_CLIENT_ID` | OAuth Client ID do Google Cloud |
| `GOOGLE_CLIENT_SECRET` | OAuth Client Secret, somente no servidor |
| `GOOGLE_REDIRECT_URI` | URL pública do connector terminada em `/api/google-calendar/callback` |
| `APP_URL` | Origem do painel para retorno após autorização OAuth |

`CORS_ORIGINS` deve conter as origens exatas do painel, sem caminho. CORS não substitui autenticação. Nunca configure `VITE_*` com chave de serviço, chave service-role ou segredo HMAC.

Use Node.js 20 ou superior e processo/contêiner persistente:

```sh
npm install
npm run dev
```

Não use hospedagem de função curta: os sockets do WhatsApp precisam permanecer ativos. Guarde cópia segura da chave de criptografia; trocá-la torna as credenciais já salvas ilegíveis.
