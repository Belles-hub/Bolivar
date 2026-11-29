# Bolívar Trask

Private AI System: assistente pessoal de IA com foco em segurança defensiva de redes.
Versão 0.1.0.

## Como executar (Windows, PowerShell)

1. Coloque sua chave do Groq em `.env` (`GROQ_API_KEY=...`).
2. Na pasta do projeto: `.\.venv\Scripts\python.exe app\main.py`

Ou dê dois cliques em `Abrir Bolivar.bat`. No chat, `/ajuda` lista os comandos.

Para copiar o log do firewall (PowerShell como administrador, na pasta do projeto):

```powershell
Copy-Item "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log" .\logs\ -Force
```

Não há bibliotecas externas para instalar.

## Interface no navegador

Dois cliques em `Abrir Bolivar Janela.bat`. A página abre só neste computador; fechar a
janela preta encerra o Bolívar. Os arquivos são `app/web.py` e `app/web.html`.

## Verificar o computador

No chat: `/diagnostico`. Consulta firewall, antivírus, Área de Trabalho Remota,
tipo de rede e serviços de banco de dados. Não altera nada e não envia o resultado.
Exige `system_diagnostics` no `settings.json`.

## O que mudou no firewall

`/novidades` no chat, ou o botão "O que mudou?" na página. Compara a última cópia do
log com o que já foi visto (guardado em `logs/referencia.json`, que contém endereços
IP). Não é vigilância em tempo real.

## Memória

`/lembrar texto`, `/memoria` e `/esquecer número` no chat, ou a parte "Memória" na
página. Nada é guardado sozinho. As anotações ficam em `memory/memoria.json`, em texto
simples, e são enviadas ao provedor de IA junto com cada pergunta: não guarde senhas.
Exige `memory` no `settings.json`. A conversa em si não é salva.

## Analisar o log do firewall

No chat: `/analisar examples\pfirewall_exemplo.log` (dados inventados) ou o caminho
do seu `pfirewall.log`. O resumo, com IPs mascarados, é mostrado e só é enviado se
você confirmar. Exige `read_logs` e `network_analysis` no `settings.json`.

Testes: `.\.venv\Scripts\python.exe -m unittest discover tests`

## Estrutura

- `app/analyzer.py`: resumo do log do firewall
- `app/diagnostic.py`: verificação do computador (só consulta)

- `app/main.py`: ponto de entrada (chat no terminal)
- `app/config.py`: lê `config/settings.json` e `.env`
- `app/context.py`: identidade e diretrizes enviadas ao modelo
- `app/memory.py`: anotações que o usuário manda guardar
- `app/logger.py`: logs em `logs/bolivar.log`
- `app/permissions.py`: permissões e auditoria (linhas `AUDITORIA` no log, sem conteúdo)
- `app/providers/`: integração com provedores de IA

## O que existe e o que não existe

Existe: chat via Groq (OpenRouter continua disponível como alternativa), configuração, logs, auditoria, tratamento de erros, memória de anotações e análise do log do firewall.

Ainda não existe: tarefas, alertas com histórico, análise de pacotes, monitoramento em tempo real, automações e voz. Do
bloco `permissions` do `settings.json`, só `read_logs`, `network_analysis`,
`system_diagnostics` e `memory` são aplicados pelo código.
