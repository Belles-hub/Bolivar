# Linha de comando, permissões e testes

```text
bolivar analyze ARQUIVO.log [opções]
```

| Opção | Efeito |
|---|---|
| `--rules ARQ` | arquivo de regras (padrão `config/rules.yaml`) |
| `--settings ARQ` | configuração da IA (padrão `config/settings.yaml`) |
| `--year ANO` | ano da primeira linha, para logs no formato tradicional (sem ano) |
| `--report ARQ.md` | grava um relatório em Markdown; não sobrescreve arquivo existente |
| `--ai {none,mock,groq}` | quem explica os alertas (padrão `none`) |
| `--show-prompt` | mostra o que iria à IA e não envia |
| `--no-anonymize` | envia IPs e usuários reais à IA |
| `--yes` | confirma o envio à IA sem perguntar |
| `--audit-log ARQ` | arquivo de auditoria (padrão `logs/audit.jsonl`) |

O leitor aceita senha, chave pública e keyboard-interactive, nos formatos de data tradicional e ISO.

## Permissões

| Nível | Significado | Ações |
|---|---|---|
| 0 | consulta | ler o log |
| 1 | análise | detectar, análise simulada |
| 2 | operação controlada | gravar o relatório |
| 3 | exige aprovação | enviar dados à IA; bloquear IP e trocar senha (só propostas) |

Uma ação desconhecida é erro, não é permitida por padrão. Modelo de ameaças: [threat_model.md](threat_model.md).

## Testes

Rode dentro do `.venv`; com o Python global, a coleta falha por falta das dependências.

```powershell
.\.venv\Scripts\python.exe -m pytest                       # 136 testes
.\.venv\Scripts\python.exe -m bolivar.evaluation testar    # métricas do conjunto de teste
.\.venv\Scripts\python.exe -m bolivar.evaluation calibrar  # calibração
```

Os testes usam dados sintéticos e uma IA simulada. Passar nos testes não prova que as regras detectam ataques reais.
