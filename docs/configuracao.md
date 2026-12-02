# Configuração da IA (`config/settings.yaml`)

Arquivo: [config/settings.yaml](../config/settings.yaml). Só vale com `--ai groq`.

Provedor: Groq, modelo `openai/gpt-oss-120b`, pela API de chat completions, usando só a biblioteca padrão (`urllib`). Redirecionamentos são recusados, o tamanho da resposta lida é limitado e há tempo limite por tentativa.

| Parâmetro | Padrão | Função |
|---|---|---|
| `model` | `openai/gpt-oss-120b` | modelo |
| `timeout_seconds` | 30 | tempo limite por tentativa |
| `max_attempts` | 2 | tentativas por alerta (1 a 3) |
| `max_input_chars` | 6000 | alerta maior que isso não é enviado |
| `max_evidence_lines` | 6 | linhas de exemplo enviadas por alerta |
| `max_alerts` | 10 | alertas enviados por execução, os mais urgentes primeiro |
| `anonymize` | `true` | troca IPs e usuários por apelidos |
| `system_accounts` | `root` | contas enviadas com o nome real |

Para `--ai groq`, copie `.env.example` para `.env` e preencha `GROQ_API_KEY` (no PowerShell: `Copy-Item .env.example .env`; chave em https://console.groq.com/keys). O `.env` está no `.gitignore`.

Regras de detecção: [config/rules.yaml](../config/rules.yaml). Cada regra agrupa eventos por IP e usa uma janela deslizante; um ataque contínuo gera um alerta só (o episódio termina quando o IP fica mais tempo que a janela sem falhar).

| Regra | Dispara quando | Padrão | Prioridade base |
|---|---|---|---|
| `brute_force_ssh` | falhas do mesmo IP dentro da janela | 5 em 300 s | moderado |
| `success_after_failures` | login aceito com falhas anteriores do mesmo IP na janela | 6 em 600 s | alto |
