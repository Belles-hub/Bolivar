# Bolívar Trask

Assistente de triagem **defensiva** de logs. Ele lê logs de um laboratório controlado pelo
próprio usuário, detecta comportamento suspeito com regras fixas e, se você pedir,
usa IA só para explicar os alertas, citando as evidências.

Use apenas em ambientes próprios ou autorizados.

## Como está

| Etapa | Conteúdo | Situação |
|---|---|---|
| 1 | Leitor de `auth.log`, força bruta e sucesso após falhas, CLI | pronta |
| 2 | Providers de IA, saída validada, MITRE ATT&CK | pronta |
| 3 | Permissões, confirmação humana, auditoria | pronta |
| 4 | Laboratório Docker, dados rotulados, avaliação | pronta |
| 5 | Relatório Markdown, threat model, diagrama | a fazer |

Sem `--ai groq`, nada sai do computador. Nada do que a IA responde é executado.

## Como rodar (Windows, PowerShell)

Requer Python 3.11 ou mais novo.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log --rules config\rules.yaml
```

O formato tradicional do `auth.log` não informa o ano; use `--year 2025` para logs antigos.

Testes: `.\.venv\Scripts\python.exe -m pytest`

## Explicação por IA

Copie `.env.example` para `.env` e preencha `GROQ_API_KEY`.

```powershell
# Ver o que seria enviado, sem enviar nada
.\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log --show-prompt
# Testar sem internet, com resposta simulada
.\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log --ai mock
# Usar o Groq (mostra o que será enviado e pede s/N)
.\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log --ai groq
```

- **Dados enviados:** só campos escolhidos de até 6 linhas por alerta (número da linha, horário,
  resultado, usuário), o IP, totais e as datas. A linha original não é enviada.
- **Anonimizador ligado por padrão:** IPs e usuários viram `ip_1`, `usuario_1`. As exceções são
  as contas em `system_accounts` (por padrão, `root`). Horários continuam sendo os reais.
- **Validação (Pydantic):** a resposta inteira é descartada se vier fora do formato, citar linha
  que não foi enviada ou usar técnica MITRE fora da lista.
- **Discordância:** se a IA der prioridade menor que a da regra, a explicação aparece com
  "IA sugere possível falso positivo, revise (sugestão não verificada da IA)". A prioridade da
  regra não muda.
- **Falhas:** sem chave, sem internet ou com resposta recusada, o alerta aparece sem explicação.
- **Limites:** em [config/settings.yaml](config/settings.yaml) (tempo, tentativas, tamanho, quantidade).

## Permissões e auditoria

| Nível | Significado | Ações da v1 |
|---|---|---|
| 0 | consulta | ler o log |
| 1 | análise | detectar, análise simulada |
| 2 | operação controlada | nenhuma ainda |
| 3 | exige aprovação | enviar dados à IA; bloquear IP e trocar senha (só propostas) |

- Antes de enviar ao Groq, o programa mostra as mensagens e pergunta `Enviar? (s/N)`.
  Só `s` ou `sim` autoriza. Para uso não interativo, `--yes`.
- Ações como bloquear um IP aparecem como **propostas**. O programa não executa nenhuma.
- A auditoria fica em `logs/audit.jsonl` (fora do Git), uma linha JSON por registro, sem IPs,
  usuários, chaves ou texto livre. Os apelidos (`ip_1`) valem **só dentro de uma execução**
  (campo `execucao`); a tela mostra qual apelido é cada IP.
- Se a decisão de envio não puder ser gravada, nada é enviado.

## Regras

Os limites ficam em [config/rules.yaml](config/rules.yaml).

| Regra | Dispara quando | Padrão |
|---|---|---|
| `brute_force_ssh` | muitas falhas de login do mesmo IP em pouco tempo | 5 em 300 s |
| `success_after_failures` | um login dá certo depois de várias falhas do mesmo IP | 6 em 600 s |

## Avaliação

No conjunto de teste sintético, as regras acharam **6 de 15** IPs atacantes, e **3 dos 9** IPs
alertados eram legítimos. Detalhes, vieses e limites em [docs/avaliacao.md](docs/avaliacao.md).

O laboratório isolado em Docker está em [lab/README.md](lab/README.md).

## Dados de exemplo

[data/samples/auth_sample.log](data/samples/auth_sample.log) é **sintético**: foi escrito à
mão, não veio de nenhum servidor e usa só IPs de documentação. Tem logins normais, um erro de
senha comum, um ataque de força bruta, um login após falhas e uma tentativa de prompt
injection no nome de usuário. Deve gerar 3 alertas.

## Segurança do próprio programa

O log é tratado como entrada não confiável, porque o atacante escolhe o nome de usuário:

- o IP vale o que o servidor escreveu, mesmo que o usuário imite `from <ip>`;
- caracteres de controle são mostrados como texto, para não alterar o terminal;
- há limite de tamanho do arquivo e da linha;
- o arquivo de regras é lido com `yaml.safe_load`, que não executa código;
- no envio à IA, o texto do log vai marcado como dado, separado das instruções.

## Limitações

- **A validação confere formato e coerência, não a verdade da explicação.** A IA pode escrever
  uma interpretação errada ou enganosa, ou sugerir um falso positivo que não existe, e isso
  será mostrado. Ela não muda alertas nem a prioridade da regra. Veja o
  [modelo de ameaças](docs/threat_model.md).
- Cada alerta é enviado sozinho: a IA não sabe dos outros alertas do mesmo IP e pode dizer
  que não há sucesso posterior quando há. O Groq real foi testado uma vez, com o exemplo.
- Quem consegue escrever no próprio arquivo de log consegue forjar eventos.
- Um ataque lento (poucas tentativas por janela) ou espalhado por vários IPs não é detectado.
- Quem erra muito a própria senha, um script com senha antiga e várias pessoas atrás do mesmo
  IP geram alarme falso.
- Só são reconhecidos os métodos de login por senha, chave pública e keyboard-interactive.
- O leitor foi testado com logs reais (do laboratório e uma amostra pública); as métricas de
  detecção vêm só de dados sintéticos.
- Datas com fuso (formato ISO) são mostradas em UTC, não no horário local.

## Roadmap

Fora do escopo da v1:

- logs web (Nginx/Apache): pico de requisições;
- diagnóstico de segurança do Windows;
- parser do log do Firewall do Windows;
- interface no navegador e dashboard;
- memória persistente, plugins, voz.

## Versão anterior (Windows)

A pasta `app/` guarda o assistente anterior, até a versão nova substituí-lo. Para rodar:
`.\.venv\Scripts\python.exe app\main.py` ou os arquivos `.bat`. A documentação dele está na
tag `v0-windows-app` (`git show v0-windows-app:README.md`).
