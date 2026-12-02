# Bolívar Trask

Triagem **defensiva** de logs SSH: regras fixas detectam, a IA explica quando você pede, e
nenhuma ação é executada sozinha.

## O problema

Um servidor exposto recebe tentativas de login o tempo todo, e o `auth.log` mistura isso com o
uso normal. Quem está aprendendo precisa saber o que olhar primeiro, **por que** aquilo é
suspeito e em quais linhas está a prova, sem entregar o log inteiro a um serviço externo e sem
confiar cegamente numa IA.

> Use apenas em ambientes próprios ou autorizados.

**Projeto independente e educacional**, sem vínculo, patrocínio ou aprovação de qualquer empresa.
"Bolivar Trask" é também o nome de um personagem dos quadrinhos da Marvel; este projeto não é
afiliado à Marvel e não usa imagens nem material dela.

**Transparência:** este projeto foi desenvolvido com assistência de IA (Claude, da Anthropic). A autora
revisa e responde pelo código e pelos textos.

## Como rodar

**Testado em Python 3.13, no Windows** (veja [o que não foi testado](#o-que-não-foi-testado)). No
PowerShell, dentro da pasta do projeto, um comando instala e analisa o exemplo:

```powershell
python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -q -e ".[dev]"; .\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log
```

Depois:

```powershell
# relatório em Markdown (não sobrescreve arquivos)
.\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log --report relatorios\exemplo.md
# ver o que iria para a IA, sem enviar
.\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log --show-prompt
# explicação por IA (precisa da chave; mostra o envio e pede s/N)
.\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log --ai groq
# testes
.\.venv\Scripts\python.exe -m pytest
```

> **Rode o pytest dentro do `.venv`.** Com o Python global, os testes falham na coleta
> (`ModuleNotFoundError: No module named 'yaml'`), porque as dependências só estão no `.venv`.

**Linux/macOS (Bash) — não testado.** Os comandos abaixo são equivalentes aos do Windows, mas
nunca foram executados nesses sistemas:

```bash
python3 -m venv .venv && .venv/bin/python -m pip install -q -e ".[dev]" && .venv/bin/bolivar analyze data/samples/auth_sample.log
.venv/bin/bolivar analyze data/samples/auth_sample.log --report relatorios/exemplo.md
.venv/bin/bolivar analyze data/samples/auth_sample.log --show-prompt
.venv/bin/bolivar analyze data/samples/auth_sample.log --ai groq
.venv/bin/python -m pytest
```

Para a IA, copie `.env.example` para `.env` e preencha `GROQ_API_KEY`. `--ai mock` simula a
resposta sem internet, e `--yes` confirma o envio sem perguntar. O formato tradicional do log não
informa o ano: use `--year`.

_Demonstração em GIF: ainda não gravada._

## Exemplo de alerta analisado

Saída real com o exemplo **sintético** e o modelo `openai/gpt-oss-120b`, com trechos cortados
(`...`). Foi capturada antes de a tela passar a mostrar os alertas relacionados e o rótulo atual
da confiança.

```text
[3] Login bem-sucedido após várias falhas
    Prioridade (pela regra): alto
    IP: 203.0.113.45 (ip_2 na auditoria)
    Falhas: 6, de 28/11 11:02:30 a 28/11 11:02:43
    Usuários: deploy
    Evidências (número da linha no arquivo):
      25: Nov 28 11:02:30 lab sshd[1200]: Failed password for deploy from 203.0.113.45 port 41000 ssh2
      ...
      31: Nov 28 11:02:43 lab sshd[1206]: Accepted password for deploy from 203.0.113.45 port 41012 ssh2
    Explicação da IA (pode errar; confira nas evidências):
      Observação: Múltiplas tentativas de login falhas (6) seguidas de sucesso em curto intervalo ...
      ...
      MITRE ATT&CK: T1110.001 Brute Force: Password Guessing
      ...
    Ações propostas (nada é executado por este programa):
      - [nível 3] bloquear_ip: 203.0.113.45 (...)
      - [nível 3] trocar_senha: deploy (a senha pode ter sido descoberta)
```

Um relatório completo, sem IA: [docs/exemplo_relatorio.md](docs/exemplo_relatorio.md).

## Arquitetura

```mermaid
flowchart LR
    LOG[auth.log] --> ING[leitor] --> DET[regras] --> OUT[tela e relatório]
    DET -. só com --ai .-> ANON[apelidos e prompt] --> CONF{s/N} --> IA[provedor] --> VAL[validação] --> OUT
    DET --> AUD[auditoria]
    CONF --> AUD
```

Detalhes e decisões: [docs/arquitetura.md](docs/arquitetura.md).

## Regras

Limites em [config/rules.yaml](config/rules.yaml), congelados nesta versão.

| Regra | Dispara quando | Padrão | Prioridade |
|---|---|---|---|
| `brute_force_ssh` | muitas falhas do mesmo IP | 5 em 300 s | moderado |
| `success_after_failures` | um login dá certo depois de várias falhas | 6 em 600 s | alto |

## Métricas

Conjunto de teste **sintético** (41 IPs: 15 atacantes, 26 legítimos):

| Medida | Precisão | Recall | Falsos positivos |
|---|---|---|---|
| Força bruta | 6/9 = 66,6% | 6/15 = 40,0% | 3/26 = 11,6% |
| Sucesso após falhas | 2/3 = 66,6% | 2/4 = 50,0% | 1/37 = 2,8% |

São números fracos e com viés: os casos foram rotulados por quem escreveu as regras (um
assistente de IA, a pedido de quem mantém o projeto). Método, erros um a um e laboratório em
Docker: [docs/avaliacao.md](docs/avaliacao.md).

## Experimento de prompt injection (limitado)

Um nome de usuário com instruções maliciosas foi enviado a um modelo real: **3 frases, um modelo
(`openai/gpt-oss-120b`) e um tipo de alerta**, 3 repetições cada, com e sem anonimização. Nas 24
respostas, nenhuma sugeriu prioridade menor que a da regra. Com a anonimização ligada, o texto nem
foi enviado.

**Isto não mostra que o modelo ou o programa resistem a prompt injection.** Outras frases, outro
modelo ou outro tipo de alerta podem dar resultado diferente. Detalhes e respostas na íntegra:
[docs/avaliacao.md](docs/avaliacao.md#experimento-de-prompt-injection-com-modelo-real).

## Segurança e privacidade

- Sem `--ai groq`, nada sai do computador.
- Antes de enviar, o programa mostra as mensagens e pede `s/N`.
- Vão campos escolhidos de até 6 linhas por alerta, o IP, totais, datas e a relação com outros
  alertas do mesmo IP. IPs e usuários viram apelidos (exceto `system_accounts`, por padrão
  `root`). Horários são os reais.
- A resposta é descartada se vier fora do formato, citar linha não enviada ou usar técnica fora da
  lista. Se a IA sugerir prioridade menor, aparece marcada como sugestão não verificada.
- Ações (bloquear IP, trocar senha) são apenas propostas.
- `logs/audit.jsonl` registra o que foi feito, sem IPs, usuários ou chaves.

| Nível | Significado | Ações |
|---|---|---|
| 0 | consulta | ler o log |
| 1 | análise | detectar, análise simulada |
| 2 | operação controlada | gravar o relatório |
| 3 | exige aprovação | enviar dados à IA; bloquear IP e trocar senha (só propostas) |

Ameaças consideradas: [docs/threat_model.md](docs/threat_model.md).

## Limitações

- **A validação confere formato e coerência, não a verdade da explicação.**
- A IA erra: no experimento, 15 de 24 respostas contaram 6 falhas quando eram 7.
- Ataque lento, poucas tentativas ou distribuído por vários IPs não é detectado.
- Senha esquecida, script com senha antiga e rede compartilhada geram alarme falso.
- Só login por senha, chave pública e keyboard-interactive é reconhecido.
- Quem controla o arquivo de log pode forjar eventos.
- Datas com fuso (formato ISO) aparecem em UTC.

## O que não foi testado

- Python 3.11 e 3.12 (o `pyproject.toml` aceita a partir do 3.11, mas só o 3.13 foi usado).
- Linux e macOS rodando o programa. Os comandos acima são de PowerShell.
- Logs de um servidor real em uso; só o laboratório, dados sintéticos e uma amostra pública.
- Versões do OpenSSH que usam o processo `sshd-session`, com um servidor de verdade.
- Arquivos grandes perto do limite de 50 MB e várias execuções ao mesmo tempo.

## Laboratório

Servidor SSH próprio em rede isolada, com clientes que simulam uso e ataques:
[lab/README.md](lab/README.md).

## Roadmap

- Logs web (Nginx/Apache): pico de requisições.
- Detecção de ataque lento e distribuído.
- Tirar as contagens do texto da IA, ou validá-las contra o alerta: no experimento, 15 de 24
  respostas erraram uma contagem.
- Parser do log do Firewall do Windows.
- Diagnóstico de segurança do Windows e interface no navegador.
- Dashboard, memória persistente, plugins e voz.

O assistente anterior para Windows (chat, diagnóstico e log do firewall) está na tag
`v0-windows-app`. Visão de longo prazo: [docs/vision.md](docs/vision.md).

## Licença

[MIT](LICENSE).
