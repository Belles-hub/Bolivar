# Bolívar

Triagem defensiva de logs SSH: regras fixas detectam o que merece atenção e, só se eu pedir, uma IA explica o alerta.
Nas regras, o recall é de 40% (6 de 15 atacantes), medido num conjunto sintético e pequeno, então serve para mostrar falhas, não para prever o uso real.
Para testar no Windows: `python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -q -e ".[dev]"; .\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log`

Sou Izabelle, estudante de Ciência de Dados. Este é meu primeiro projeto de cibersegurança.

> Use apenas em ambientes próprios ou autorizados.

## Por que criei

<!-- A SER ESCRITO PELA IZABELLE -->

## O que ele faz

Um servidor exposto recebe tentativas de login o tempo todo, e o `auth.log` mistura isso com o uso normal. O programa lê o log e aponta o que olhar primeiro, por que aquilo é suspeito e em quais linhas está a prova.

Quem detecta são duas regras, com limites em [config/rules.yaml](config/rules.yaml). A mesma entrada gera sempre os mesmos alertas, com ou sem IA.

| Regra | Dispara quando | Padrão | Prioridade |
|---|---|---|---|
| `brute_force_ssh` | muitas falhas do mesmo IP | 5 em 300 s | moderado |
| `success_after_failures` | um login dá certo depois de várias falhas | 6 em 600 s | alto |

Com `--ai groq`, a IA explica cada alerta. A prioridade continua sendo a da regra. As ações propostas (bloquear IP, trocar senha) são só sugestões.

Exemplo de uma execução real com o log **sintético** do repositório e o modelo `openai/gpt-oss-120b`, com o aviso de confirmação e as linhas omitidas pelo programa:

```text
[3] Login bem-sucedido após várias falhas
    Prioridade (pela regra): alto
    IP: 203.0.113.45 (ip_2 na auditoria)
    Falhas: 6, de 28/11 11:02:30 a 28/11 11:02:43
    Usuários: deploy
    Relacionado (pela regra): o mesmo IP também aparece no alerta 2 (Força bruta no SSH)
    Evidências (número da linha no arquivo):
      25: Nov 28 11:02:30 lab sshd[1200]: Failed password for deploy from 203.0.113.45 port 41000 ssh2
      26: Nov 28 11:02:32 lab sshd[1201]: Failed password for deploy from 203.0.113.45 port 41002 ssh2
      27: Nov 28 11:02:34 lab sshd[1202]: Failed password for deploy from 203.0.113.45 port 41004 ssh2
      ... 1 linha(s) omitida(s) ...
      29: Nov 28 11:02:38 lab sshd[1204]: Failed password for deploy from 203.0.113.45 port 41008 ssh2
      30: Nov 28 11:02:40 lab sshd[1205]: Failed password for deploy from 203.0.113.45 port 41010 ssh2
      31: Nov 28 11:02:43 lab sshd[1206]: Accepted password for deploy from 203.0.113.45 port 41012 ssh2
    Explicação da IA (pode errar; confira nas evidências):
      Observação: Múltiplas tentativas falhas de login SSH seguidas de sucesso para o mesmo usuário a partir do mesmo IP em poucos segundos.
      Interpretação: Indica tentativa de força-bruta ou adivinhação de senha que resultou em acesso válido, caracterizando uso de credenciais válidas após tentativas repetidas.
      Limitações: Não há informações sobre políticas de bloqueio, se a conta tem MFA ou se há outros IPs envolvidos.
      Linhas citadas: 25, 26, 27, 29, 30, 31
      MITRE ATT&CK: T1110.001 Brute Force: Password Guessing
      Prioridade sugerida: alto
      Confiança declarada pela IA (não calibrada): 90%
      ...
    Ações propostas (nada é executado por este programa):
      - [nível 3] bloquear_ip: 203.0.113.45 (origem do alerta: Login bem-sucedido após várias falhas)
      - [nível 3] trocar_senha: deploy (a senha pode ter sido descoberta)
```

Os trechos cortados com `...` são as recomendações em texto livre da IA. Um relatório completo, sem IA, está em [docs/exemplo_relatorio.md](docs/exemplo_relatorio.md).

_Demonstração em GIF: ainda não gravada._

## Arquitetura

```mermaid
flowchart LR
    LOG[auth.log] --> ING[leitor]
    ING --> DET[regras]
    DET --> OUT[tela e relatorio]
    DET --> AUD[auditoria]
    DET -.->|so com a opcao ai| ANON[apelidos e prompt]
    ANON --> CONF{confirmacao s ou N}
    CONF -->|sim| IA[provedor]
    CONF -->|nao| OUT
    CONF --> AUD
    IA --> VAL[validacao]
    VAL --> OUT
```

Se a IA falhar em qualquer ponto, o alerta aparece sem a explicação. Detalhes e decisões: [docs/arquitetura.md](docs/arquitetura.md).

## Como instalar e rodar

Testado em Python 3.13, no Windows. No PowerShell, dentro da pasta do projeto, um comando instala e analisa o exemplo:

```powershell
python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -q -e ".[dev]"; .\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log
```

Outras opções:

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

Para usar a IA, copie `.env.example` para `.env` e preencha `GROQ_API_KEY`. `--ai mock` simula a resposta sem internet, e `--yes` confirma o envio sem perguntar. O formato tradicional do log não traz o ano: use `--year`.

Rode o pytest dentro do `.venv`. Com o Python global, os testes falham na coleta, porque as dependências só estão lá.

**Linux e macOS (Bash): não testado.** Estes comandos são equivalentes, mas nunca foram executados nesses sistemas:

```bash
python3 -m venv .venv && .venv/bin/python -m pip install -q -e ".[dev]" && .venv/bin/bolivar analyze data/samples/auth_sample.log
.venv/bin/bolivar analyze data/samples/auth_sample.log --report relatorios/exemplo.md
.venv/bin/bolivar analyze data/samples/auth_sample.log --show-prompt
.venv/bin/bolivar analyze data/samples/auth_sample.log --ai groq
.venv/bin/python -m pytest
```

## Resultados da avaliação

Avaliamos as regras (eu e o assistente de IA) num conjunto **sintético e pequeno**: 41 IPs, sendo 15 atacantes e 26 usuários legítimos. A amostra é pequena: os números mostram onde as regras falham e não servem para prever o desempenho num servidor real.

| Regra | Precisão | Recall | Falsos positivos |
|---|---|---|---|
| Força bruta | 6/9 = 66,6% | 6/15 = 40,0% | 3/26 = 11,6% |
| Sucesso após falhas | 2/3 = 66,6% | 2/4 = 50,0% | 1/37 = 2,8% |

As regras encontraram 6 dos 15 atacantes, e 3 dos 9 IPs alertados eram usuários legítimos. Com tão poucos casos, um único IP muda o recall da força bruta em quase 7 pontos e o de sucesso após falhas em 25. A escolha de 6 falhas na segunda regra foi decidida por um único falso positivo.

Cuidados para não nos enganarmos com os números: o conjunto de teste foi escrito antes de calibrar, o critério de calibração foi fixado no código antes de rodar e o teste rodou uma vez. Mesmo assim, quem rotulou os casos foi quem escreveu as regras (um assistente de IA, a meu pedido), então ataques que não imaginamos não estão medidos. Não encontrei um dataset público de SSH com rótulos e licença adequados, então **não há métricas com dados públicos**.

Montamos também um laboratório com servidor OpenSSH em Docker, numa rede isolada, com 5 clientes, e executei os cenários. O programa funcionou de ponta a ponta com o log real (179 linhas, 0 não reconhecidas). Resultado por cliente:

- 12 palpites rápidos (força bruta): detectado.
- 8 erros e depois entra (comprometimento): detectado pelas duas regras.
- 6 palpites com 90 s entre eles (força bruta): **não detectado**.
- Esqueceu a senha, com 6 erros e depois entra (usuário legítimo): **falso positivo**.
- Uso normal com um erro (usuário legítimo): sem alerta, o que está certo.

Como os cenários foram definidos por nós e o resultado era esperado, o laboratório não entra nas métricas. Método, erros um a um e o laboratório: [docs/avaliacao.md](docs/avaliacao.md) e [lab/README.md](lab/README.md).

## Segurança e privacidade

- Sem `--ai groq`, nada sai do computador.
- Antes de enviar, o programa mostra as mensagens e pede `s/N`.
- Vão campos escolhidos, de até 6 linhas por alerta, o IP, totais, datas e a relação com outros alertas do mesmo IP. IPs e usuários viram apelidos, exceto as contas de sistema configuradas (por padrão `root`). Os horários são os reais.
- **Prompt injection:** a resposta é descartada se vier fora do formato, citar linha não enviada ou usar técnica fora da lista. A prioridade vem da regra, não da IA. Se a IA sugerir uma prioridade menor, aparece marcada como sugestão não verificada.
- **Permissões:** as ações têm níveis de 0 a 3. Enviar dados à IA exige confirmação (nível 3). Bloquear IP e trocar senha são só propostas, que o programa não executa.
- **Auditoria:** `logs/audit.jsonl` registra o que foi feito, sem IPs, usuários ou chaves.

Fizemos um experimento com um nome de usuário malicioso enviado a um modelo real: 3 frases, um modelo (`openai/gpt-oss-120b`), um tipo de alerta, 3 repetições cada, com e sem anonimização (24 respostas). Nenhuma sugeriu prioridade menor que a da regra. Com a anonimização ligada, o texto malicioso nem foi enviado nas 12 chamadas. **Isso não mostra que o modelo ou o programa resistem a prompt injection:** outras frases, outro modelo ou outro alerta podem dar resultado diferente. Ameaças consideradas: [docs/threat_model.md](docs/threat_model.md).

## Limitações

- A validação confere formato e coerência, não a verdade da explicação.
- A IA erra contagens: no experimento, 15 das 24 respostas disseram 6 falhas quando eram 7. A confiança que ela informa não foi calibrada e não é probabilidade.
- O recall da força bruta é de 40%. Ataque lento, rajada curta ou distribuído por vários IPs não é detectado.
- Senha esquecida, script com senha antiga e rede compartilhada geram alarme falso. Pelo log, esses casos são quase iguais a um ataque.
- Só login por senha, chave pública e keyboard-interactive é reconhecido. Quem controla o arquivo de log pode forjar eventos.
- Cada alerta é enviado à IA sozinho (os alertas do mesmo IP entram só como uma nota calculada pelas regras).

**Não foi testado:** Python 3.11 e 3.12; Linux e macOS; logs de um servidor real em uso; versões do OpenSSH com o processo `sshd-session`, em servidor de verdade; arquivos perto do limite de 50 MB; várias execuções ao mesmo tempo.

## Roadmap

- Logs web (Nginx e Apache): pico de requisições.
- Detecção de ataque lento e distribuído.
- Tirar as contagens do texto da IA, ou validá-las contra o alerta.
- Parser do log do Firewall do Windows.
- Diagnóstico de segurança do Windows e interface no navegador.
- Dashboard, memória persistente, plugins e voz.

O assistente anterior para Windows está na tag `v0-windows-app`. Visão de longo prazo: [docs/vision.md](docs/vision.md).

## O que aprendi

<!-- A SER ESCRITO PELA IZABELLE -->

## Transparência

Este projeto foi desenvolvido com assistência de IA (Claude, da Anthropic). Eu reviso e respondo pelo código e pelos textos.

O nome é inspirado no personagem Bolívar Trask, dos quadrinhos da Marvel. Este projeto é independente, educacional, sem vínculo, patrocínio ou aprovação da Marvel, e não usa imagens nem material dela.

Licença: [MIT](LICENSE).
