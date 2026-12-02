# Bolívar

Triagem defensiva de logs SSH: regras fixas detectam o que merece atenção e, só se você pedir, uma IA explica o alerta.

Nas regras, o recall da força bruta é de 40% (6 de 15 atacantes). A medição usa um conjunto **sintético e pequeno** (41 IPs); como a amostra é pequena, um único IP muda o recall em 7 a 25 pontos percentuais. Serve para mostrar falhas, não para prever o uso real.

A IA não detecta, não muda a prioridade e não executa ações. Use apenas em ambientes próprios ou autorizados.

```powershell
python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -q -e ".[dev]"; .\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log
```

## O que faz

Lê um `auth.log`, aponta o que olhar primeiro e em quais linhas está a prova. Execução real com o log **sintético** do repositório e `--ai groq` (alerta 3 inteiro, copiado de [docs/demo/saida_real.txt](docs/demo/saida_real.txt); a linha com `...` é um corte do próprio programa):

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
      Observação: Várias tentativas de login falhas (linhas 25,26,27,29,30) seguidas de um login bem‑sucedido (linha 31) para o mesmo usuário a partir do IP 203.0.113.45 em 13 s.
      Interpretação: Indício de tentativa de força‑bruta ou adivinhação de senha que culminou em acesso válido ao serviço SSH.
      Limitações: Não há detalhes sobre a origem do IP, senhas usadas ou se o usuário tem privilégios elevados.
      Linhas citadas: 25, 26, 27, 29, 30, 31
      MITRE ATT&CK: T1078 Valid Accounts
      Prioridade sugerida: alto
      Confiança declarada pela IA (não calibrada): 85%
      Recomendação: Aplicar política de bloqueio após N falhas, habilitar MFA para SSH, revisar credenciais do usuário e limitar tentativas por IP.
      Próximo passo: Correlacionar com o alerta de força‑bruta mencionado, analisar outros eventos do IP 203.0.113.45 e considerar bloqueio temporário ou lista negra.
    Ações propostas (nada é executado por este programa):
      - [nível 3] bloquear_ip: 203.0.113.45 (origem do alerta: Login bem-sucedido após várias falhas)
      - [nível 3] trocar_senha: deploy (a senha pode ter sido descoberta)
```

Repare que a IA cita 5 linhas de falha, mas o alerta tem 6 (campo 'Falhas', calculado pela regra): a linha 28 não foi enviada à IA, porque só vão até 6 linhas por alerta (a tela a omite pelo mesmo critério). Ela descreve o que recebeu. Confira sempre pelas evidências e pelos números da regra.

Página de demonstração, com a saída gravada de uma execução real (log sintético, não é ao vivo): [docs/demo/index.html](docs/demo/index.html).

![Saída do Bolívar com 3 alertas sobre o log sintético de exemplo, sem IA](docs/demo/captura.png)

Execução sem IA no log sintético do repositório: a detecção vem só das regras.

Duas regras (`brute_force_ssh`: 5 falhas em 300 s; `success_after_failures`: login aceito após 6 falhas em 600 s). A mesma entrada gera sempre os mesmos alertas, com ou sem IA. Limites e detalhes: [docs/configuracao.md](docs/configuracao.md).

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

Módulos e decisões: [docs/arquitetura.md](docs/arquitetura.md).

## Instalação

Testado em Python 3.13 no Windows (comando acima, no PowerShell, na pasta do projeto) e em um contêiner Docker Linux (imagem `python:3.13`: testes e análise do log de exemplo, sem IA). O comando abaixo, com ambiente virtual, e o macOS **não foram testados**:

```bash
python3 -m venv .venv && .venv/bin/python -m pip install -q -e ".[dev]" && .venv/bin/bolivar analyze data/samples/auth_sample.log
```

Opções da CLI, permissões (níveis 0 a 3) e testes: [docs/cli.md](docs/cli.md). Parâmetros do `settings.yaml` e da chave `GROQ_API_KEY`: [docs/configuracao.md](docs/configuracao.md).

## Teste com o seu próprio log

A página de demonstração é uma gravação com log sintético: ela não analisa logs novos. Para analisar outro arquivo, rode o programa no seu computador, em um log **seu ou de um ambiente que você está autorizado a analisar**:

```powershell
.\.venv\Scripts\bolivar.exe analyze caminho\do\seu_auth.log
```

- Sem `--ai`, nada sai do seu computador.
- Com `--ai groq`, o programa mostra o que será enviado (IPs e usuários como apelidos) e pede confirmação antes. Para isso, copie `.env.example` para `.env` e preencha `GROQ_API_KEY` (no PowerShell: `Copy-Item .env.example .env`).
- Se o log não tiver o ano, use `--year 2026`.
- Só o formato `auth.log` do OpenSSH em Linux foi testado. Logs do Windows não são lidos.
- Para gerar um log real sem usar servidor de ninguém, use o laboratório em Docker: [lab/README.md](lab/README.md).

## Resultados

Conjunto de teste **sintético**: 41 IPs (15 atacantes, 26 legítimos). Limites calibrados em outro conjunto (30 IPs); teste executado uma vez.

| Regra | Precisão | Recall | Falsos positivos |
|---|---|---|---|
| `brute_force_ssh` | 6/9 = 66,6% | 6/15 = 40,0% | 3/26 = 11,6% |
| `success_after_failures` | 2/3 = 66,6% | 2/4 = 50,0% | 1/37 = 2,8% |

Percentuais arredondados de forma conservadora: precisão e recall para baixo, falsos positivos para cima, para nunca favorecer o detector.

Casos rotulados por quem escreveu as regras (um assistente de IA, a pedido da autora): há viés. Não há métricas com dados públicos. O laboratório em Docker e o experimento de prompt injection (que **não** demonstra resistência) estão em [docs/avaliacao.md](docs/avaliacao.md) e [lab/README.md](lab/README.md).

## Limitações

- O recall da força bruta é de 40%. Ataque lento, rajada curta ou distribuído por vários IPs não é detectado.
- Senha esquecida, script com senha antiga e rede compartilhada geram alarme falso.
- A validação da IA confere formato, não a verdade: 15 de 24 respostas erraram uma contagem (medido antes de o programa enviar a duração e separar falhas de sucessos). Depois dos ajustes, a execução gravada não mostrou contagem errada, mas é uma única execução e o modelo não é determinístico: a contagem pode errar de novo.
- Quem controla o arquivo de log pode forjar eventos.

**Não foi testado:** Python 3.11 e 3.12; Linux fora de contêiner; macOS; logs de servidor real em uso; OpenSSH com `sshd-session` em servidor de verdade; arquivos perto de 50 MB; execuções simultâneas.

## Uso de IA

A IA só explica, em texto, alertas que as regras já geraram. Fica desligada por padrão: sem `--ai groq`, nada sai do computador. Antes de enviar, o programa mostra o conteúdo e pede confirmação; IPs e usuários vão como apelidos, e a resposta é validada. Os dados vão a um serviço externo (Groq). Detalhes (o que é enviado, prompt injection, validação, auditoria, privacidade): [docs/ia.md](docs/ia.md).

## Sobre este projeto

Faço tecnólogo em Desenvolvimento de Sistemas e quero atuar em cibersegurança. Escolhi logs de SSH porque é um problema pequeno e concreto: dá para reproduzir num laboratório meu, sem tocar em sistema de ninguém, e dá para medir se as regras funcionam. Este é o meu primeiro projeto na área.

Comecei com a ideia de um assistente que fizesse de tudo, com muitos módulos. Percebi que eu não conseguiria terminar, testar nem explicar tudo isso. Cortei para uma coisa só, a triagem de logs de SSH, e guardei a versão antiga na tag `v0-windows-app`.

O mais difícil foi fazer a IA parar de errar as contagens nas explicações. Mesmo depois de acrescentar o campo `duracao_segundos` e regras mais claras no prompt, ainda erra às vezes, então registrei isso como limitação e deixei a validação automática como próximo passo. Também deu trabalho separar o conjunto de calibração do de teste para não inflar os resultados, entender a janela deslizante das regras, e aprender Git (e-mail privado, reescrita de histórico) e Docker para montar o laboratório.

Aprendi que quem detecta deve ser uma regra fixa, e a IA só explica, porque ela erra: em um experimento antes das correções, 15 de 24 respostas tiveram uma contagem errada. Aprendi também a medir de verdade (o recall da força bruta ficou em 40%) e a calibrar e testar em conjuntos separados. Por fim, que um log pode ser forjado e que uma IA que lê logs precisa de proteção contra prompt injection.

Faria uma avaliação com mais casos e dados públicos, e testaria mais cedo. O próximo passo é detectar ataques lentos e distribuídos e validar automaticamente as contagens que a IA escreve.

## Roadmap

- Logs web (Nginx e Apache).
- Detecção de ataque lento e distribuído.
- Tirar as contagens do texto da IA, ou validá-las contra o alerta.
- Correlação por usuário.
- Demonstração interativa no navegador (Pyodide), sem enviar dados a servidor.

Visão de longo prazo: [docs/vision.md](docs/vision.md).

Licença: [MIT](LICENSE).
