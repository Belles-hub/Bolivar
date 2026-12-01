# Arquitetura

A decisão central: **quem detecta é a regra; a IA só explica.** A mesma entrada gera sempre os
mesmos alertas, com ou sem IA.

```mermaid
flowchart TD
    LOG["auth.log<br/>(entrada não confiável)"] --> ING["ingestion<br/>leitor estrito"]
    ING --> DET["detection<br/>regras do rules.yaml"]
    DET --> OUT["reports<br/>tela e Markdown"]
    DET --> PROP["permissions<br/>propostas (não executadas)"]
    PROP --> OUT
    DET -. "só com --ai" .-> PRE["analysis<br/>anonimiza e monta o prompt"]
    PRE --> CONF{"confirmação s/N"}
    CONF -- sim --> PROV["providers<br/>Groq ou Mock"]
    CONF -- não --> OUT
    PROV --> VAL["analysis<br/>validação da resposta"]
    VAL -- aceita --> OUT
    VAL -- recusada --> OUT
    DET --> AUD["audit<br/>JSON Lines sem dados reais"]
    CONF --> AUD
    PROV --> AUD
```

Se a IA falhar em qualquer ponto, o alerta chega à tela sem a explicação.

## Módulos

| Módulo | Responsabilidade |
|---|---|
| `bolivar/ingestion` | transforma linhas em eventos; limites de tamanho |
| `bolivar/detection` | regras, prioridade base e alertas relacionados do mesmo IP |
| `bolivar/analysis` | apelidos, prompt, validação (Pydantic), técnicas MITRE |
| `bolivar/providers` | `BaseProvider`, `MockProvider`, `GroqProvider` |
| `bolivar/permissions` | níveis 0 a 3, confirmação e propostas |
| `bolivar/audit` | registro sem campo de texto livre |
| `bolivar/reports` | texto do terminal e relatório Markdown |
| `bolivar/evaluation` | métricas e calibração |
| `bolivar/cli.py` | liga as partes |

## Decisões

| Decisão | Motivo | Custo |
|---|---|---|
| Regras antes da IA | resultado reproduzível e testável | só acha o que a regra descreve |
| IA desligada por padrão | nenhum dado sai sem pedido | precisa de `--ai` |
| Prioridade vem da regra | texto do atacante não a muda | alarme falso continua com prioridade alta |
| Enviar campos, não linhas | menos dados fora do computador | a IA tem menos contexto |
| Apelidos no envio e na auditoria | IPs e usuários não ficam expostos | apelidos valem só numa execução |
| Biblioteca padrão para a API | menos dependências | tempo limite por operação, não total |

## Para crescer

- Outro formato de log: um módulo em `ingestion` que devolva eventos.
- Outro modelo de IA: uma classe que implemente `BaseProvider.complete`.
- Outra regra: uma função em `detection/rules.py`, com prioridade, técnicas permitidas e testes.
