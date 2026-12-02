# Uso de IA: detalhes

**Papel.** A IA só gera uma explicação em texto para um alerta que as regras já produziram. Ela recebe o alerta, devolve um objeto JSON e nada mais. Não detecta, não altera a prioridade (que vem da regra), não executa comandos e não bloqueia nada. Bloquear IP e trocar senha aparecem como propostas, registradas na auditoria como `nao_executado`.

**Habilitação.** Desligada por padrão. Sem `--ai groq`, nada sai do computador. `--ai mock` devolve texto fixo e não usa rede. Parâmetros: [configuracao.md](configuracao.md).

## O que é enviado

Não vão linhas brutas do log. Vão campos escolhidos de cada alerta: regra, prioridade da regra, IP (apelidado), total de falhas, quantas das linhas enviadas são falhas e quantas são sucesso, alertas relacionados do mesmo IP (calculados pelas regras), primeiro e último horário e a duração em segundos (calculada pelas regras), número de usuários distintos, até 6 eventos (linha, horário, resultado, usuário apelidado, se o usuário era inexistente) e a lista de técnicas MITRE permitidas para a regra. Portas, PIDs, nome do servidor e o texto original das linhas não são enviados. Os horários são os reais. `--show-prompt` mostra tudo isso sem enviar.

## Confirmação

Antes de enviar, o programa mostra as mensagens, o destino e o modelo, e pede `s/N`. Só `s` ou `sim` autoriza; qualquer outra resposta, EOF ou Ctrl+C recusa. Se a decisão não puder ser gravada na auditoria, nada é enviado.

## Prompt injection

O log é tratado como entrada não confiável e pode ter texto escrito por quem ataca (por exemplo, um nome de usuário). Medidas:
- as instruções pedem linguagem de possibilidade ("indício", "pode indicar") e proíbem afirmar invasão ou acesso de atacante, porque o log não prova quem fez a tentativa; a obediência não é verificada pelo programa;
- as instruções dizem que o que está entre `<dados_...>` é dado e nunca deve ser obedecido; o sufixo da marca é aleatório a cada execução (`secrets.token_hex`);
- com a anonimização ligada, os nomes de usuário não vão ao modelo (só apelidos);
- a prioridade vem da regra, não da resposta;
- a resposta passa por validação (abaixo).

## Validação da resposta

`bolivar/analysis/schema.py`, Pydantic em modo estrito. A resposta é descartada inteira se:
- não for JSON com exatamente os campos esperados, ou passar de 20.000 caracteres;
- algum texto estiver vazio ou passar de 600 caracteres;
- `evidencias` citar uma linha que não foi enviada;
- `tecnica_mitre` não estiver na lista permitida da regra;
- `confianca` estiver fora de 0 a 1, ou `prioridade` fora da lista.

Se a resposta for recusada ou o provedor falhar, o alerta aparece sem explicação e a execução continua. Erros de rede são repetidos até `max_attempts`. Se a IA sugerir prioridade menor que a da regra, a sugestão aparece marcada como não verificada.

**O que a validação não garante.** Ela confere formato e coerência com os dados enviados, não a verdade do texto. No experimento, 15 de 24 respostas contaram 6 falhas quando eram 7 (medido antes da correção de 01/12/2026; ver [avaliacao.md](avaliacao.md)). A confiança informada pelo modelo não foi calibrada e não é probabilidade.

## Auditoria

`logs/audit.jsonl` registra ação, nível, decisão, resultado, ferramenta e alvo (apelidos), sem IPs, usuários, chaves ou texto livre. Está no `.gitignore`.

## Privacidade

Os dados anonimizados vão a um serviço externo (Groq), e o programa não controla o que ele faz com eles. Com `--no-anonymize`, IPs e usuários reais são enviados, e o programa avisa antes de pedir a confirmação.
