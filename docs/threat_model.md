# Modelo de ameaças

Ameaças ao **próprio Bolívar**. Protegemos a chave da API, os dados do log e a confiança nos
alertas. Não confiamos no conteúdo do log (o atacante escreve parte dele) nem na resposta da IA.

| Ameaça | Mitigação | O que sobra |
|---|---|---|
| Prompt injection no log | dados separados das instruções; apelidos; resposta validada | sem anonimização, o texto chega à IA |
| IA inventa dados | só cita linhas enviadas e técnicas de uma lista | o texto livre não é verificado |
| IA reduz a gravidade | prioridade vem da regra; discordância só é marcada | a pessoa pode acreditar |
| Nome de usuário imita `from <ip>` | vale o IP escrito pelo servidor | |
| Texto do log altera terminal ou relatório | controles visíveis; Markdown escapado; links desarmados | |
| Vazamento da chave | variável de ambiente; `.env` fora do Git; sem redirecionamento | quem usa o computador lê o `.env` |
| Dados saem sem querer | IA desligada por padrão; mostra e pede s/N; apelidos | `--yes` dispensa a pergunta |
| Dados sensíveis na auditoria | só valores fixos, números e apelidos | o arquivo pode ser alterado |
| Ação indevida | só propostas; não há código que execute comandos | |
| Entrada enorme ou malformada | limites de arquivo, linha, envio, resposta e tentativas | tempo limite não é total |
| Arquivo sobrescrito pelo relatório | o relatório nunca sobrescreve | o relatório contém IPs e usuários reais |
| Regras maliciosas | `yaml.safe_load` e conferência de campos | |

## Riscos que continuam

**A validação não conhece a verdade.** Ela confere formato e coerência com o que foi enviado, não
se a explicação é verdadeira. Uma explicação bem formada, mas falsa, é mostrada.

**Atacante influenciando a sugestão de falso positivo.** O nome de usuário pode levar a IA a
sugerir prioridade menor, mostrada como "possível falso positivo, revise (sugestão não verificada
da IA)". Nunca feche um alerta só por ela. `--no-anonymize` e nomes em `system_accounts`
aumentam o risco. Em um [experimento pequeno](avaliacao.md) o modelo não obedeceu, o que não
prova que resista.

**Log adulterado.** Quem controla o servidor pode forjar ou apagar eventos.

**Provedor de IA.** O que ele faz com os dados recebidos depende dos termos dele.

## Laboratório: ressalvas do isolamento

Rede Docker `internal: true`, sem porta publicada. Um teste de dentro dela não alcançou a
internet nem resolveu nomes externos. Porém:

- **não houve captura de tráfego na execução original**; o isolamento foi testado depois, em outra
  execução com a mesma configuração;
- **o gateway da rede do Docker (`172.30.50.1`) responde**: as portas 22, 80, 135, 445 e 2375
  recusaram a conexão, e as demais não foram testadas;
- a construção das imagens baixa pacotes da internet.
