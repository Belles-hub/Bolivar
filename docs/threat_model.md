# Modelo de ameaças do Bolívar Trask

Ameaças ao **próprio Bolívar**, não ao servidor que gerou o log. Versão parcial: será revisada
na Etapa 5.

**O que protegemos:** a chave da API, os dados do log (IPs e usuários) e a confiança da pessoa
nos alertas.

**Em quem não confiamos:** no conteúdo do log (o atacante escreve parte dele) e nas respostas
da IA.

| Ameaça | Mitigação | O que sobra |
|---|---|---|
| Prompt injection no log | Dados separados das instruções; anonimizador troca o nome de usuário; resposta validada | Com `--no-anonymize`, o texto chega à IA, que pode ser influenciada |
| IA inventa dados | Só pode citar linhas enviadas e técnicas de uma lista fixa | O texto livre não é verificado |
| IA tenta reduzir a gravidade | A prioridade vem da regra; discordância é só marcada | A pessoa pode acreditar na sugestão |
| Usuário malicioso imita `from <ip>` | O leitor usa o IP escrito pelo servidor, no fim da linha | |
| Texto do log altera o terminal | Caracteres de controle são mostrados como texto | |
| Vazamento da chave | Só variável de ambiente; `.env` fora do Git; sem redirecionamento; erros sem eco | Quem acessa o computador lê o `.env` |
| Dados saem sem querer | IA desligada por padrão; mostra o envio e pede S/N; anonimizador ligado | `--yes` dispensa a pergunta |
| Dados sensíveis na auditoria | Só valores de listas fixas, números e apelidos | |
| Ação indevida | Ações são só propostas; não há código que execute comandos | |
| Arquivo enorme ou malformado | Limites de tamanho de arquivo, linha, envio, resposta e tentativas | O tempo limite vale por operação de rede, não para o total |
| Arquivo de regras malicioso | `yaml.safe_load` e conferência de campos | |

## Risco residual aceito: atacante influenciando a sugestão de falso positivo

Parte do texto que a IA lê é escrita pelo atacante (o nome de usuário). Um texto desses pode
levar a IA a sugerir prioridade menor que a da regra, e a explicação é mostrada com a marca
"possível falso positivo, revise (sugestão não verificada da IA)". A validação não bloqueia isso.

- **Impacto:** uma pessoa pode tratar um ataque real como alarme falso.
- **Reduz o risco:** a prioridade e a ordem continuam as da regra; a marca diz que não foi
  verificada; o anonimizador, ligado por padrão, não envia o nome de usuário.
- **Aumenta o risco:** `--no-anonymize`, ou incluir em `system_accounts` um nome que o atacante use.
- **O que fazer:** nunca fechar um alerta só pela sugestão; conferir as linhas citadas.

## Limite principal: a validação não conhece a verdade

A validação confere **formato** e **coerência** com o que foi enviado. Ela **não** confere se a
explicação é verdadeira. Uma resposta bem formada pode dizer "não há ameaça", errar a causa ou
sugerir um falso positivo que não existe, e vai ser mostrada. Um prompt injection que consiga
esse tipo de resposta passa.

Por isso: a explicação é uma opinião; a prova são as linhas do log; a prioridade é a da regra.

## Laboratório: ressalvas do isolamento

O laboratório usa uma rede Docker `internal: true`, sem porta publicada. Um teste de dentro dela
não alcançou a internet nem resolveu nomes externos. Ressalvas:

- **Não houve captura de tráfego na execução original do laboratório.** O isolamento foi testado
  depois, em outra execução com a mesma configuração.
- **O gateway da rede do Docker (`172.30.50.1`, na máquina virtual) responde.** As portas 22, 80,
  135, 445 e 2375 recusaram a conexão; as demais não foram testadas.
- A construção das imagens baixa pacotes da internet.

## Fora deste modelo

- Log adulterado por quem já controla o servidor: eventos podem ser forjados ou apagados.
- Auditoria não tem proteção contra alteração por quem tem acesso ao arquivo.
- O que o provedor de IA faz com os dados recebidos depende dos termos dele.
