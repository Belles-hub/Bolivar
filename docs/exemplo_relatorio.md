# Relatório de triagem do Bolívar Trask

Contém IPs e nomes de usuário reais do log analisado. Revise antes de compartilhar.

- Arquivo analisado: auth\_sample.log
- Exemplo gerado sem IA a partir de dados sintéticos (`data/samples/auth_sample.log`)
- Linhas: 36 | tentativas de login: 20 | outras: 14 | não reconhecidas: 0
- Alertas: 3

| Alerta | Prioridade | Regra | IP | Falhas |
|---|---|---|---|---|
| 3 | alto | Login bem-sucedido após várias falhas | 203.0.113.45 | 6 |
| 1 | moderado | Força bruta no SSH | 198.51.100.23 | 8 |
| 2 | moderado | Força bruta no SSH | 203.0.113.45 | 6 |

## Alerta 3: Login bem-sucedido após várias falhas

- Prioridade (pela regra): **alto**
- IP: 203.0.113.45
- Falhas: 6, de 28/11/2026 11:02:30 a 28/11/2026 11:02:43
- Usuários: deploy
- Relacionado (pela regra): o mesmo IP também aparece no alerta 2 (Força bruta no SSH)

**Evidências** (número da linha no arquivo)

```text
25: Nov 28 11:02:30 lab sshd[1200]: Failed password for deploy from 203.0.113.45 port 41000 ssh2
26: Nov 28 11:02:32 lab sshd[1201]: Failed password for deploy from 203.0.113.45 port 41002 ssh2
27: Nov 28 11:02:34 lab sshd[1202]: Failed password for deploy from 203.0.113.45 port 41004 ssh2
28: Nov 28 11:02:36 lab sshd[1203]: Failed password for deploy from 203.0.113.45 port 41006 ssh2
29: Nov 28 11:02:38 lab sshd[1204]: Failed password for deploy from 203.0.113.45 port 41008 ssh2
30: Nov 28 11:02:40 lab sshd[1205]: Failed password for deploy from 203.0.113.45 port 41010 ssh2
31: Nov 28 11:02:43 lab sshd[1206]: Accepted password for deploy from 203.0.113.45 port 41012 ssh2
```

**Ações propostas** (nada é executado por este programa)

- nível 3, `bloquear_ip`: 203.0.113.45 (origem do alerta: Login bem-sucedido após várias falhas)
- nível 3, `trocar_senha`: deploy (a senha pode ter sido descoberta)

## Alerta 1: Força bruta no SSH

- Prioridade (pela regra): **moderado**
- IP: 198.51.100.23
- Falhas: 8, de 28/11/2026 10:14:02 a 28/11/2026 10:14:16
- Usuários: admin, root, test, oracle, postgres

**Evidências** (número da linha no arquivo)

```text
14: Nov 28 10:14:02 lab sshd[1100]: Failed password for invalid user admin from 198.51.100.23 port 40100 ssh2
15: Nov 28 10:14:04 lab sshd[1101]: Failed password for root from 198.51.100.23 port 40102 ssh2
17: Nov 28 10:14:06 lab sshd[1102]: Failed password for invalid user test from 198.51.100.23 port 40104 ssh2
18: Nov 28 10:14:08 lab sshd[1103]: Failed password for root from 198.51.100.23 port 40106 ssh2
19: Nov 28 10:14:10 lab sshd[1104]: Failed password for invalid user oracle from 198.51.100.23 port 40108 ssh2
20: Nov 28 10:14:12 lab sshd[1105]: Failed password for root from 198.51.100.23 port 40110 ssh2
21: Nov 28 10:14:14 lab sshd[1106]: Failed password for invalid user postgres from 198.51.100.23 port 40112 ssh2
22: Nov 28 10:14:16 lab sshd[1107]: Failed password for root from 198.51.100.23 port 40114 ssh2
```

**Ações propostas** (nada é executado por este programa)

- nível 3, `bloquear_ip`: 198.51.100.23 (origem do alerta: Força bruta no SSH)

## Alerta 2: Força bruta no SSH

- Prioridade (pela regra): **moderado**
- IP: 203.0.113.45
- Falhas: 6, de 28/11/2026 11:02:30 a 28/11/2026 11:02:40
- Usuários: deploy
- Relacionado (pela regra): o mesmo IP teve login bem-sucedido no alerta 3

**Evidências** (número da linha no arquivo)

```text
25: Nov 28 11:02:30 lab sshd[1200]: Failed password for deploy from 203.0.113.45 port 41000 ssh2
26: Nov 28 11:02:32 lab sshd[1201]: Failed password for deploy from 203.0.113.45 port 41002 ssh2
27: Nov 28 11:02:34 lab sshd[1202]: Failed password for deploy from 203.0.113.45 port 41004 ssh2
28: Nov 28 11:02:36 lab sshd[1203]: Failed password for deploy from 203.0.113.45 port 41006 ssh2
29: Nov 28 11:02:38 lab sshd[1204]: Failed password for deploy from 203.0.113.45 port 41008 ssh2
30: Nov 28 11:02:40 lab sshd[1205]: Failed password for deploy from 203.0.113.45 port 41010 ssh2
```

**Ações propostas** (nada é executado por este programa)

- nível 3, `bloquear_ip`: 203.0.113.45 (origem do alerta: Força bruta no SSH)

Um alerta é um indício para investigar, não a prova de um ataque.
