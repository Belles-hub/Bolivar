# Bolívar Trask

Assistente de triagem **defensiva** de logs. Ele lê logs de um laboratório controlado pelo
próprio usuário, detecta comportamento suspeito com regras fixas e, nas próximas etapas,
usará IA só para explicar e priorizar os alertas, com evidências e sob controle humano.

Use apenas em ambientes próprios ou autorizados.

## Como está

| Etapa | Conteúdo | Situação |
|---|---|---|
| 1 | Leitor de `auth.log`, força bruta e sucesso após falhas, CLI | pronta |
| 2 | Providers de IA, saída validada, MITRE ATT&CK | a fazer |
| 3 | Permissões, confirmação humana, auditoria | a fazer |
| 4 | Laboratório Docker, dados rotulados, avaliação | a fazer |
| 5 | Relatório Markdown, threat model, diagrama | a fazer |

Nesta etapa **não há IA**: nada é enviado para fora do computador e nada é executado.

## Como rodar (Windows, PowerShell)

Requer Python 3.11 ou mais novo.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\bolivar.exe analyze data\samples\auth_sample.log --rules config\rules.yaml
```

O formato tradicional do `auth.log` não informa o ano; use `--year 2025` para logs antigos.

Testes: `.\.venv\Scripts\python.exe -m pytest`

## Regras

Os limites ficam em [config/rules.yaml](config/rules.yaml).

| Regra | Dispara quando | Padrão |
|---|---|---|
| `brute_force_ssh` | muitas falhas de login do mesmo IP em pouco tempo | 5 em 60 s |
| `success_after_failures` | um login dá certo depois de várias falhas do mesmo IP | 5 em 600 s |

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
- o arquivo de regras é lido com `yaml.safe_load`, que não executa código.

## Limitações

- Quem consegue escrever no próprio arquivo de log consegue forjar eventos.
- Um ataque lento (poucas tentativas por janela) ou espalhado por vários IPs não é detectado.
- Só são reconhecidos os métodos de login por senha, chave pública e keyboard-interactive.
- Ainda não foi testado com logs reais, só com o exemplo sintético.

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
