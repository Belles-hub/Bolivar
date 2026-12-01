# Laboratório isolado

Um servidor SSH próprio e clientes que simulam logins contra **ele e mais nada**.
Precisa do Docker Desktop aberto. A construção das imagens baixa pacotes da internet; depois,
os contêineres rodam em uma rede sem saída e sem porta publicada no computador.

Na pasta do projeto (PowerShell):

```powershell
docker compose -f lab/docker-compose.yml up --build -d
# o cliente "lento" leva cerca de 9 minutos
docker compose -f lab/docker-compose.yml wait atacante invasor lento esquecido usuario
New-Item -ItemType Directory -Force lab\out | Out-Null
docker compose -f lab/docker-compose.yml cp servidor:/var/log/auth.log lab/out/auth.log
docker compose -f lab/docker-compose.yml down
.\.venv\Scripts\bolivar.exe analyze lab\out\auth.log
```

Na saída do último comando, `não reconhecidas` deve ser **0**. Os rótulos estão em
[rotulos.yaml](rotulos.yaml).

`lab/out/` fica fora do Git. As senhas do laboratório são descartáveis.
