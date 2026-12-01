FROM python:3.12-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass \
    && rm -rf /var/lib/apt/lists/*
COPY simulate.py /lab/simulate.py
ENV BOLIVAR_LAB=1
ENTRYPOINT ["python", "-I", "/lab/simulate.py"]
