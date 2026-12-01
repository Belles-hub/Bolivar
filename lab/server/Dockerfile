FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server rsyslog \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd
# Senhas DESCARTÁVEIS, só do laboratório isolado.
RUN for user in ana bruno deploy; do \
        useradd --create-home "$user" && echo "$user:lab-descartavel-$user" | chpasswd; \
    done
COPY rsyslog.conf /etc/rsyslog.conf
CMD ["sh", "-c", "rsyslogd && exec /usr/sbin/sshd -D"]
