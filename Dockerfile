# Image pour déployer le honeypot sur un serveur (VPS).
#   docker build -t honeypot-ssh .
#   docker run -d --name honeypot -p 22:2222 -v "$PWD/logs:/app/logs" --read-only --cap-drop ALL honeypot-ssh
FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc make libc6-dev libssh-dev openssh-client \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN make clean && make honeypot

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssh-4 openssh-client \
    && rm -rf /var/lib/apt/lists/* && useradd --system --no-create-home honeypot
WORKDIR /app
COPY --from=build /src/honeypot /app/honeypot
# Une clé d'hôte propre à l'image ; elle n'est jamais dans le dépôt
RUN mkdir -p keys logs && ssh-keygen -t ed25519 -f keys/hostkey -N "" -q -C honeypot \
    && chown -R honeypot keys logs
USER honeypot
EXPOSE 2222
CMD ["/app/honeypot", "-p", "2222"]
