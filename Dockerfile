# syntax=docker/dockerfile:1
#
# Image XMLVault. Pour la production, épingler les images de base par
# empreinte (voir SECURITY.md). Empreintes relevées le 2026-11-17 :
#   golang:1.26.11-trixie  sha256:cff05dd6b81c901f2e8249eb6f91c69a60451d0f12c26bfef08e476a85b32d4d
#   debian:trixie-slim     sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
# Exemple : FROM golang:1.26.11-trixie@sha256:cff05dd6… AS build

# --- Construction (cgo : la validation XSD utilise libxml2) -------------------
FROM golang:1.26.11-trixie AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends libxml2-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/xmlvault ./cmd/xmlvault

# --- Exécution ----------------------------------------------------------------
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends git libxml2 \
 && rm -rf /var/lib/apt/lists/* \
 # groupes des dossiers de travail : mêmes gid sur l'hôte (voir deploy/init-host.sh)
 && groupadd --system --gid 10010 vault-public \
 && groupadd --system --gid 10011 vault-secure \
 # compte du serveur : propriétaire de tout /data, membre des deux groupes
 && groupadd --system --gid 10001 xmlvault \
 && useradd --system --uid 10001 --gid xmlvault --groups vault-public,vault-secure \
      --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin xmlvault \
 && mkdir -p /data /config \
 && chown xmlvault:xmlvault /data \
 && chmod 0711 /data

COPY --from=build /out/xmlvault /usr/local/bin/xmlvault
COPY examples/ /usr/share/xmlvault/examples/

ENV XMLVAULT_DATA_DIR=/data \
    XMLVAULT_LISTEN=:8443 \
    XMLVAULT_PUBLIC_GROUP=vault-public \
    XMLVAULT_SECURE_GROUP=vault-secure

# nom seul (sans « :groupe ») : les groupes secondaires vault-public et
# vault-secure sont appliqués au processus
USER xmlvault
VOLUME ["/data"]
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/usr/local/bin/xmlvault", "health"]
ENTRYPOINT ["/usr/local/bin/xmlvault"]
