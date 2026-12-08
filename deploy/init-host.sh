#!/bin/sh
# Prépare l'hôte pour docker-compose.yml (Linux, à lancer en root depuis la
# racine du projet). Idempotent : ne remplace rien de ce qui existe déjà.
#
#   - groupes vault-public (10010) et vault-secure (10011), mêmes gid que dans
#     l'image : y ajouter les comptes des utilisateurs de chaque niveau ;
#   - ./work/public et ./work/secure : propriétaire 10001 (compte du serveur
#     dans le conteneur), groupe du niveau, mode 2770 ;
#   - ./config : schéma, data.xml et diagramme.drawio initiaux (exemples si
#     absents ; seul celui du format choisi dans .env sert) ;
#   - ./secrets : mot de passe du premier admin et certificat TLS autosigné
#     si absents (à remplacer par un vrai certificat).
set -eu

SERVER_UID=10001
PUBLIC_GID=10010
SECURE_GID=10011

[ "$(id -u)" -eq 0 ] || { echo "à lancer en root (sudo $0)" >&2; exit 1; }
[ -f docker-compose.yml ] || { echo "à lancer depuis la racine du projet" >&2; exit 1; }

ensure_group() { # nom gid
    if getent group "$1" >/dev/null; then
        cur=$(getent group "$1" | cut -d: -f3)
        [ "$cur" = "$2" ] || { echo "le groupe $1 existe avec le gid $cur (attendu $2)" >&2; exit 1; }
    elif getent group "$2" >/dev/null; then
        echo "le gid $2 est déjà pris par $(getent group "$2" | cut -d: -f1)" >&2; exit 1
    else
        groupadd --gid "$2" "$1"
        echo "groupe $1 ($2) créé"
    fi
}
ensure_group vault-public "$PUBLIC_GID"
ensure_group vault-secure "$SECURE_GID"

for lv in public:$PUBLIC_GID secure:$SECURE_GID; do
    dir=work/${lv%%:*}
    mkdir -p "$dir"
    chown "$SERVER_UID:${lv#*:}" "$dir"
    chmod 2770 "$dir"
done
chmod 0711 work

mkdir -p config
[ -f config/schema.xsd ] || cp examples/catalog.xsd config/schema.xsd
[ -f config/data.xml ] || cp examples/data.xml config/data.xml
[ -f config/diagramme.drawio ] || cp examples/diagramme.drawio config/diagramme.drawio
chown -R "root:$SERVER_UID" config
chmod 0750 config
chmod 0640 config/*

mkdir -p secrets
if [ ! -f secrets/admin_password ]; then
    (umask 077; head -c 24 /dev/urandom | base64 > secrets/admin_password)
    echo "mot de passe du premier admin généré : secrets/admin_password"
fi
if [ ! -f secrets/tls.key ]; then
    openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=$(hostname -f)" \
        -keyout secrets/tls.key -out secrets/tls.crt 2>/dev/null
    echo "certificat autosigné créé : à remplacer par un certificat de confiance"
fi
chown -R "root:$SERVER_UID" secrets
chmod 0750 secrets
chmod 0640 secrets/*

cat <<EOF
Prêt. Étapes suivantes :
  1. ajouter les utilisateurs aux groupes :  usermod -aG vault-public <compte>  /  usermod -aG vault-secure <compte>
  2. démarrer :                              docker compose up -d
  3. se connecter en « admin » avec le mot de passe de secrets/admin_password, puis le changer
EOF
