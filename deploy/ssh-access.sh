#!/bin/sh
# Ouvre un accès SSH (SFTP seul) à UN dossier de travail, pour des tests depuis
# un poste. À lancer en root sur l'hôte, depuis la racine du projet, après
# deploy/init-host.sh. Une fois par niveau, donc deux liens :
#
#   sudo deploy/ssh-access.sh public <compte> <clé.pub>
#   sudo deploy/ssh-access.sh secure <compte> <clé.pub>
#
# Pour chaque compte :
#   - créé s'il n'existe pas, sans shell (/usr/sbin/nologin) ;
#   - membre du groupe de son niveau, et JAMAIS de l'autre (refus sinon) ;
#   - clé publique ajoutée à ~/.ssh/authorized_keys (pas de mot de passe) ;
#   - sshd : SFTP interne uniquement (pas de shell, pas de redirection de port
#     ni d'agent), démarrage dans work/<niveau>, umask 0007 pour que le
#     serveur (même groupe) puisse lire et remplacer le fichier.
#
# Configuration écrite dans /etc/ssh/sshd_config.d/xmlvault-<compte>.conf,
# validée par « sshd -t » avant rechargement (retirée si elle est refusée).
# Retirer l'accès : sudo deploy/ssh-access.sh revoke <compte>
#
# Limite assumée (accès de test) : pas de chroot. Le compte ne peut rien
# exécuter, mais peut lister ce que les droits Unix laissent lisible ailleurs
# sur l'hôte. Voir SECURITY.md, « Risques résiduels ».
set -eu

PUBLIC_GID=10010
SECURE_GID=10011
SSHD_DIR=/etc/ssh/sshd_config.d

die() { echo "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "à lancer en root (sudo $0)"
[ -f docker-compose.yml ] || die "à lancer depuis la racine du projet"
[ -d "$SSHD_DIR" ] || die "$SSHD_DIR absent : sshd trop ancien ou non installé"
grep -Eqi "^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/" /etc/ssh/sshd_config ||
    die "/etc/ssh/sshd_config n'inclut pas $SSHD_DIR/*.conf"

valid_account() {
    printf '%s' "$1" | grep -Eq '^[a-z_][a-z0-9_-]{0,30}$' || die "nom de compte invalide : $1"
    [ "$1" != root ] || die "refusé : root"
}

reload_sshd() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd
    else
        service ssh reload 2>/dev/null || service sshd reload
    fi
}

if [ "${1:-}" = revoke ]; then
    [ $# -eq 2 ] || die "usage : $0 revoke <compte>"
    valid_account "$2"
    rm -f "$SSHD_DIR/xmlvault-$2.conf"
    sshd -t && reload_sshd
    echo "accès SSH de $2 retiré (le compte et ses groupes sont conservés)"
    exit 0
fi

[ $# -eq 3 ] || die "usage : $0 public|secure <compte> <clé.pub>   ou   $0 revoke <compte>"
level=$1 account=$2 key=$3
case $level in
public) group=vault-public gid=$PUBLIC_GID other=vault-secure ;;
secure) group=vault-secure gid=$SECURE_GID other=vault-public ;;
*) die "niveau inconnu : $level (public ou secure)" ;;
esac
valid_account "$account"
[ -f "$key" ] || die "clé introuvable : $key"
[ "$(grep -cv '^[[:space:]]*\(#\|$\)' "$key")" -eq 1 ] || die "$key doit contenir une seule clé publique"
ssh-keygen -l -f "$key" >/dev/null 2>&1 || die "$key n'est pas une clé publique SSH"
grep -q PRIVATE "$key" && die "$key est une clé PRIVÉE : donner le fichier .pub"

[ "$(getent group "$group" | cut -d: -f3)" = "$gid" ] || die "groupe $group ($gid) absent : lancer deploy/init-host.sh"
workdir=$(pwd -P)/work/$level
[ -d "$workdir" ] || die "$workdir absent : lancer deploy/init-host.sh"
case $workdir in *[!A-Za-z0-9/._-]*) die "chemin non pris en charge par ForceCommand (espaces, caractères spéciaux) : $workdir" ;; esac

if id "$account" >/dev/null 2>&1; then
    id -nG "$account" | tr ' ' '\n' | grep -qx "$other" &&
        die "$account est membre de $other : un compte par niveau, jamais les deux"
    usermod -aG "$group" "$account"
else
    useradd --create-home --shell /usr/sbin/nologin --groups "$group" "$account"
    echo "compte $account créé"
fi

# Le compte doit pouvoir traverser le chemin jusqu'au dossier (init-host.sh met
# work/ en 0711) : on le vérifie plutôt que d'élargir des droits en silence.
su -s /bin/sh "$account" -c "test -r '$workdir' -a -w '$workdir' -a -x '$workdir'" ||
    die "$account ne peut pas accéder à $workdir (droits d'un dossier parent ?)"

home=$(getent passwd "$account" | cut -d: -f6)
install -d -m 0700 -o "$account" -g "$account" "$home/.ssh"
ak=$home/.ssh/authorized_keys
touch "$ak"
keyline=$(grep -v '^[[:space:]]*\(#\|$\)' "$key")
grep -qxF "$keyline" "$ak" || printf '%s\n' "$keyline" >>"$ak"
chown "$account:$account" "$ak"
chmod 0600 "$ak"

conf=$SSHD_DIR/xmlvault-$account.conf
cat >"$conf" <<EOF
# XMLVault : accès SFTP de test au dossier $level (deploy/ssh-access.sh)
Match User $account
    ForceCommand internal-sftp -d $workdir -u 0007
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication yes
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    PermitTunnel no
    X11Forwarding no
    PermitTTY no
Match all
EOF
chmod 0644 "$conf"
if ! sshd -t; then
    rm -f "$conf"
    die "configuration sshd refusée : rien n'a été changé côté sshd"
fi
reload_sshd

cat <<EOF
Accès prêt : $account → $workdir (niveau $level, SFTP seul).
Sur le poste : deploy/pc-link.sh config <hôte> (voir README, « Accès SSH pour les tests »).
Rappel : créer aussi le compte web correspondant dans l'interface d'admin pour valider les modifications.
EOF
