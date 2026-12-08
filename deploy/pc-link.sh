#!/bin/sh
# Côté poste (macOS ou Linux) : deux liens SSH vers les deux dossiers de
# travail du serveur, ouverts par deploy/ssh-access.sh.
#
#   deploy/pc-link.sh config <hôte> <compte-public> <compte-secure> [clé-privée]
#       ajoute à ~/.ssh/config les alias « xmlvault-public » et « xmlvault-secure »
#   deploy/pc-link.sh ls     public|secure        contenu du dossier distant
#   deploy/pc-link.sh pull   public|secure        copie le fichier dans ~/XMLVault/<niveau>.<ext>
#   deploy/pc-link.sh push   public|secure        renvoie la copie locale (remplacement atomique)
#   deploy/pc-link.sh mount  public|secure        monte le dossier avec sshfs dans ~/XMLVault/<niveau>-ssh
#   deploy/pc-link.sh umount public|secure
#
# Les copies locales portent le nom du niveau (public.drawio, secure.drawio),
# pour ne jamais confondre les deux fichiers dans l'éditeur ; sur le serveur,
# le fichier garde son nom. Variables : XMLVAULT_FILE (nom sur le serveur ;
# par défaut diagramme.drawio s'il existe, sinon data.xml), XMLVAULT_LOCAL
# (défaut ~/XMLVault).
#
# push refuse d'écraser le fichier distant s'il a changé depuis le dernier
# pull (autre éditeur, ou réécriture canonique par le serveur après un
# commit) : refaire pull, reporter ses modifications, puis push. -f force.
set -eu

FILE=${XMLVAULT_FILE:-}
LOCAL=${XMLVAULT_LOCAL:-$HOME/XMLVault}
SSH_CONFIG=$HOME/.ssh/config
BEGIN="# >>> xmlvault (deploy/pc-link.sh) >>>"
END="# <<< xmlvault <<<"

die() { echo "$*" >&2; exit 1; }
usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

case $FILE in */* | .*) die "XMLVAULT_FILE doit être un simple nom de fichier : $FILE" ;; esac

level_arg() {
    case ${1:-} in
    public | secure) ;;
    *) die "niveau attendu : public ou secure" ;;
    esac
}

# sftp en mode batch : s'arrête à la première erreur. Les noms de fichier
# sont fixes (FILE validé ci-dessus), donc sans risque d'injection.
sftp_batch() { # alias, puis commandes sur l'entrée standard
    sftp -q -b - "$1"
}

cmd_config() {
    [ $# -ge 3 ] && [ $# -le 4 ] || usage
    host=$1 pub=$2 sec=$3 identity=${4:-}
    for v in "$host" "$pub" "$sec" "$identity"; do
        case $v in *[[:space:]]* | *\#*) die "valeur invalide : « $v »" ;; esac
    done
    [ -z "$identity" ] || [ -f "$identity" ] || die "clé introuvable : $identity"
    mkdir -p "$HOME/.ssh" && chmod 0700 "$HOME/.ssh"
    touch "$SSH_CONFIG" && chmod 0600 "$SSH_CONFIG"
    tmp=$(mktemp "$SSH_CONFIG.XXXXXX")
    # Retire un ancien bloc xmlvault, puis met le nouveau EN TÊTE : ssh garde
    # la première valeur trouvée, un « Host * » plus bas ne l'écrase donc pas.
    {
        echo "$BEGIN"
        for lv in public secure; do
            if [ $lv = public ]; then user=$pub; else user=$sec; fi
            echo "Host xmlvault-$lv"
            echo "    HostName $host"
            echo "    User $user"
            [ -z "$identity" ] || { echo "    IdentityFile $identity"; echo "    IdentitiesOnly yes"; }
            echo "    ForwardAgent no"
            echo "    ServerAliveInterval 15"
        done
        # Referme la dernière section : sans cela, la suite du fichier (un
        # « Include » global, par exemple) ne s'appliquerait qu'à xmlvault-secure.
        echo "Host *"
        echo "$END"
        echo
        awk -v b="$BEGIN" -v e="$END" '$0==b{skip=1;next} $0==e{skip=0;after=1;next} after&&$0==""{after=0;next} {after=0} !skip' "$SSH_CONFIG"
    } >"$tmp"
    mv "$tmp" "$SSH_CONFIG"
    echo "alias ajoutés à $SSH_CONFIG : xmlvault-public ($pub@$host), xmlvault-secure ($sec@$host)"
    echo "tester : $0 ls public   et   $0 ls secure"
}

cmd_ls() {
    level_arg "${1:-}"
    echo "ls -l" | sftp_batch "xmlvault-$1"
}

# remote_file fixe FILE (nom sur le serveur) si XMLVAULT_FILE ne le donne pas.
remote_file() { # niveau
    [ -z "$FILE" ] || return 0
    if echo 'ls diagramme.drawio' | sftp_batch "xmlvault-$1" >/dev/null 2>&1; then
        FILE=diagramme.drawio
    else
        FILE=data.xml
    fi
}

# local_paths fixe les chemins locaux d'un niveau : la copie à éditer
# ($work, nommée d'après le niveau) et l'état du dernier pull (dans .state/).
local_paths() { # niveau
    case $FILE in *.*) ext=.${FILE##*.} ;; *) ext= ;; esac
    work=$LOCAL/$1$ext
    state=$LOCAL/.state
    base=$state/$1.base
    mkdir -p "$LOCAL" "$state"
    # Ancienne disposition (~/XMLVault/<niveau>/<fichier>) : reprise une fois.
    if [ ! -e "$work" ] && [ -f "$LOCAL/$1/$FILE" ]; then
        mv "$LOCAL/$1/$FILE" "$work"
        [ -f "$LOCAL/$1/.$FILE.base" ] && mv "$LOCAL/$1/.$FILE.base" "$base"
        echo "copie locale déplacée : $LOCAL/$1/$FILE → $work"
        rmdir "$LOCAL/$1" 2>/dev/null || true
    fi
}

cmd_pull() {
    level_arg "${1:-}"
    remote_file "$1"
    local_paths "$1"
    tmp=$state/$1.pull
    printf 'get "%s" "%s"\n' "$FILE" "$tmp" | sftp_batch "xmlvault-$1"
    if [ -f "$work" ] && [ -f "$base" ] && ! cmp -s "$work" "$base"; then
        keep=$LOCAL/$1.local-$(date +%Y%m%d-%H%M%S)$ext
        cp "$work" "$keep"
        echo "modifications locales non envoyées sauvegardées : $keep"
    fi
    cp "$tmp" "$base"
    mv "$tmp" "$work"
    echo "$1 : $work  (serveur : $FILE)"
}

cmd_push() {
    force=0
    [ "${1:-}" = -f ] && { force=1; shift; }
    level_arg "${1:-}"
    remote_file "$1"
    local_paths "$1"
    [ -f "$work" ] || die "$work absent : faire d'abord « $0 pull $1 »"
    if [ $force -eq 0 ]; then
        [ -f "$base" ] || die "pas de pull connu pour $1 : faire pull, ou push -f"
        remote=$state/$1.remote
        printf 'get "%s" "%s"\n' "$FILE" "$remote" | sftp_batch "xmlvault-$1"
        if ! cmp -s "$remote" "$base"; then
            rm -f "$remote"
            die "le fichier distant a changé depuis le dernier pull : refaire pull (vos modifications seront sauvegardées), ou push -f"
        fi
        rm -f "$remote"
    fi
    # Envoi sous un nom temporaire puis renommage : le serveur ne voit jamais
    # un fichier à moitié écrit (sftp « rename » utilise posix-rename,
    # qui remplace la cible).
    tmpname=.$FILE.upload-$$
    # chmod : sftp reprend le mode local (souvent 0644 → 0640 avec l'umask du
    # serveur) ; 0660 laisse les autres membres du groupe modifier le fichier.
    printf 'put "%s" "%s"\nchmod 660 "%s"\nrename "%s" "%s"\n' "$work" "$tmpname" "$tmpname" "$tmpname" "$FILE" |
        sftp_batch "xmlvault-$1" || {
        printf 'rm "%s"\n' "$tmpname" | sftp_batch "xmlvault-$1" 2>/dev/null || true
        die "envoi échoué"
    }
    cp "$work" "$base"
    echo "$1 : $work envoyé (serveur : $FILE). Valider ensuite dans l'interface web (ou attendre le commit automatique)."
}

cmd_mount() {
    level_arg "${1:-}"
    command -v sshfs >/dev/null 2>&1 ||
        die "sshfs absent (macOS : macFUSE + sshfs ; Debian : apt install sshfs). Sinon : pull / push."
    mnt=$LOCAL/$1-ssh
    mkdir -p "$mnt"
    opts=reconnect,ServerAliveInterval=15,ServerAliveCountMax=3
    [ "$(uname)" = Darwin ] && opts=$opts,noappledouble,volname=xmlvault-$1
    sshfs "xmlvault-$1:" "$mnt" -o "$opts"
    echo "$1 monté sur $mnt (le fichier y garde son nom serveur)"
}

cmd_umount() {
    level_arg "${1:-}"
    mnt=$LOCAL/$1-ssh
    if [ "$(uname)" = Darwin ]; then umount "$mnt"; else fusermount -u "$mnt" 2>/dev/null || umount "$mnt"; fi
    echo "$1 démonté"
}

[ $# -ge 1 ] || usage
cmd=$1
shift
case $cmd in
config) cmd_config "$@" ;;
ls) cmd_ls "$@" ;;
pull) cmd_pull "$@" ;;
push) cmd_push "$@" ;;
mount) cmd_mount "$@" ;;
umount) cmd_umount "$@" ;;
*) usage ;;
esac
