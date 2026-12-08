# XMLVault

> Versionnement d'un fichier XML ou d'un diagramme draw.io sur deux niveaux de confidentialité, avec fusion automatique par nœud et isolation stricte entre les niveaux.

XMLVault versionne un fichier XML (`data.xml`), ou un diagramme draw.io (`diagramme.drawio`, voir [Format draw.io](#format-drawio)), sur **deux niveaux de visibilité** :

- **public** : modifié par les utilisateurs du rôle `user` ;
- **secure** : le contenu public **plus** des nœuds ajoutés par les utilisateurs du rôle `secure_user`.

Chaque niveau est un **dossier local** que les utilisateurs modifient avec leurs propres outils. Le serveur surveille les deux dossiers, versionne chacun comme une branche git, fusionne automatiquement `public` dans `secure`, et fournit une **interface web unique** pour valider les modifications en commits, consulter l'historique, nommer et restaurer des versions, et (pour l'admin) arbitrer les conflits.

Rien ne remonte jamais de `secure` vers `public`. Un utilisateur public ne voit **aucune** donnée secure, et aucune réponse ne lui permet de savoir s'il en existe (voir [SECURITY.md](SECURITY.md)).

L'interface web ne contient pas d'éditeur XML : l'édition se fait dans les dossiers, et une future application pourra s'appuyer sur l'API ([OpenAPI](internal/api/openapi.json)).

## Points clés

- **Deux niveaux, une seule source de vérité** : un dépôt git bare avec deux branches (`public`, `secure`), chacune extraite dans un dossier de travail verrouillé.
- **Édition avec ses propres outils** : les utilisateurs modifient un fichier dans un dossier (partage réseau, SFTP, draw.io) ; le serveur détecte, valide et propose le commit.
- **Fusion par nœud, pas par ligne** : chaque élément porte un identifiant stable attribué par le serveur ; `public` est fusionné automatiquement dans `secure`, et les cas ambigus passent par un arbitrage de l'administrateur.
- **Zéro fuite** : un utilisateur public ne peut pas savoir s'il existe des données secure (même réponse 404, même taille, même durée), ce que des tests dédiés vérifient.
- **Entrées non fiables** : parseur XML durci (ni DTD ni entités, limites de taille et de profondeur), validation XSD, lecture de fichiers sans suivre les liens, git appelé avec un environnement assaini.
- **Sécurité web** : argon2id, jetons courts avec rotation, CSRF, CSP stricte, RBAC refusé par défaut, journal d'audit en ajout seul.
- **Format draw.io** : un vrai `.drawio`, sans attribut ajouté, avec les mêmes garanties que le XML et un éditeur draw.io intégré à l'interface web.

## Technologies

Go (bibliothèque standard `net/http`, sans framework), git, SQLite (`modernc.org/sqlite`), libxml2 (validation XSD, cgo), fsnotify, JavaScript sans dépendance pour l'interface web, Docker / Docker Compose.

## Fonctionnement

```
  utilisateurs public            utilisateurs secure
          │                               │
   work/public/data.xml           work/secure/data.xml        (dossiers surveillés)
          │  watcher                      │  watcher
          ▼                               ▼
   ingestion : XML durci → XSD → diff par nœud → droits → vault:* attribués par le serveur
          │                               │
   « modification en attente »    « modification en attente »
          │  commit (interface web)       │  commit (interface web)
          ▼                               ▼
   branche public ──── fusion par nœud, automatique ────▶ branche secure
                           (conflit → arbitrage admin)
                   un seul dépôt git bare : vault.git
```

1. **Modifier** le `data.xml` de son dossier (éditeur, partage réseau, synchronisation…).
2. Le serveur détecte le changement et le **valide**. Un XML mal formé ou non conforme au schéma est **rejeté** : rien n'est committable, le motif est affiché.
3. La modification apparaît **en attente** dans l'interface web, avec son diff par nœud. Le commit est fait par la personne connectée, qui en devient l'auteur. Il n'a lieu que si le fichier n'a pas changé depuis l'affichage.
4. Après un commit public, l'orchestrateur **fusionne** automatiquement `public` dans `secure` et met à jour le dossier secure. Les modifications secure non validées sont conservées.
5. **Conflit** (typiquement : un nœud public supprimé portait des nœuds secure) : `secure` reste intact et l'admin tranche. Il peut **conserver** le nœud dans secure (marqué `vault:retained="true"` avec le commentaire `<!-- conservé : utilisé par un niveau supérieur -->`), **déplacer** le contenu secure, ou **accepter la suppression**. L'interface montre la comparaison avant/après, et chaque décision est un commit signé par l'admin.

Chaque élément XML porte des attributs gérés **uniquement par le serveur** : `vault:id` (identifiant stable), `vault:origin` (`public` ou `secure`) et éventuellement `vault:retained`. Les modifier ou les supprimer dans le fichier est sans effet : le serveur les rétablit. Dans le dossier secure, toute modification d'un nœud `origin="public"` est annulée et tracée dans l'audit.

### Rôles

| Rôle | Dossier | Voit dans l'interface | Peut valider |
|---|---|---|---|
| `user` | `work/public/` | historique et versions de public | tout, sur public |
| `secure_user` | `work/secure/` | historique et versions de secure, état de synchronisation | ses nœuds `origin="secure"` seulement |
| `admin` | les deux | tout : conflits, comptes, audit, état des watchers | tout, et l'arbitrage des conflits |

## Démarrage rapide (Docker)

Prérequis : Docker avec Compose, et un hôte Linux pour les groupes et les dossiers partagés.

```sh
sudo deploy/init-host.sh      # groupes, dossiers, exemples de schéma, secrets
docker compose up -d
```

Puis ouvrir `https://<hôte>:8443`, se connecter en `admin` avec le mot de passe de `secrets/admin_password`, **le changer**, et créer les comptes. Côté système, ajouter chaque utilisateur au groupe de son niveau (`usermod -aG vault-public <compte>` ou `vault-secure`) et partager `work/public` et `work/secure` (Samba, NFS…) avec ces groupes.

Ce que fait `deploy/init-host.sh` (idempotent, ne remplace rien) :

| Élément | Contenu |
|---|---|
| groupes | `vault-public` (gid 10010), `vault-secure` (gid 10011), les mêmes que dans l'image |
| `work/public`, `work/secure` | propriétaire 10001 (le serveur), groupe du niveau, mode `2770` |
| `config/` | `schema.xsd`, `data.xml` et `diagramme.drawio` initiaux, copiés depuis `examples/` s'ils sont absents |
| `secrets/` | mot de passe du premier admin (aléatoire) et certificat TLS **autosigné**, à remplacer |

Le dépôt git, la base SQLite et la clé de signature vivent dans le volume `vault-data`, accessible au seul compte du serveur.

### Accès SSH pour les tests (deux liens, un par branche)

Pour éditer les dossiers depuis un poste sans monter de partage réseau : un compte SSH par niveau, limité au SFTP dans `work/public` ou `work/secure`.

Sur le serveur (Linux, sshd avec `Include /etc/ssh/sshd_config.d/*.conf`, le cas par défaut sur Debian et Ubuntu) :

```sh
sudo deploy/ssh-access.sh public alice alice.pub    # lien vers la branche public
sudo deploy/ssh-access.sh secure bob   bob.pub      # lien vers la branche secure
sudo deploy/ssh-access.sh revoke bob                # retirer un accès
```

Chaque compte est créé sans shell si besoin, ajouté au groupe de son niveau (refusé s'il est déjà dans l'autre), et n'accepte que sa clé. sshd le limite au SFTP interne, sans tunnel ni redirection, avec `work/<niveau>` comme dossier de départ et un umask `0007` pour que le serveur puisse relire le fichier. La configuration est contrôlée par `sshd -t` avant le rechargement.

Sur le poste (macOS ou Linux) :

```sh
deploy/pc-link.sh config vault.exemple.org alice bob ~/.ssh/id_ed25519
deploy/pc-link.sh ls public        # vérifier chaque lien
deploy/pc-link.sh ls secure

deploy/pc-link.sh pull public      # → ~/XMLVault/public.xml (ou public.drawio)
#   … éditer …
deploy/pc-link.sh push public      # envoi atomique (fichier temporaire puis renommage)

deploy/pc-link.sh mount secure     # ou bien : montage sshfs dans ~/XMLVault/secure-ssh
deploy/pc-link.sh umount secure
```

`config` ajoute les alias `xmlvault-public` et `xmlvault-secure` en tête de `~/.ssh/config` (utilisables aussi avec `sftp`, `sshfs`, FileZilla…). `push` refuse d'écraser le fichier distant s'il a changé depuis le dernier `pull` (un autre éditeur, ou le serveur qui réécrit la forme canonique après un commit) : refaire `pull`, qui garde une copie des modifications locales (`public.local-<date>.xml`), puis reporter les modifications et refaire `push`. `-f` force l'envoi. Les copies locales portent le nom du niveau (`public.drawio`, `secure.drawio`) pour ne jamais ouvrir l'une à la place de l'autre ; sur le serveur, le fichier garde son nom (`data.xml` ou `diagramme.drawio`, détecté automatiquement, ou imposé par `XMLVAULT_FILE`). Le montage demande `sshfs` (macOS : macFUSE + sshfs). Une fois le fichier envoyé, la modification apparaît en attente dans l'interface web, où un compte du même niveau la valide (ou elle est committée automatiquement avec `-auto-commit`).

## Installation sans Docker

Il faut Go 1.26.11 ou plus, `git`, libxml2 avec ses en-têtes, `pkg-config` et un compilateur C (cgo).

```sh
go build -o xmlvault ./cmd/xmlvault
./xmlvault -data-dir /srv/xmlvault -tls-cert tls.crt -tls-key tls.key \
  -schema examples/catalog.xsd -seed examples/data.xml \
  -public-group vault-public -secure-group vault-secure \
  -bootstrap-admin admin -bootstrap-password-file admin_password
```

Le serveur doit tourner sous un **compte dédié non root**, membre des groupes `vault-public` et `vault-secure`. Il refuse de démarrer en root. `-data-dir` doit être en `0711` et appartenir à ce compte. Au premier démarrage, le dépôt est créé à partir de `-seed` ; ensuite, il est seulement vérifié.

## Configuration

Chaque option a son équivalent en variable d'environnement `XMLVAULT_<NOM>` (par exemple `-data-dir` ↔ `XMLVAULT_DATA_DIR`). L'option en ligne de commande l'emporte.

| Option | Défaut | Rôle |
|---|---|---|
| `-data-dir` | `/data` | racine : `vault.git/`, `work/public/`, `work/secure/`, `state/` |
| `-listen` | `:8443` | adresse d'écoute |
| `-tls-cert`, `-tls-key` | — | certificat et clé TLS (PEM). **Requis**, sauf `-allow-plain-http` |
| `-allow-plain-http` | `false` | HTTP sans TLS, **uniquement** derrière un proxy TLS (les cookies restent `Secure`) |
| `-origin` | `https://<hôte de la requête>` | origine publique exacte, contrôlée sur les requêtes modifiantes (recommandé) |
| `-drawio-url` | — | origine d'un serveur draw.io (ex. `https://vault.exemple.org:8444`) intégré à l'interface web pour éditer le fichier du dossier (format `drawio` seulement ; voir plus bas) |
| `-trust-proxy` | `false` | lire l'adresse cliente dans `X-Forwarded-For` (dernier élément) : seulement derrière un proxy de confiance |
| `-format` | `xml` | fichier des dossiers : `xml` (`data.xml`) ou `drawio` (`diagramme.drawio`). Fixé à la création du dépôt |
| `-schema` | — | schéma XSD métier (**obligatoire** en `xml`, facultatif en `drawio` ; voir plus bas) |
| `-seed` | — | fichier initial, au format choisi, utilisé seulement à la création du dépôt |
| `-public-group`, `-secure-group` | — | groupe OS (nom ou gid) de chaque dossier de travail : mode `2770`, fichier en `0660` |
| `-auto-commit` | `0` (désactivé) | commit automatique après ce délai de stabilité, avec un message généré (auteur `auto-commit <niveau>`) |
| `-debounce` | `500ms` | anti-rebond du watcher |
| `-rescan` | `30s` | relecture périodique de secours |
| `-sync-interval` | `30s` | synchronisation périodique public → secure (en plus de celle qui suit chaque commit public) |
| `-bootstrap-admin`, `-bootstrap-password-file` | — | premier administrateur, créé **seulement si aucun compte n'existe** |

`xmlvault health` vérifie que le serveur accepte des connexions sur `-listen` ; c'est le `HEALTHCHECK` de l'image.

### Schéma XSD métier

Le schéma valide le **contenu métier**. Il doit :

- importer les attributs de gestion : `<xs:import namespace="urn:xmlvault:1" schemaLocation="vault.xsd"/>`. Le serveur recopie son propre `vault.xsd` à côté du schéma, dans `state/schema/` ;
- autoriser `vault:id`, `vault:origin` et `vault:retained` sur **chaque** élément ;
- accepter que les enfants d'un élément soient facultatifs là où un nœud peut être conservé : un nœud conservé ne garde que ses enfants secure ;
- accepter, aux endroits voulus, les éléments que les utilisateurs secure ajoutent.

Exemple complet : [examples/catalog.xsd](examples/catalog.xsd). Le modèle XML est volontairement simple : pas de contenu mixte (texte et éléments mêlés), pas de DTD ni d'entités. Les espaces de noms autres que `vault` ne sont pas pris en charge.

### Format draw.io

Avec `-format drawio`, chaque dossier contient un diagramme `diagramme.drawio`, que les utilisateurs ouvrent et enregistrent avec draw.io (application de bureau, ou diagrams.net sur un dossier partagé). Le fichier reste un **vrai `.drawio`** : le serveur n'y ajoute aucun attribut. Il le traduit vers sa forme interne, qui est celle versionnée dans git.

- **Identité.** Chaque page et chaque cellule est identifiée par son `id` draw.io. Copier-coller une forme crée une nouvelle cellule ; la modifier garde son identité.
- **Origine.** Le serveur sait quelles cellules viennent de public. Dans le dossier secure, déplacer, modifier ou supprimer une cellule publique est annulé (le fichier est réécrit, puis l'événement est audité). Ajouter des formes, des flèches, des pages, y compris des flèches vers des cellules publiques, est permis.
- **Conteneurs et flèches.** Une forme placée dans un groupe ou un conteneur public dépend de lui. Une flèche secure dépend des formes qu'elle relie. Si public supprime un conteneur qui porte des formes secure, ou une forme qu'une flèche secure relie, un **conflit** s'ouvre. L'admin peut **conserver** la forme publique dans secure (avec sa géométrie), **accepter la suppression**, ou (formes dans un conteneur seulement) **déplacer** le contenu secure.
- **Ignoré.** La position de défilement, l'horodatage et la version de l'éditeur ne comptent pas comme des modifications.
- **Compression.** Les pages compressées (ancien format de draw.io) sont acceptées. Le serveur écrit toujours en clair (`compressed="false"`).
- **Pas de réécriture inutile.** Le fichier n'est réécrit par le serveur que pour annuler une modification interdite, rebaser des modifications secure en cours, ou restaurer une version. Après un commit, il est laissé tel quel, pour que draw.io ne signale pas de conflit au prochain enregistrement.
- **Schéma.** Aucun schéma n'est nécessaire : le serveur contrôle la structure du diagramme. Un XSD fourni avec `-schema` s'applique à la forme interne.

Exemple : [examples/diagramme.drawio](examples/diagramme.drawio). Avec Docker, choisir le format dans un fichier `.env` avant le premier démarrage (voir l'en-tête de [docker-compose.yml](docker-compose.yml)). Un nœud conservé n'est pas signalé visuellement dans draw.io, qui supprime les commentaires XML : l'information reste côté serveur.

### Éditer depuis l'interface web (draw.io intégré)

Avec `-drawio-url`, l'onglet « Modifications en attente » de chaque niveau propose **Ouvrir dans draw.io** :

1. l'éditeur s'ouvre en plein écran sur le fichier du dossier **de ce niveau** (`work/public` ou `work/secure`, selon le compte) ;
2. **Enregistrer** (Ctrl+S) remplace le fichier du dossier sur le serveur, puis l'ingestion le traite comme un enregistrement local : le diff apparaît, et, dans le dossier secure, une modification d'une forme publique est annulée (le diagramme affiché est alors rechargé depuis le serveur) ;
3. **Quitter** ramène aux modifications en attente : il reste à les valider par un **Commit** (ou à attendre le commit automatique, s'il est activé).

L'enregistrement est refusé (409) si le fichier a changé depuis son ouverture : autre utilisateur, SFTP, commit ou fusion. L'éditeur propose alors de recharger la version du serveur ; exporter d'abord ses modifications depuis draw.io pour les garder.

Le serveur draw.io est un service à part (image officielle `jgraph/drawio`), chargé dans un cadre en mode *embed* : le diagramme ne transite que par le navigateur, entre l'interface web et le cadre (`postMessage`, origine contrôlée), et n'est jamais envoyé au serveur draw.io. La CSP de l'interface n'autorise que cette origine comme cadre. Avec Docker : `COMPOSE_PROFILES=drawio` et `XMLVAULT_DRAWIO_URL=https://<hôte>:8444` dans le `.env`, puis `docker compose up -d`. Son certificat est autosigné : ouvrir une fois `https://<hôte>:8444` pour l'accepter, sinon le cadre reste vide.

**Consultation en lecture seule.** Dans « Historique » et « Versions », **Voir** ouvre le diagramme tel qu'il était à ce commit ou à cette version nommée. Côté admin, un conflit propose **Secure actuel**, **Public (nouveau)** et, après **Aperçu**, **Voir le résultat dans draw.io** : le diagramme que produiraient les décisions choisies, avant de trancher (puis **Résultat** une fois le conflit refermé par un commit).

API : `GET /api/v1/{public|secure}/file` (fichier et hash ; `?version=<hash|étiquette>` pour une version committée de la branche, 404 sinon) et `PUT /api/v1/{public|secure}/file` (`{baseHash, content}`), audité `file_saved` (hashes seulement).

## Exploitation

**Sauvegarde.** Sauvegarder tout `-data-dir`, serveur arrêté ou par instantané du volume :

| Élément | Contenu |
|---|---|
| `vault.git` | l'historique complet des deux niveaux |
| `state/xmlvault.db` | comptes, sessions, conflits, audit |
| `state/signing.key` | clé de signature des sessions |
| `work/` | les fichiers en cours d'édition |

Les sauvegardes contiennent les données secure : elles doivent être chiffrées et réservées aux administrateurs.

**Arrêt de sécurité.** Avant chaque opération, le serveur vérifie que chaque dossier est toujours lié à sa branche. En cas d'écart (dossier changé de branche, détaché, déverrouillé, worktree supplémentaire), il écrit `branch_violation` dans l'audit et **s'arrête**, puis refuse de redémarrer tant que l'écart persiste. Pour reprendre, en tant que compte du serveur :

```sh
git --git-dir=<data-dir>/vault.git worktree list --porcelain   # constater
# remettre chaque dossier sur sa branche (public / secure), ou restaurer -data-dir depuis une sauvegarde
```

Puis chercher la cause : quelqu'un a eu accès au dépôt, alors qu'il devrait être réservé au serveur.

Avec Docker, le conteneur reste en boucle « Restarting » (le service reste coupé) tant que l'écart persiste. Pour réparer depuis un conteneur temporaire, puis redémarrer :

```sh
docker compose stop
docker compose run --rm --no-deps --entrypoint sh xmlvault   # shell du compte du serveur, volume monté
#   git --git-dir=/data/vault.git worktree list --porcelain
#   cat /data/vault.git/worktrees/public/HEAD     # doit valoir « ref: refs/heads/public » (idem pour secure)
docker compose up -d
```

**Comptes.** L'interface d'administration crée les comptes, change les rôles, désactive, réinitialise les mots de passe et déverrouille. Un changement de rôle, de mot de passe ou une désactivation ferme immédiatement les sessions du compte. On ne peut pas rétrograder ni désactiver le dernier administrateur actif. Les comptes ne sont jamais supprimés, seulement désactivés, pour que l'historique et l'audit restent attribuables.

**Clé de signature.** `state/signing.key` (32 octets, `0600`) est créée au premier démarrage. Pour la renouveler, arrêter le serveur, supprimer le fichier et redémarrer : toutes les sessions sont alors invalidées.

**Journaux.** Les journaux du serveur ne contiennent ni corps de requête, ni paramètres, ni identité : seulement la méthode, le motif de route, le statut et la durée. Le journal d'**audit** (qui, quoi, quand, IP) se consulte dans l'interface d'administration.

## API

Toutes les routes sont sous `/api/v1`, décrites par [internal/api/openapi.json](internal/api/openapi.json), aussi servi en `GET /api/v1/openapi.json`.

- **Authentification** : `POST /api/v1/auth/login` pose deux cookies `HttpOnly; Secure; SameSite=Strict`, et la réponse contient un jeton `csrf`. `POST /api/v1/auth/refresh` renouvelle la session (le jeton d'accès dure 15 minutes).
- **Requêtes modifiantes** : elles exigent l'en-tête `X-CSRF-Token` et un corps `application/json` strict ; les champs inconnus sont refusés.
- **Erreurs** : `{"error": "<code>", "message": "<texte>"}`. Une ressource inexistante et une ressource hors du périmètre du compte donnent **la même** réponse 404.
- **Arbitrage manuel** : `POST /api/v1/admin/conflicts/{id}/resolve` accepte `manual`, un document secure complet fusionné à la main, réservé à une future application d'édition. Le serveur y attribue les `vault:*` et vérifie que la partie publique est intacte.

## Structure du dépôt

```
cmd/xmlvault/          point d'entrée (serveur, sous-commande health)
internal/
  domain/              cœur pur : parsing durci, diff et fusion par nœud, droits, arbitrage
  domain/xsd/          validation XSD (libxml2)
  drawio/              traduction .drawio ↔ forme interne
  gitbackend/          accès au dépôt bare (binaire git, arguments fixes)
  ingest/ watcher/     surveillance des dossiers et chaîne d'ingestion
  orchestrator/        fusion public → secure et conflits
  versions/            historique, diff et étiquettes d'une branche
  store/               SQLite : comptes, sessions, conflits, audit
  auth/ rbac/ audit/   authentification, rôles et permissions, journal d'audit
  levelsvc/ servicepublic/ servicesecure/ serviceadmin/   services par rôle
  api/                 API HTTP (+ openapi.json)
  web/                 interface web embarquée
  app/                 assemblage
  ratelimit/ testenv/  limite de débit ; banc de test de toute la pile (tests seulement)
examples/              schéma XSD, data.xml et diagramme draw.io de départ
deploy/                scripts de préparation de l'hôte et d'accès SFTP
```

## Développement

```sh
go vet ./... && go test ./...      # tests unitaires, d'intégration (vrai git) et de sécurité
go test -race ./...
go test -short ./...               # sans les mesures de durée
govulncheck ./...
```

Architecture interne et conventions : voir [ARCHITECTURE.md](ARCHITECTURE.md). Modèle de sécurité, garanties et risques résiduels : voir [SECURITY.md](SECURITY.md).

## Licence

Distribué sous licence MIT : voir [LICENSE](LICENSE).
