# Sécurité de XMLVault

Ce document décrit ce que XMLVault protège, comment, ce qui reste à la charge du déploiement, et les risques résiduels connus. Il s'adresse aux personnes qui déploient, exploitent ou auditent le serveur.

## Modèle de menace

**Ce qui est protégé**, par ordre de priorité :

1. Le **contenu du niveau secure** : nœuds `origin="secure"`, messages de commit, versions nommées et conflits de ce niveau.
2. L'**existence de contenu secure** : un utilisateur public ne doit pas pouvoir savoir si un nœud public porte des nœuds secure, si un conflit est en cours, ni si sa suppression a touché du contenu secure.
3. L'**intégrité** des deux niveaux : un secure_user ne peut pas modifier le contenu public, rien ne remonte de secure vers public, et l'historique n'est jamais réécrit.
4. L'**attribution** : chaque commit et chaque décision est signé par la personne connectée et tracé dans l'audit.

**Acteurs considérés**

| Acteur | Ce qu'il peut faire | Ce qu'il ne doit pas obtenir |
|---|---|---|
| Attaquant réseau non authentifié | atteindre le port HTTPS | une session, ou toute information au-delà de « authentification requise » |
| `user` (public) | lire et écrire `work/public/`, utiliser l'interface public | le contenu secure, ou toute déduction sur son existence |
| `secure_user` | lire et écrire `work/secure/`, utiliser l'interface secure | modifier un nœud public, accéder à l'administration |
| Compte OS d'un utilisateur | écrire n'importe quoi dans **son** dossier (fichier invalide, lien symbolique, `.git` piégé…) | exécuter du code ou lire un fichier en tant que serveur, ou atteindre l'autre dossier |

**Hors du modèle** : root sur l'hôte, compromission du compte OS du serveur ou de son volume de données, et admin malveillant. L'admin voit et peut tout, par conception.

## Garanties et tests qui les vérifient

| Garantie | Mécanisme | Test |
|---|---|---|
| Un user ne reçoit jamais de contenu secure | services séparés, vues filtrées, branche public jamais écrite depuis secure | `api/leak_test.go` : `TestSecureContentNeverReachesPublic` (un marqueur posé partout côté secure n'apparaît dans aucune réponse, ni dans l'historique git ou les étiquettes de public) |
| Inexistant et hors périmètre sont indiscernables | permission vérifiée **avant** toute lecture d'entrée ; une seule réponse 404 ; même audit dans les deux cas ; jamais de 405 | `TestOutOfScopeIsIndistinguishableFromNonexistent` (même statut, même corps, mêmes en-têtes), `TestTimingOutOfScopeVsNonexistent` (médianes de durée) |
| Les réponses publiques ne dépendent pas du contenu secure | suppression publique toujours acceptée, fusion asynchrone, aucun état de synchronisation côté public | `TestPublicResponsesDoNotDependOnSecureContent` |
| Le code public n'atteint pas secure | `servicepublic` ne reçoit que les poignées public et refuse les autres | `servicepublic/isolation_test.go` (analyse des imports et identifiants), `TestRefusesSecureHandles` |
| Un secure_user ne modifie pas le public | toute modification, suppression ou déplacement d'un nœud `origin="public"` est annulé (le fichier est restauré) et audité | tests `domain/rights*`, `TestSecureUserCommitsOnlySecureNodes` |
| Les `vault:*` ne peuvent pas être forgés | attribués et restaurés par le serveur (normalisation) | tests `domain/normalize`, `TestManualResolution` |
| Format draw.io : le fichier ne porte rien du serveur, une flèche secure ne perd pas sa cible en silence | identité dérivée des `id` draw.io, origine connue du seul serveur ; une référence vers une cellule supprimée dans public ouvre un conflit ; toute version doit être la traduction exacte d'un fichier (`drawio.Validator`) | `internal/drawio` (refus, aller-retour, validateur), tests `domain/refs`, `TestEndToEndDrawio` |
| Un dossier ne change jamais de branche | vérification de chaque worktree (branche, verrou, absence de worktree supplémentaire) avant chaque opération ; écart → audit et **arrêt** | tests `gitbackend`, et essai réel du binaire |
| Pas d'énumération de comptes | réponse unique pour tous les échecs ; argon2 factice pour un compte inconnu ; même nombre d'écritures en base | `TestLoginFailuresAreIndistinguishable`, `TestLoginFailureTimingIsUniform` |
| Révocation immédiate | compte et session relus à chaque requête ; `TokenVersion` | `TestPrivilegeChangesTakeEffectImmediately` |
| Audit en ajout seul | triggers SQLite refusant `UPDATE` et `DELETE` | `TestAuditAppendOnlyAndQuery`, `TestHistoryIsAppendOnly` |

Lancer la vérification complète :

```sh
go vet ./... && go test -race ./... && govulncheck ./...
```

## Mécanismes

**Isolation par construction.** Le niveau public est servi par `servicepublic`, qui ne détient que le dossier et la branche public. Le niveau secure est servi par `servicesecure`, et l'administration par `serviceadmin`. L'orchestrateur, seul composant autorisé à fusionner, n'écrit que de public vers secure : aucune opération du backend git ne permet d'écrire sur public à partir de secure.

**Contrôle d'accès.** RBAC avec refus par défaut : un rôle inconnu, une session absente ou une permission non listée sont refusés. Chaque route déclare sa permission, contrôlée avant de lire le moindre paramètre. Les services revérifient la permission.

**Authentification.**
- **Mots de passe** : argon2id, 64 Mio et 3 passes par défaut, nouveau hachage automatique si les paramètres changent, au plus 4 calculs simultanés.
- **Jeton d'accès** : JWT HS256 de 15 minutes. L'en-tête est fixe, donc aucun autre algorithme n'est accepté. Il est signé avec une sous-clé dérivée de `state/signing.key`.
- **Refresh token** : opaque, il change à chaque usage. Un jeton déjà utilisé qui revient révoque toute la session et déclenche l'audit `refresh_token_reuse`.
- **Durée des sessions** : 12 h sans activité, 7 jours au plus.
- **Protection contre la force brute** : verrouillage progressif (5 échecs, puis 1 min doublée à chaque échec, jusqu'à 1 h) et limite par IP sur la connexion.

**Navigateur.**
- **Cookies** : `HttpOnly; Secure; SameSite=Strict`. Le refresh token n'est envoyé qu'aux routes `/api/v1/auth/`.
- **CSRF** : un jeton lié à la session (HMAC) est exigé dans `X-CSRF-Token`. L'`Origin` et `Sec-Fetch-Site` sont contrôlés, et la connexion n'accepte que du JSON.
- **CSP stricte** : aucun script ni style en ligne, `frame-ancestors 'none'`. S'y ajoutent HSTS, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, et `Cache-Control: no-store` sur l'API.
- **Interface** : elle construit le DOM sans jamais interpréter de donnée comme du HTML (`TestWebHasNoHTMLSinks`).

**Ingestion.** Le serveur ne fait jamais confiance au fichier :
- **Lecture** : il refuse liens symboliques, liens durs, FIFO et périphériques (`O_NOFOLLOW`, contrôle par `fstat`).
- **XML** : analyse durcie (DTD, `DOCTYPE` et entités interdits ; limites de taille, de profondeur, de nombre de nœuds et de longueur d'attribut), puis validation XSD de la forme canonique.
- **Écriture** dans les dossiers : atomique (temporaire `O_EXCL|O_NOFOLLOW` puis `rename`), et conditionnelle (jamais par-dessus une édition en cours).

**Git.** Le binaire est appelé avec des arguments fixes, jamais concaténés à une entrée externe. Il travaille toujours sur le dépôt bare (`--git-dir`), **jamais dans un dossier de travail**, où un utilisateur pourrait planter un `.git` ou une configuration. L'environnement est assaini (pas de configuration système ni globale, `HOME` inexistant, hooks désactivés, protocoles réseau interdits).

**Système de fichiers.** Au démarrage :
- le dépôt et `state/` sont remis en `0700` ;
- `work/` est en `0711` ;
- chaque dossier de travail est en `2770` avec le groupe de son niveau, et `data.xml` en `0660` ;
- le processus pose un umask `0007` et refuse de tourner en root.

La clé de signature est refusée si elle est lisible par d'autres que le serveur.

**Limitation.** Limite par IP sur toute l'API (200 requêtes, puis 20 par seconde) en plus de celle de la connexion. Les corps de requête sont limités (64 Kio, 16 Mio pour un arbitrage manuel) et le serveur HTTP a des délais d'expiration.

**Audit.** Le journal, en ajout seul, enregistre qui, quoi, quand et l'IP. Il couvre les connexions, échecs et verrouillages, les rejeux de refresh token, la gestion des comptes, les commits, versions et restaurations, les modifications annulées dans secure, les fichiers rejetés ou restaurés, les fusions, conflits et arbitrages, les accès hors périmètre et les arrêts de sécurité. Il ne contient jamais de contenu XML ni de message de commit. Il est consultable par l'admin seulement.

## Déploiement recommandé

- [ ] **TLS** avec un certificat de confiance, à la place du certificat autosigné créé par `init-host.sh`. Derrière un proxy : `-allow-plain-http` **et** un proxy qui force HTTPS ; `-trust-proxy` seulement si le proxy écrase `X-Forwarded-For`.
- [ ] **`-origin`** fixé à l'URL publique exacte.
- [ ] **Groupes OS** `vault-public` et `vault-secure` : chaque utilisateur dans le groupe de son seul niveau. Personne d'autre que le compte du serveur n'a accès au volume de données (`vault.git`, `state/`).
- [ ] **Aucun accès interactif** au compte du serveur.
- [ ] **Chiffrement au repos** du volume de données **et** du dossier `work/secure` (LUKS, volume chiffré du fournisseur…). La base SQLite et le dépôt git ne sont pas chiffrés par XMLVault.
- [ ] **Sauvegardes** chiffrées, à accès restreint : elles contiennent tout le niveau secure.
- [ ] **Images épinglées par empreinte** (`@sha256:…`) dans le `Dockerfile`, reconstruites régulièrement.
- [ ] **Mises à jour** : Go et dépendances à jour, `govulncheck ./...` dans la CI. Au dernier passage : 0 vulnérabilité atteignable (seule alerte : `x/crypto/openpgp`, non importé).
- [ ] **Changer immédiatement** le mot de passe du premier admin, puis supprimer `secrets/admin_password`, qui ne sert qu'au premier démarrage.
- [ ] **Surveillance** des actions d'audit suivantes :

| Action | Signification | Réaction |
|---|---|---|
| `branch_violation` | un dossier a quitté sa branche : le serveur s'est arrêté | enquêter sur l'accès au dépôt avant tout redémarrage (README, « Arrêt de sécurité ») |
| `refresh_token_reuse` | refresh token rejoué : vol de session probable | contacter l'utilisateur, changer son mot de passe |
| `account_locked` en série | force brute sur un compte | vérifier les IP, filtrer en amont |
| `access_denied` en série | un compte sonde des routes hors de son périmètre | vérifier l'usage du compte |
| `change_reverted` | un secure_user a tenté de modifier du contenu public | normal en cas d'erreur, suspect s'il se répète |
| `unsafe_file`, `invalid_file` | lien ou fichier spécial, ou fichier invalide dans un dossier | vérifier le poste ou l'outil de l'utilisateur |

## Risques résiduels

Ces points sont connus et acceptés, ou bien à traiter au déploiement.

1. **L'existence de la fonctionnalité n'est pas secrète.** Ce sont les *données* secure qui sont protégées, pas le fait que le produit ait deux niveaux. Le code de l'interface (`app.js`), la description OpenAPI et l'attribut `vault:origin="public"`, imposé dans le fichier public lui-même par le format XML (pas en draw.io, où le fichier ne porte aucun attribut du serveur), montrent qu'un autre niveau peut exister. En revanche, rien ne dit s'il contient quelque chose.
2. **Canal de temps lié à la fusion (faible).** Après un commit public, la fusion vers secure (ou l'ouverture d'un conflit) s'exécute en arrière-plan et occupe le dépôt git pendant quelques millisecondes. Les deux cas n'ont pas la même durée. Un utilisateur public qui mesure finement ses requêtes juste après un commit pourrait, en théorie, distinguer statistiquement « fusion » et « conflit ». Pistes si ce risque compte : retarder et regrouper les synchronisations (`-sync-interval`), et accepter un léger délai de fusion.
3. **Pas d'oubli possible.** L'historique n'est jamais réécrit, par exigence. Une donnée committée par erreur reste dans `vault.git` et dans les sauvegardes. La purger demande une intervention manuelle hors de XMLVault (réécriture du dépôt), puis la purge des sauvegardes.
4. **L'admin a tous les droits** : contenu secure, arbitrage, comptes. Il n'y a pas de double validation ni de séparation des tâches entre administrateurs.
5. **Pas d'authentification multifacteur** ni de fédération (SSO). Les comptes sont locaux.
6. **Accès aux fichiers hors serveur.** Le serveur contrôle ce qui est *committé*, pas qui lit le dossier. La confidentialité du dossier `work/secure` repose sur les droits du système et du partage réseau : un membre de `vault-secure` peut copier le fichier ailleurs.
   L'accès SSH de test (`deploy/ssh-access.sh`) en est un cas particulier : le compte est limité au SFTP, sans shell ni tunnel, mais **sans chroot**. Il peut donc lister ce que les droits Unix laissent lisible ailleurs sur l'hôte. Pour la production, ajouter un `ChrootDirectory` (dossier appartenant à root, dossier de travail monté dedans par `mount --bind`) ou passer par un partage réseau.
7. **Les commits automatiques** (`-auto-commit`) ne sont attribués à personne (auteur `auto-commit <niveau>`). Si l'attribution compte, laisser l'option désactivée.
8. **Dépendances natives.** La validation XSD passe par libxml2 (cgo). Elle ne reçoit que la forme canonique produite par l'analyseur Go durci, jamais le fichier brut, mais une faille de libxml2 resterait une faille mémoire dans le processus. Garder l'image à jour.
9. **Format draw.io : collision d'identifiants.** Une cellule est identifiée par son `id` draw.io. Si un utilisateur public crée une cellule dont l'`id` est déjà pris par une cellule secure, la fusion s'arrête en erreur, sans rien écraser (`sync_error` dans l'audit), jusqu'à ce que l'une des deux cellules change d'`id`. Les `id` générés par draw.io sont aléatoires et cette situation reste invisible pour l'utilisateur public. Un `id` choisi à la main (par exemple « note ») rend toutefois une collision possible, et donc un blocage volontaire de la synchronisation par quelqu'un qui le devinerait.
10. **Format draw.io : arbitrage manuel.** Un document d'arbitrage manuel (API) doit être la forme interne exacte d'un diagramme : identifiants dérivés des `id` draw.io. Sinon, il est refusé. Les décisions `keep`, `move` et `accept_deletion` n'ont pas cette contrainte.
11. **Éditeur draw.io intégré** (`-drawio-url`). Le diagramme est chargé dans un cadre servi par un autre serveur : le code draw.io qui s'y exécute voit le contenu du niveau ouvert. Il ne l'envoie nulle part en mode *embed*, mais il faut lui faire confiance : utiliser l'image officielle, sur un hôte que vous contrôlez, jamais `embed.diagrams.net`, et la tenir à jour. Les messages venant d'une autre origine sont ignorés, et la CSP de l'interface n'autorise que cette origine comme cadre. L'écriture passe par la même ingestion que le dossier (droits secure, validation), sans raccourci.
12. **Charge.** Chaque calcul argon2 occupe 64 Mio, avec 4 au plus simultanés. Les fichiers sont limités à 10 Mo et 200 000 nœuds. Un attaquant authentifié peut néanmoins provoquer des calculs coûteux, dans la limite du débit autorisé par IP.

## Signaler une vulnérabilité

Adresse de contact sécurité : **à définir par l'équipe**. Ne pas ouvrir de ticket public pour une vulnérabilité. Indiquer la version, la configuration et un scénario de reproduction.
