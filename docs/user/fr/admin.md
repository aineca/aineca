# Administration

Les administrateurs gèrent AINECA lui-même : les comptes et les rôles, et les
réglages. Les auditeurs lisent la liste des comptes et le journal d'audit, sans
rien modifier ; les réglages sont réservés aux administrateurs.

Fonctions prévues :

- le logo affiché en haut à gauche de chaque page, parmi les réglages ;
- la durée de conservation du journal d'audit.

## Comptes et rôles

**Administration › Utilisateurs et rôles** liste les comptes, leurs rôles et
leur état, 50 à la fois par nom d'utilisateur (**Comptes suivants**). Les
administrateurs créent et modifient les comptes ; les auditeurs
lisent seulement la liste. Les rôles sont décrits dans la page
[Votre compte](account).

### Le premier administrateur

Une nouvelle installation n'a aucun compte : toutes les pages, sauf les pages
publiques, demandent une connexion. Créez le premier administrateur sur le
serveur :

```sh
sudo aineca-manage user create max --role admin --name "Max Dupont"
```

La commande affiche un lien de configuration à usage unique. Ouvrez-le dans
un navigateur pour choisir un mot de passe et ajouter un second facteur. Les
comptes suivants se créent depuis la page web ou l'API.

Indiquez dans `public_url`, dans `/etc/aineca/aineca.toml`, l'adresse que
saisissent les utilisateurs, par exemple `https://pki.example.org`, sans
chemin (voir *Adresse publique* plus bas). Sans elle, les clés de sécurité et
clés d'accès ne sont pas proposées, seules les applications
d'authentification, et les liens de configuration s'affichent sous forme de
chemin à ajouter à l'adresse d'AINECA.

### Créer un compte

**Créer un compte** demande un nom d'utilisateur (lettres minuscules,
chiffres, points, tirets et tirets bas), un nom affiché, une adresse
e-mail et les rôles. AINECA affiche alors le lien de configuration, une
seule fois. Transmettez-le à son titulaire par un canal de confiance, par
exemple en personne ou par téléphone : la première personne qui l'ouvre
configure le compte. Il expire au bout de 72 heures. Pour un compte dont le
seul rôle est abonné, vous pouvez plutôt cocher **Envoyer le lien de
configuration par e-mail**, quand c'est permis (voir
[Liens de configuration par e-mail](#liens-de-configuration-par-e-mail)).

Une adresse que son titulaire a confirmée n'appartient qu'à ce compte, quelle
que soit la casse. Une personne qui a besoin de deux comptes, par exemple un
pour administrer et un pour ses propres certificats, donne à chacun sa propre
adresse : avec une partie +, `ana+admin@example.org` est une autre adresse que
`ana@example.org`.

### Modifier, désactiver et réinitialiser

Sur la page d'un compte, vous pouvez modifier son nom, son adresse
e-mail et ses rôles, ou décocher **Le compte peut se connecter** pour le
désactiver. La désactivation met fin à ses sessions et arrête ses jetons
d'API. Vous ne changez jamais vos propres rôles : un autre administrateur le
fait, ou le serveur avec `aineca-manage`. Pour éviter qu'AINECA ne se
retrouve sans administrateur, vous ne pouvez pas désactiver votre propre
compte, et le dernier administrateur actif le reste. Désactiver un
opérateur ou un abonné, ou retirer le rôle d'opérateur, renvoie en approbation
les demandes de certificat concernées ; la page les énumère. Retirer le rôle
d'opérateur détache aussi le compte de ses profils et des demandes encore ouvertes
déposées sous ceux-ci : lui rendre le rôle plus tard ne le rattache à aucun.
Un compte qui perd le rôle d'abonné garde **Mes certificats** dans les pages web
tant qu'il possède des certificats : il peut toujours les voir, les télécharger
et demander leur révocation, mais pas en demander de nouveaux. Ses jetons d'API
et ses certificats clients gardent seulement les rôles qui leur ont été donnés.

**Réinitialiser et créer un lien de configuration** sert quand une clé de
sécurité ou un téléphone est perdu, ou qu'un moyen d'authentification a pu
fuiter. Cette action retire le mot de passe, les seconds facteurs, les jetons
d'API et les certificats clients, met fin à toutes les sessions, et donne un
nouveau lien de configuration. Cochez d'abord la case : rien de ce qui est
supprimé ne revient. Si des moyens d'authentification ont fuité, désactivez le
compte, réinitialisez-le, puis réactivez-le : son lien ne s'ouvre qu'une fois le
compte réactivé, dans les 72 heures. Un lien expiré, déjà utilisé ou d'un compte
désactivé le dit, et invite à en demander un nouveau.

Les mêmes actions existent en ligne de commande : `aineca-manage user list`,
`create`, `update` (`--role`, `--no-roles`, `--enable`, `--disable`) et
`reset`. Chaque modification, d'où qu'elle vienne, est inscrite au journal
d'audit avec ses valeurs avant et après. Réinitialiser un opérateur d'AE renvoie
en approbation les demandes qu'il a approuvées et qui attendent encore, comme la
désactivation. Sur les pages et par l'API, qui crée ou réinitialise un compte en
est tenu pour le titulaire pendant 14 jours quand il approuve ses demandes de
certificat : dans un profil qui demande une seule approbation, il n'approuve que
si l'auto-approbation est permise ; dans un profil qui en demande plusieurs, il
peut être l'un des approbateurs, à côté d'un opérateur qui ne l'a pas fait. La
ligne de commande ne nomme personne : remettez donc vous-même à leurs titulaires
les liens de configuration qu'elle affiche.

### Administrateurs d'AC

Un administrateur d'AC prend part aux décisions qui en demandent deux, comme la
révocation d'une AC. Le rôle se donne, et un administrateur d'AC se
réinitialise, de deux façons seulement :

- **Sur le serveur**, avec `aineca-manage user create --role ca`, `user update
  --role ca` ou `user reset` : c'est fait aussitôt.
- **Dans les pages ou par l'API, avec l'accord d'un administrateur d'AC.**
  Cocher **Administrateur d'AC** pour un compte, ou réinitialiser un
  administrateur d'AC, crée une proposition ; le compte garde ses autres
  rôles, et rien n'est encore réinitialisé. Un autre administrateur d'AC, ni
  vous ni le compte lui-même, l'approuve dans **Certification › Secondes
  approbations**, où la proposition indique les
  administrateurs d'AC dont vous avez eu le lien de configuration. Pour une
  réinitialisation, vous recevez aussitôt le nouveau lien : il n'ouvre rien
  avant l'approbation, puis sert pendant 72 heures. D'ici là, vous pouvez
  retirer la proposition depuis la page du compte.

Chaque fois, les administrateurs d'AC dont l'adresse est confirmée reçoivent un
court e-mail, en anglais et en français, et la même page énumère les
administrateurs d'AC nommés ou réinitialisés ces 30 derniers jours. Un
administrateur d'AC dont vous avez ouvert ou réinitialisé en dernier le compte
n'approuve pas vos propositions, et vous n'approuvez pas les siennes.

### Sessions et limites de connexion

`auth_idle_minutes` (30 par défaut) et `auth_session_hours` (12) fixent la
fin des sessions. Après cinq échecs de connexion consécutifs pour un compte
depuis une adresse cliente (son réseau /64 en IPv6), ce compte est verrouillé
depuis cette adresse, d'une minute jusqu'à une heure ; les autres adresses ne
sont pas bloquées, et les noms inconnus se verrouillent de même. Un mauvais mot
de passe, un essai pendant le verrouillage, un second facteur faux et un mot de
passe actuel faux sur la page du compte comptent tous. Une adresse qui cumule
30 échecs en un quart d'heure est refusée un moment, jetons d'API faux compris.
Tout cela est inscrit au journal d'audit en `auth.login` `failed` ; les jetons
d'API et mots de passe actuels faux une fois par adresse et par quart d'heure
(`auth.token`, `auth.password.change`). Quand des seconds facteurs faux pour un
même compte viennent de plusieurs adresses, quelqu'un a son mot de passe : le
journal d'audit le dit avec `auth.login.spread`, une fois par compte et par
quart d'heure. Après dix seconds facteurs faux pour un compte, d'où qu'ils
viennent, son second facteur est verrouillé lui aussi, d'une minute jusqu'à
une heure ; réinitialiser le compte lève les verrous.

Une page qui attend le signer et se redemande toute seule ne garde pas la
session ouverte. Tant que Valkey est injoignable, chaque processus web compte
seul les échecs d'une adresse. Les autres requêtes à l'API et à OCSP n'ont pas
de limite dans AINECA : la configuration Nginx d'exemple `aineca.conf` les
limite par adresse (`limit_req`). Faites de même avec un autre proxy. Le proxy
ne voit pas les requêtes de l'écoute mTLS : limitez-les avec le pare-feu si
elle est joignable de loin.

### La clé secrète

Le paquet crée `/etc/aineca/secret_key` une fois. Elle signe les sessions et
scelle les graines des applications d'authentification. La remplacer
déconnecte tout le monde, et plus aucune application d'authentification ne
peut être vérifiée : leurs titulaires se connectent avec une clé de sécurité,
ou un administrateur réinitialise leur compte.

## E-mails et auto-enregistrement

### Envoi d'e-mails

AINECA envoie des messages pour confirmer une adresse, quand quelqu'un crée son
compte ou change d'adresse. Il fonctionne aussi sans e-mail ; ces deux fonctions
sont alors fermées.

Le serveur d'e-mail se règle à l'un de ces deux endroits. Dans les deux cas,
`public_url` doit être renseigné dans le fichier de configuration.

- **Depuis l'interface web**, dans [Réglages](/admin/settings) : le changement
  vaut dès le message suivant, sans redémarrage.
- **Dans le fichier de configuration** : s'il contient `smtp_host`, c'est le
  fichier qui décide de tout, et la page ne fait qu'afficher les réglages.

#### Depuis l'interface web

Renseignez le serveur, le chiffrement, le port et l'expéditeur, puis
**Enregistrer**. Envoyez un message d'essai depuis la même page. **Ne plus envoyer
d'e-mails** retire le serveur.

Si le serveur demande un nom d'utilisateur et un mot de passe, déposez d'abord le
mot de passe sur la machine : il ne se saisit jamais dans une page. Dans
`/etc/aineca/aineca.toml`, sans `smtp_host` :

```toml
smtp_password_file = "/etc/aineca/smtp_password"
smtp_password_host = "smtp.example.org"
```

`smtp_password_host` nomme le seul serveur qui peut recevoir ce mot de passe. Le
**Serveur** saisi dans la page doit porter le même nom. Protégez le fichier et
redémarrez les services comme indiqué plus bas, puis saisissez le nom d'utilisateur
dans la page.

Pour passer du fichier à l'interface web, retirez du fichier `smtp_host`,
`smtp_username` et `mail_from`, et ajoutez `smtp_password_host` s'il garde un mot de
passe : sans cette ligne, AINECA refuse de démarrer.

#### Dans le fichier de configuration

Dans `/etc/aineca/aineca.toml` :

```toml
smtp_host = "smtp.example.org"
smtp_port = 587
smtp_security = "starttls"          # ou "tls" (souvent le port 465)
smtp_username = "aineca"
smtp_password_file = "/etc/aineca/smtp_password"
mail_from = "AINECA <pki@example.org>"
```

Mettez le mot de passe seul dans son fichier, lisible par root et le groupe
`aineca` (`chown root:aineca`, `chmod 640`). Omettez le nom d'utilisateur et le
mot de passe si le serveur n'en demande pas, ainsi que `smtp_password_host`, réservé
à l'interface web. Redémarrez ensuite les services :

```sh
sudo systemctl restart aineca-web aineca-worker
```

#### Dans les deux cas

La connexion est toujours chiffrée, et le certificat du serveur vérifié avec les
certificats auxquels cette machine fait confiance. S'il vient d'une AC interne,
ajoutez sa racine à la machine (voir [Portail public](portal)).
L'absence de chiffrement (`"none"`) n'est acceptée que pour un relais sur cette machine
(`localhost`), comme Postfix.

#### Quand aucun message n'arrive

**Message d'essai**, dans [Réglages](/admin/settings), écrit à n'importe quelle adresse et
dit en quelques secondes ce qui s'est passé. Votre compte n'a pas besoin d'adresse pour
cela. Si la page dit que :

- **le service de tâches ne tourne pas** : c'est le service `aineca-worker` qui envoie
  les messages, pas l'application web ; le serveur d'e-mail ne voit donc aucune
  connexion. Lancez `sudo systemctl enable --now aineca-worker` ;
- **le serveur ne répond pas sur le port…** : un pare-feu bloque la connexion, ou le
  chiffrement choisi n'est pas celui de ce port. STARTTLS va avec le port 587, TLS avec
  le port 465 ;
- **le serveur refuse les connexions** : mauvais port, ou le serveur d'e-mail n'écoute
  pas sur cette adresse ;
- **le certificat n'est pas accepté** : le nom du serveur doit figurer dans son
  certificat, et cette machine doit faire confiance à l'AC qui l'a émis ;
- **le serveur refuse…** : le serveur d'e-mail a bien été joint, et sa propre réponse
  suit ;
- **la configuration n'est pas la même** : `aineca-worker` utilise encore le fichier de
  configuration tel qu'il était à son démarrage. Lancez
  `sudo systemctl restart aineca-worker` après chaque changement de ce fichier, ou de
  celui du mot de passe.

Si le serveur a accepté le message, cherchez dans son propre journal. De ce côté-ci,
`sudo journalctl -u aineca-worker` donne les détails.

Les autres messages qui échouent sont renvoyés après 1, 5 et 15 minutes. Ils ne comptent
pas dans la limite de trois messages par heure à une même adresse. Chaque changement fait
depuis la page est inscrit au journal d'audit en `settings.change`.

### Auto-enregistrement

Par défaut, seuls les administrateurs et les opérateurs d'AE créent des comptes.
Avec l'auto-enregistrement, chacun crée son compte d'abonné depuis le portail.
Personne ne peut s'inscrire tant que :

1. l'envoi d'e-mails ne fonctionne pas ;
2. un administrateur n'a pas coché **Autoriser l'auto-enregistrement** dans
   [Réglages](/admin/settings) ;
3. un [opérateur d'AE](ra) n'y a pas ouvert au moins un profil de certificat.

La personne prouve qu'elle lit son adresse e-mail, puis choisit un nom
d'utilisateur et l'un des profils ouverts, puis un mot de passe et un second
facteur. Elle ne peut demander des certificats que sous ce profil, tant qu'un
opérateur ne lui en donne pas d'autres, et un opérateur approuve toujours chaque
demande.

Le portail ne dit jamais si une adresse a déjà un compte : seul un message envoyé
à cette adresse l'indique. AINECA envoie au plus trois messages par heure à une
même adresse. Décocher la case ferme aussitôt les inscriptions ; les comptes
existants restent.

Le journal d'audit inscrit `settings.change`, `profile.self-registration.allow`
et `withdraw`, et `user.email.confirm`.

## Liens de configuration par e-mail

Cocher **Autoriser les liens de configuration par e-mail pour les abonnés** dans
[Réglages](/admin/settings) permet à qui crée le compte d'un abonné de lui
envoyer son lien de configuration par e-mail, et à un abonné qui n'a jamais
configuré son compte d'en demander un nouveau depuis la page de connexion. C'est
désactivé par défaut et il faut que l'envoi d'e-mails fonctionne.

- Seul un compte dont le seul rôle est abonné reçoit son lien ainsi ; tout autre
  compte le reçoit en main propre.
- Un lien envoyé ne sert qu'une fois, pendant 24 heures, et personne d'autre ne
  le voit : la page dit seulement où il est parti. Un nouveau lien remplace le
  précédent.
- La page de connexion répond de la même façon pour toute adresse. Un lien ne
  part que vers le compte actif d'un abonné jamais configuré, dont le créateur a
  choisi l'e-mail ou dont le titulaire s'est inscrit lui-même. Un compte
  réinitialisé après usage n'en reçoit jamais : son lien est remis en main
  propre.
- AINECA envoie au plus trois messages par heure à une même adresse, trois liens
  de configuration par jour à un même compte, et répond à dix demandes par heure
  depuis une même adresse réseau.
- Le journal d'audit inscrit chaque lien sous `user.setup-link.mail` avant son
  envoi, l'adresse étant conservée à part, là où elle peut être effacée.
- Changer l'adresse ou les rôles d'un compte pas encore configuré retire le lien
  envoyé par e-mail. Rien n'est envoyé à la nouvelle adresse : si le créateur du
  compte avait choisi l'e-mail, son titulaire demande un nouveau lien depuis la
  page de connexion ; sinon, ou dans tous les cas, vous réinitialisez le compte
  et remettez le lien vous-même. Un compte créé par son titulaire ne reçoit
  aucun lien à une nouvelle adresse avant d'être réinitialisé, car cette
  adresse n'est pas confirmée. Tant qu'un lien remis en main propre
  fonctionne, aucun ne part par e-mail ; après une réinitialisation, un compte
  dont le créateur avait choisi l'e-mail reçoit ses liens en main propre
  seulement.

La première personne qui lit la boîte peut configurer le compte. Décocher la
case arrête les liens qui attendent encore d'être envoyés.

## Messages sur une demande

**Administration → Messages sur une demande** ouvre le fil entre l'auteur d'une
demande et l'autorité d'enregistrement, pour toute demande, par son numéro ; les
administrateurs peuvent y lire et y écrire, comme dans l'API
(`/api/v1/admin/requests/<numéro>/messages`). Ils ne sont pas prévenus des
nouveaux messages par e-mail. Chaque message est consigné dans le journal
d'audit (`request.message`) avec son auteur et une empreinte HMAC de son texte,
jamais le texte. Les messages sont supprimés 30 jours après l'émission, le refus
ou le retrait de leur demande : le service des tâches s'en charge environ une
fois par heure, tant qu'il tourne.

## Auto-approbation

Un administrateur d'AC peut permettre aux opérateurs d'un profil d'approuver
leurs propres demandes dans ce profil, quand une seule approbation suffit (voir
les [profils](ca)). Ce choix ne compte que si la case **Permettre
l'auto-approbation dans les profils qui le disent** est cochée ici ; elle ne
l'est pas à l'installation d'AINECA. Décochez-la et plus aucun opérateur
n'approuve sa propre demande, quoi que disent les profils : les demandes
déposées entre-temps demandent un autre opérateur rattaché à leur profil
(rattachez-en un, ou recochez la case), et le service de signature refuse celles
déjà approuvées ainsi ; approuvez-les de nouveau quand un autre opérateur le
peut. Le journal d'audit inscrit `settings.change` avec `setting:self_approval`.
L'API le lit et le change sous le nom `self_approval` dans `/api/v1/settings`.

## La file des tâches (Valkey)

Les pages web déposent des tâches dans Valkey ; `aineca-worker` envoie les
e-mails et chaque `aineca-signer` signe. Qui peut écrire dans Valkey pourrait
leur faire exécuter autre chose. Les services n'exécutent donc que leurs propres
tâches, et **ils refusent de démarrer tant que Valkey exécute des commandes pour
n'importe qui sans mot de passe** : le journal dit alors `Valkey runs commands
for anyone`.

Sur la même machine, le plus simple est le socket de Valkey, réservé à son
groupe. Dans `/etc/valkey/valkey.conf` :

```text
port 0
tls-port 0
unixsocket /run/valkey/valkey-server.sock
unixsocketperm 770
```

`port 0` et `tls-port 0` comptent : un socket réservé à un groupe ne sert à rien
si un port réseau laisse entrer n'importe qui. AINECA le vérifie avec
`CONFIG GET` : si vous renommez ou interdisez cette commande, donnez plutôt un
mot de passe à Valkey. Ne mettez pas d'ACL (`setfacl`) sur le socket : AINECA ne
lit que ses droits. Le paquet met `aineca` et `aineca-signer` dans le
groupe `valkey`, et son `redis_url` est ce socket. Si Valkey a été installé
après AINECA :

```sh
sudo adduser aineca valkey
sudo adduser aineca-signer valkey
sudo systemctl restart valkey-server aineca-web aineca-mtls aineca-worker 'aineca-signer@*'
```

Avec Valkey sur une autre machine, ou sur un port, donnez-lui un mot de passe
(`requirepass`), et mettez l'adresse avec ce mot de passe dans un fichier que
seuls root et le groupe `aineca` peuvent lire :

```sh
echo 'redis://:<mot de passe>@valkey.example.org:6379/0' | sudo tee /etc/aineca/redis_url
sudo chown root:aineca /etc/aineca/redis_url
sudo chmod 640 /etc/aineca/redis_url
```

Puis, dans `/etc/aineca/aineca.toml`, remplacez la ligne `redis_url` par
`redis_url_file = "/etc/aineca/redis_url"`. Les services de signature lisent leur
propre copie : placez le même fichier dans `/etc/aineca-signer`, lisible par root
et le groupe `aineca-signer`, et nommez-le dans chaque
`/etc/aineca-signer/<magasin>.toml`
(`redis_url_file = "/etc/aineca-signer/redis_url"`). Quand le mot de passe change,
changez les deux copies ensemble : rien ne compare ce que contiennent les
fichiers. À travers un réseau, utilisez aussi TLS (`rediss://`). Un fichier
nommé dans une adresse, comme un certificat d'AC pour TLS, se copie de même dans
`/etc/aineca-signer` : les services de signature ne peuvent pas lire
`/etc/aineca`, et une mise à jour liste les réglages qui y renvoient encore. Un compte des ACL de Valkey
(`redis://aineca:<mot de passe>@…`) doit aussi avoir un mot de passe : AINECA
refuse un compte qui en accepte n'importe lequel (`nopass`).

## Mandataire inverse, adresse publique et certificats clients

### Adresse publique

`public_url` est l'adresse que saisissent les utilisateurs, par exemple
`https://pki.example.org`. Les liens de configuration et les clés de sécurité
(WebAuthn) sont construits à partir de ce seul réglage, jamais à partir de
l'adresse qu'annonce une requête (son en-tête `Host`) : une clé enregistrée
pour `pki.example.org` ne fonctionne nulle part ailleurs, et une requête
falsifiée ne peut pas obtenir un lien vers un autre site. Une adresse IP
n'est pas un nom public : avec elle, les clés de sécurité ne sont pas
proposées.

Les formulaires ne sont acceptés que si le navigateur indique qu'ils ont été
envoyés depuis cette adresse (son en-tête `Origin` ou `Referer`), quel que
soit l'en-tête `Host` que transmet le mandataire. Un formulaire refusé pour
cette raison, ou parce que le cookie de session n'est pas revenu, affiche
une page d'erreur qui le dit, et la raison est journalisée
(`journalctl -u aineca-web`, « form refused »). Le cookie de session demande
HTTPS : AINECA ouvert en HTTP simple, ailleurs que sur `localhost`, ne peut
pas garder de session.

Les navigateurs reçoivent la consigne de n'utiliser que HTTPS pendant deux ans
(`hsts_max_age`, en secondes ; 0 n'envoie rien), pour les noms sous le nom
public aussi. Mettez `hsts_subdomains = false` quand des sites sous le même nom
sont encore en HTTP simple ; les navigateurs qui ont déjà reçu la consigne la
gardent jusqu'à son terme.

### Adresse de vérification des certificats

`validation_url` est l'adresse où les programmes trouvent les CRL, les certificats
des AC et les réponses OCSP :

```toml
validation_url = "http://pki.example.org"
```

Elle est en **HTTP** simple, sans le `s` : ce qu'elle sert est public et signé, et un
programme pourrait avoir besoin de ces fichiers pour vérifier un serveur HTTPS.
Réglez-la avant d'émettre les premiers certificats : elle est inscrite dans chacun et
ne peut plus y être changée. Tant qu'elle n'est pas réglée, les certificats ne disent
pas où les vérifier. Réglez-la dans `/etc/aineca/aineca.toml` et dans chaque
`/etc/aineca-signer/<magasin>.toml` : ce sont les services de signature qui
l'inscrivent dans les certificats. Après un changement, redémarrez-les :
`sudo systemctl restart 'aineca-signer@*'`.

Le nom peut être le même que dans `public_url`. Le mandataire doit alors transmettre
`/pki/` en HTTP et rediriger le reste vers HTTPS, comme le font les exemples de
`/usr/share/doc/aineca/examples/deploy/`. Pour le vérifier :

```sh
curl -I http://pki.example.org/pki/ca/<nom de l'AC>.crt
```

La réponse doit être `200`, pas une redirection.

Les requêtes OCSP disent quels certificats vos utilisateurs rencontrent : AINECA ne
les journalise pas. Les exemples demandent au mandataire de ne pas le faire non plus.

### Mandataires de confiance

AINECA fonctionne derrière un mandataire inverse, qui lui indique l'adresse
du client et s'il a utilisé HTTPS, dans les en-têtes `X-Forwarded-For` et
`X-Forwarded-Proto`. N'importe quel client peut aussi envoyer ces en-têtes :
AINECA ne les croit donc que s'ils viennent des mandataires listés dans
`trusted_proxies` :

```toml
# Le mandataire de cette machine (la valeur par défaut du paquet) :
trusted_proxies = ["127.0.0.1", "::1"]
# Traefik sur une autre machine, puis Nginx sur celle-ci :
trusted_proxies = ["10.0.0.10", "127.0.0.1", "::1"]
```

Listez les mandataires eux-mêmes, jamais un réseau où se trouvent aussi des
clients. Sans ce réglage, aucun en-tête transmis n'est cru : dans les journaux,
toutes les requêtes semblent venir du mandataire, et tous les utilisateurs partagent
les mêmes limites de tentatives de connexion et d'inscription. Les en-têtes qui
indiquent l'hôte, le port ou le préfixe sont toujours ignorés.
Ce réglage remplace `proxy_fix_hops`, qu'AINECA refuse désormais.
Lors d'une mise à jour, le paquet le signale si `proxy_fix_hops` figure
encore dans `/etc/aineca/aineca.toml`.

Pour vérifier, ouvrez les [Réglages](/admin/settings) : **Votre adresse, vue par
AINECA** doit être celle de votre propre machine, pas celle d'un mandataire. Si c'est
celle d'un mandataire, ajoutez-la à `trusted_proxies` et redémarrez `aineca-web`.
Chaque mandataire doit aussi transmettre l'en-tête en y ajoutant l'adresse qu'il voit,
comme dans les exemples (`$proxy_add_x_forwarded_for` pour Nginx).

Dans le journal des accès (`journalctl -u aineca-web`), chaque requête porte
l'adresse du client dans `client`, puis `peer`, la machine qui s'est vraiment
connectée, et `forwarded_for`, l'en-tête tel que reçu : un client peut y écrire
n'importe quoi, ne vous en servez que pour une enquête (voir *Journaux des
services* plus bas).

Les liens à usage unique (configuration d'un compte, inscription, changement
d'adresse e-mail) portent leur secret dans l'adresse : AINECA écrit `[hidden]` à
sa place, dans l'adresse et dans la page d'origine (referrer).
Le journal des erreurs d'une requête qui a échoué les masque aussi. Un mandataire
placé devant tient son propre journal, que les exemples ne nettoient pas : excluez-en
`/setup/`, `/register/` et `/account/email/`, comme les exemples le font pour
`/pki/`, ou nettoyez-les, dans l'adresse et dans la page d'origine.

### Derrière un mandataire qui termine TLS

Quand un autre mandataire (le reverse proxy de NetBird, Cloudflare Tunnel,
un répartiteur de charge) reçoit les connexions HTTPS des navigateurs et
transmet en HTTP simple au Nginx de cette machine, laissez Nginx indiquer
lui-même le nom public et le schéma : ces mandataires transmettent souvent
l'adresse du serveur en `Host`. L'exemple
`/usr/share/doc/aineca/examples/deploy/nginx/aineca-behind-proxy.conf` le
fait. Dans celui-ci :

- Nginx n'écoute que sur l'adresse de cette machine sur le lien privé (son
  adresse NetBird), et n'accepte que l'adresse du mandataire de tête
  (`allow`, puis `deny all`) : il affirme à AINECA que chaque requête est
  arrivée en HTTPS.
- `set_real_ip_from` avec l'adresse du mandataire de tête reprend l'adresse
  du client dans son `X-Forwarded-For`, pour les journaux et les limites. Il faut
  l'adresse que voit Nginx, celle du lien privé.
- `public_url` est le nom qu'utilisent les navigateurs, et `trusted_proxies`
  peut rester `["127.0.0.1", "::1"]` : AINECA n'entend que le Nginx local. Sans
  `set_real_ip_from`, ajoutez-y aussi l'adresse du mandataire de tête.

L'écoute mTLS n'est pas joignable à travers un tel mandataire, puisqu'il
termine la connexion TLS à laquelle appartient le certificat client.

### Certificats clients

Les certificats clients servent aux programmes : l'API REST et, plus tard,
les protocoles d'inscription. Ils ne servent pas à se connecter aux pages
web, où les personnes utilisent un mot de passe et un second facteur.

Ils sont vérifiés par un écouteur dédié, le service `aineca-mtls`. Son
gunicorn termine lui-même TLS et n'accepte qu'un certificat client émis par
les AC que vous choisissez ; AINECA lit ce certificat sur la connexion TLS,
jamais dans un en-tête, et n'y sert que l'API et les protocoles. Chaque
utilisateur enregistre son certificat depuis la page de son compte ; ce
certificat l'identifie alors à lui seul.

On joint l'écouteur sur un port dédié, par exemple
`https://pki.example.org:8443`, ou sur un nom dédié, par exemple
`mtls.pki.example.org`, à travers un mandataire frontal en **passthrough
TCP** : le mandataire aiguille la connexion selon le nom demandé par le
client (SNI), sans la déchiffrer.

1. Placez le certificat de l'écouteur et les AC des clients dans
   `/etc/aineca/mtls/`, lisibles par le groupe `aineca`, et sa clé privée
   dans `/etc/aineca/mtls/privkey.pem`, lisible par root seul : systemd la
   transmet à `aineca-mtls` et à lui seul.
2. Dans `/etc/aineca/aineca.toml` :

   ```toml
   mtls_bind = "[::]:8443"
   mtls_cert_path = "/etc/aineca/mtls/fullchain.pem"
   mtls_client_ca_path = "/etc/aineca/mtls/client-ca.pem"
   ```

3. `sudo systemctl enable --now aineca-mtls`, puis redémarrez `aineca-web`
   pour que les pages de compte proposent d'enregistrer un certificat.

L'écouteur exige TLS 1.2 ou plus récent, et vérifie la chaîne et les dates
du certificat, et AINECA refuse les certificats qu'il a émis puis révoqués. Pour un
certificat d'une autre PKI, AINECA ne télécharge pas les CRL de cette PKI et
n'interroge pas son répondeur OCSP : quand elle le révoque, retirez-le de son
compte, c'est ce qui l'arrête.
Derrière un passthrough, l'écouteur voit l'adresse du mandataire frontal, pas celle
du client.

### Exemple avec Traefik

`/usr/share/doc/aineca/examples/deploy/traefik/aineca.yml` place Traefik
(en 10.0.0.10) devant AINECA (en 10.0.0.20) : il termine TLS pour les pages
web et laisse passer le nom mTLS sans le déchiffrer. Avec gunicorn lié à
l'adresse privée (`AINECA_GUNICORN_BIND=10.0.0.20:8000` dans
`/etc/default/aineca`) :

```toml
public_url = "https://pki.example.org"
trusted_proxies = ["10.0.0.10"]
mtls_bind = "10.0.0.20:8443"
```

La partie Traefik, dans son fournisseur de fichiers :

```yaml
http:
  routers:
    aineca:
      rule: "Host(`pki.example.org`)"
      entryPoints: [websecure]
      service: aineca
      tls:
        certResolver: letsencrypt
  services:
    aineca:
      loadBalancer:
        servers:
          - url: "http://10.0.0.20:8000"
tcp:
  routers:
    aineca-mtls:
      rule: "HostSNI(`mtls.pki.example.org`)"
      entryPoints: [websecure]
      service: aineca-mtls
      tls:
        passthrough: true
  services:
    aineca-mtls:
      loadBalancer:
        servers:
          - address: "10.0.0.20:8443"
```

Traefik remplace les en-têtes `X-Forwarded-*` envoyés par les clients, tant
que son point d'entrée n'a pas de `forwardedHeaders.trustedIPs`. Le
certificat de l'écouteur pour `mtls.pki.example.org` se trouve sur la
machine d'AINECA, puisque Traefik ne déchiffre jamais ce trafic. Ne laissez
que Traefik joindre les ports 8000 et 8443.

## Journal d'audit

Le [journal d'audit](/admin/audit/) consigne toute action sur une clé ou une
AC : magasins de clés créés, clés générées et détruites, certificats et
demandes d'AC signés, CRL signées ou importées, clés OCSP certifiées et réponses
signées, démarrage et arrêt du service de signature, ainsi que
les vérifications, points de contrôle et imports du journal lui-même. Chaque
entrée indique qui a agi, sur quoi, quand, et si l'action a réussi. Les mêmes
entrées sont disponibles par l'API sous `/api/v1/audit/`.

Chaque entrée contient l'empreinte SHA-256 de la précédente : une entrée
modifiée, supprimée ou déplacée rompt la chaîne. La base de données refuse en
outre de modifier ou de supprimer des entrées. Toutes les dix minutes, le
service de signature signe un *point de contrôle* : une déclaration qui fige
la chaîne jusqu'à sa dernière entrée, signée par la clé d'audit. Quelqu'un qui
a accès à la base ne peut ni altérer d'anciennes entrées sans rompre la
chaîne, ni reconstruire la chaîne sans la clé d'audit.

**Vérifier la chaîne** recalcule toutes les empreintes et contrôle la
signature de chaque point de contrôle. Comparez les empreintes des clés
d'audit affichées avec celles notées lors de la cérémonie de clés : une
empreinte inconnue signifie que quelqu'un a signé avec une autre clé. La même
vérification s'obtient en ligne de commande avec `aineca-manage audit verify`,
qui se termine avec le code 1 quand la chaîne ne se vérifie pas. La
vérification lit la chaîne telle qu'elle était à son début : les entrées
écrites entre-temps attendent la suivante.

Depuis les pages et l'API, c'est le service de tâches qui vérifie, car une
longue chaîne prend plus de temps qu'une page ne peut attendre : la page montre
que la vérification attend, puis qu'elle tourne, puis ce qu'elle a trouvé. Une
seule vérification tourne à la fois ; la redemander entre-temps montre celle en
cours. Si le service de tâches ne tourne pas, la vérification l'attend. Si elle
s'arrête avant la fin, la page le dit : demandez-en une autre. Dans l'API,
`POST /api/v1/audit/verifications` répond 202 avec la vérification, et
`GET /api/v1/audit/verifications/<id>` la suit jusqu'à ce que son `state` soit
`done` (ou `stopped`). La ligne de commande vérifie elle-même, sans le service
de tâches. Chaque vérification est gardée 30 jours. Pendant qu'une longue
vérification tourne, les messages qu'envoie le service de tâches, comme les liens
de réinitialisation du mot de passe, attendent qu'elle finisse.

### Adresses e-mail et noms

Une entrée ne peut pas être modifiée, alors que les données d'une personne
doivent pouvoir être effacées. Les entrées gardent donc le nom d'utilisateur,
qui dit qui a fait quoi, mais ni l'adresse e-mail ni le nom affiché d'un compte,
ni le sujet ou l'émetteur d'un certificat client, ni le nom donné à un jeton ou
à une clé de sécurité (le nom d'un jeton reste toutefois dans l'auteur de ce
qu'il fait), ni le nom d'utilisateur et l'adresse d'expéditeur du serveur de
mail. À leur place, une entrée garde une référence et un HMAC de la valeur ; la
valeur elle-même est conservée à côté de la chaîne, sous **Valeurs
personnelles** sur la page de l'entrée, et dans le champ `personal` de l'API.
Une fois une valeur effacée, l'entrée ne la dit plus, et la chaîne se vérifie
toujours. Une valeur modifiée après coup apparaît comme *modifiée*.

L'effacement viendra avec les règles de conservation d'une version ultérieure :
AINECA n'efface pas encore ces valeurs, et les pages web ne le peuvent pas. Les
entrées écrites par les versions antérieures gardent les valeurs qu'elles
contenaient. La copie envoyée à syslog ne garde elle aussi que la référence,
mais les copies antérieures, et les sauvegardes de la base, gardent ce qu'elles
contenaient jusqu'à la fin de leur propre conservation.

### Mettre en place la clé d'audit et les points de contrôle

Aucun point de contrôle n'est signé tant que ce n'est pas fait :
`aineca-manage audit verify` affiche alors `points de contrôle vérifiés : 0`.
Ensuite, toutes les dix minutes, un minuteur demande au service de signature qui
détient la clé d'audit de signer les entrées ajoutées depuis le dernier point
de contrôle, s'il y en a.

1. Créez la clé d'audit dans un magasin du service de signature en ligne, et
   reportez son identifiant et son empreinte dans le procès-verbal de la
   cérémonie :

   ```sh
   sudo aineca-signer generate-key issuing audit-2026 ec-p384
   ```

2. Dans `/etc/aineca/aineca.toml`, et dans chaque
   `/etc/aineca-signer/<magasin>.toml` :

   ```toml
   audit_keystore = "issuing"          # le magasin qui détient la clé d'audit
   audit_key_id = "<identifiant>"      # affiché par generate-key
   ```

3. Redémarrez le service de signature et lancez le minuteur des points de
   contrôle :

   ```sh
   systemctl restart aineca-signer@issuing
   systemctl enable --now aineca-audit-checkpoint.timer
   ```

Le service de signature se connecte à PostgreSQL sous son propre rôle,
`aineca-signer`, sans mot de passe. Il peut ajouter des entrées d'audit et des
points de contrôle, lire les demandes approuvées avec leur profil et leur AC,
ajouter des certificats, et lire la version du schéma, qu'il vérifie à son
démarrage. Il ne peut ni lire les comptes, ni approuver une demande. Le paquet crée ce rôle quand PostgreSQL tourne sur la même machine,
et `aineca-manage db upgrade` renouvelle ses droits. Pour une base sur une
autre machine, créez-y un rôle, lancez
`sudo aineca-manage db grant-signer <rôle>` et réglez `signer_database_url_file`
dans `/etc/aineca/aineca.toml` et dans le fichier de chaque service de signature,
`/etc/aineca-signer/<magasin>.toml` (voir « Rôles de la base de données » plus
bas).

**Signer un point de contrôle maintenant**, sur la page du journal d'audit, en
demande un tout de suite, par exemple avant une inspection.

Chaque demande de point de contrôle est consignée (`audit.checkpoint`,
demandé) avant de partir vers le service de signature. Tant qu'un point de
contrôle demandé par le minuteur attend encore, par exemple quand le service
de signature est arrêté, le minuteur n'en demande pas d'autre : une longue
panne ne remplit pas le journal.

### Machine racine hors ligne

Une machine sans base de données, comme la machine racine hors ligne, consigne
ses cérémonies de clés dans un journal d'événements de clés : donnez
`--audit-log FICHIER` à chaque commande `aineca-signer` (voir la page d'aide
de l'AC). Ce fichier est chaîné de la même façon. Rapportez-le sur un support
amovible et importez-le depuis
[Importer un journal d'événements de clés](/admin/audit/import), ou par l'API.
Un import vérifie d'abord tout le fichier : si une ligne a été modifiée, rien
n'est importé et le refus est lui-même consigné. Importer une copie plus
récente du même fichier n'ajoute que ses nouvelles lignes. Pendant une
cérémonie, une phrase de passe ou un PIN erroné saisi pour un magasin de clés
est aussi consigné (`keystore.open`, en échec), comme un PIN verrouillé.

Les entrées importées restent distinctes de celles d'AINECA : leur action et
leur auteur commencent par `offline.`, par exemple `offline.ca.create-root`
par `offline.max via aineca-signer create-root`. Un journal ne contient que les étapes qu'`aineca-signer`
consigne (magasins de clés, clés, certificats racine et subordonnés, demandes,
CRL, destructions de clés, démarrages et arrêts, pannes de syslog), chaque ligne chaînée à la
précédente ; toute autre ligne fait refuser le fichier entier. Les lignes
écrites avant le chaînage des journaux ne sont acceptées qu'au début d'un
journal, couvertes par une ligne chaînée qui les suit. Un journal compte au
plus 2 000 lignes : au-delà, commencez un nouveau fichier sur la machine hors
ligne (`--audit-log` avec un autre nom) et importez chacun.

## Copie du journal d'audit vers syslog

Chaque entrée d'audit est aussi envoyée à syslog, pour qu'un serveur de
journaux central ou un SIEM comme Wazuh la reçoive aussitôt. Le journal
d'audit en base reste la référence ; syslog n'en détient qu'une copie. Quand
syslog est injoignable, l'action a quand même lieu : la première copie perdue
est consignée dans le journal d'audit (`audit.syslog.failed`), tout comme le
retour à la normale (`audit.syslog.restored`, avec le nombre de copies
perdues). Un récepteur qui cesse de lire ne retient rien : sur cette machine (journald,
une socket Unix), une copie qui ne trouve pas de place est abandonnée aussitôt.
Un récepteur réseau a deux secondes ; après une telle attente, ou un nom qui ne
se résout pas, les copies sont abandonnées pendant 30 secondes. Les copies
abandonnées sont comptées dans `audit.syslog.restored`.

Chaque message suit la RFC 5424, avec le nom d'application `aineca-audit`,
l'action comme identifiant de message, les données structurées
`[aineca@32473 seq=… action=… outcome=… actor=… target=… hash=…]`, et l'entrée
complète en JSON dans le message. Les actions réussies sont envoyées avec la
gravité *notice*, celles en échec ou refusées avec *warning*.

Réglages dans `/etc/aineca/aineca.toml` :

- `audit_syslog` : où envoyer la copie. `journald` (par défaut) l'envoie au
  journal local, où rsyslog la récupère ; les champs de l'entrée sont aussi
  des champs du journal (`AINECA_ACTION`, `AINECA_OUTCOME`, etc.).
  `unix:/dev/log` l'envoie au socket syslog local ; `udp:hôte:port` ou
  `tcp:hôte:port` à un relais syslog ; `off` n'envoie rien.
- `audit_syslog_facility` : la facility, `authpriv` par défaut.
- `audit_syslog_sd_id` : l'identifiant des données structurées,
  `aineca@32473` par défaut.

AINECA ne chiffre pas la copie lui-même : l'envoyer au serveur central en TLS
(RFC 5425) revient à rsyslog. Installez `rsyslog-gnutls`, placez le certificat
de l'AC du serveur central et le certificat client de cette machine dans
`/etc/rsyslog.d/tls/`, et ajoutez `/etc/rsyslog.d/60-aineca.conf` :

```text
global(
  DefaultNetstreamDriver="gtls"
  DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/ca.pem"
  DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/client.pem"
  DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/client.key"
)
# Retirez cette ligne si /etc/rsyslog.conf charge déjà imjournal.
module(load="imjournal" StateFile="imjournal.state")

# RFC 5424, avec les données structurées d'AINECA tirées des champs du journal.
template(name="AinecaAudit" type="string"
  string="<%PRI%>1 %TIMESTAMP:::date-rfc3339% %HOSTNAME% %APP-NAME% %PROCID% %$!AINECA_ACTION% %$!AINECA_SD% %msg%")

if $programname == "aineca-audit" then {
  action(type="omfwd" target="logs.example.org" port="6514" protocol="tcp"
         TCP_Framing="octet-counted" Template="AinecaAudit"
         StreamDriver="gtls" StreamDriverMode="1"
         StreamDriverAuthMode="x509/name"
         StreamDriverPermittedPeers="logs.example.org"
         queue.type="LinkedList" queue.filename="aineca-audit"
         queue.saveOnShutdown="on" action.resumeRetryCount="-1")
  stop
}
```

La file d'attente sur disque conserve les messages tant que le serveur
central est injoignable.

### Wazuh

Sur le serveur de journaux central, recevez en TLS et écrivez les messages
JSON dans un fichier dédié, une entrée par ligne :

```text
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1"
       StreamDriver.AuthMode="x509/certvalid")
input(type="imtcp" port="6514")

template(name="AinecaJson" type="string" string="%msg%\n")
if $app-name == "aineca-audit" then {
  action(type="omfile" file="/var/log/aineca/audit.json" template="AinecaJson")
  stop
}
```

Faites lire ce fichier à Wazuh en JSON, dans `ossec.conf` (agent ou
gestionnaire) :

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/aineca/audit.json</location>
</localfile>
```

Chaque entrée porte `"aineca_audit": 1`, que reconnaissent les règles
ci-dessous. Placez-les dans `/var/ossec/etc/rules/aineca.xml` sur le
gestionnaire :

```xml
<group name="aineca,">
  <rule id="100500" level="3">
    <decoded_as>json</decoded_as>
    <field name="aineca_audit">^1$</field>
    <description>AINECA: $(action) $(outcome) by $(actor) on $(target)</description>
  </rule>
  <rule id="100501" level="10">
    <if_sid>100500</if_sid>
    <field name="outcome">^failed$|^refused$</field>
    <description>AINECA: $(action) $(outcome) by $(actor) on $(target)</description>
  </rule>
  <rule id="100502" level="12">
    <if_sid>100500</if_sid>
    <field name="action">^key.destroy$|^audit.syslog.failed$</field>
    <description>AINECA: $(action) by $(actor) on $(target)</description>
  </rule>
</group>
```

Testez-les avec `/var/ossec/bin/wazuh-logtest`, puis redémarrez le
gestionnaire.

## Rôles de la base de données

AINECA utilise trois rôles PostgreSQL, pour que les pages web ne puissent pas
réécrire la chaîne d'audit, même si quelqu'un en prend le contrôle :

| Rôle | Qui l'utilise | Ce qu'il peut faire |
| --- | --- | --- |
| `aineca-owner` | `aineca-manage db` | Possède les tables, passe les migrations, donne les droits |
| `aineca` | les pages web, `aineca-worker`, `aineca-manage audit` et `user` | Lit et écrit les tables d'AINECA, mais ne fait qu'ajouter à la chaîne d'audit et aux valeurs personnelles auxquelles elle renvoie |
| `aineca-signer` | `aineca-signer` | Ajoute des entrées d'audit et des points de contrôle, émet, publie |

Seul le propriétaire d'une table peut désactiver ce qui refuse de modifier une
entrée d'audit : le rôle du web ne possède donc rien. La tête de la chaîne
n'avance que lorsqu'une entrée qui la suit est ajoutée : aucun rôle ne peut la
placer ailleurs.

Avec PostgreSQL sur la même machine, le paquet crée `aineca-owner` (un
utilisateur système et son rôle, sans mot de passe) et `aineca-signer`. Sur une
installation faite quand le rôle du web possédait les tables, il les transmet à
`aineca-owner` lors de la mise à jour, puis redonne ses droits à `aineca`.

Pour une base sur une autre machine, créez-y les trois rôles, faites
d'`aineca-owner` le propriétaire de la base, et donnez l'adresse de chacun, avec
son mot de passe, dans un fichier nommé dans `/etc/aineca/aineca.toml` :
`owner_database_url_file` et `signer_database_url_file`, et ce dernier aussi dans
le fichier de chaque service de signature, `/etc/aineca-signer/<magasin>.toml`. Seul le processus qui
utilise un identifiant lit son fichier : les pages web ne les détiennent donc
jamais. Rendez chaque fichier lisible par son seul utilisateur, par exemple
`sudo install -o root -g aineca-owner -m 0640 owner-url /etc/aineca/owner-url`,
et `sudo install -o root -g aineca-signer -m 0640 signer-url /etc/aineca-signer/signer-url`
pour les services de signature. Pour transmettre
les tables d'une installation plus ancienne, donnez la sortie de
`aineca-manage db handover` à `psql` en superutilisateur, dans la base
d'AINECA, puis lancez `aineca-manage db upgrade`.

`aineca-manage db upgrade` et les commandes `grant-*` refusent d'agir tant que
le rôle du web possède encore les tables, la base ou le schéma `public`, ou peut
y créer des objets : il pourrait alors défaire ce qui protège la chaîne d'audit.

### La note du dernier point de contrôle

Le service de signature qui signe les points de contrôle d'audit note le dernier
dans `/var/lib/aineca-signer-state/<magasin>/audit-checkpoint-<magasin>.json`,
hors de la base. Il refuse de signer quand le dernier point de contrôle de la
base n'est pas celui-là : quelqu'un qui a supprimé des points de contrôle pour
réécrire la chaîne est arrêté là. Sauvegardez `/var/lib/aineca-signer-state`
avec les magasins de clés de `/var/lib/aineca-signer`. Après avoir restauré la base depuis une sauvegarde antérieure au
dernier point de contrôle, le service de signature refuse, à juste titre : une
fois vérifié avec `aineca-manage audit verify` que la chaîne restaurée est
intacte, supprimez ce fichier, et il repart du dernier point de contrôle de la
base.

Quand des rôles sont partagés, AINECA fonctionne encore, mais
`aineca-manage db upgrade` et le service de signature le disent à chaque
démarrage : la protection de la chaîne d'audit repose alors sur les seuls points
de contrôle signés et la copie syslog.

## Journaux des services

`aineca-web`, `aineca-mtls`, `aineca-worker` et chaque `aineca-signer@` écrivent
leurs journaux dans le journal du système, un objet JSON par ligne : `time` (UTC),
`level`, `service`, `logger` et `message`, et après un échec, `exception` avec la
pile d'appels. Un saut de ligne ou un caractère de contrôle envoyé par un client
reste dans sa valeur : personne ne peut ajouter une ligne de son cru. Un
collecteur de journaux lit les champs sans motif. Un service qui refuse de démarrer
dit pourquoi en texte simple, comme les erreurs de la journalisation elle-même ;
pour lire les deux vous-même :

```sh
journalctl -u aineca-web -o cat | jq -R 'fromjson? // .'
```

Une requête du journal des accès porte aussi `request` : `client`, `method`,
`path`, `query`, `protocol`, `status`, `bytes`, `referrer`, `user_agent`,
`duration_ms`, `peer` et `forwarded_for`. Son `message` garde la ligne habituelle
d'un serveur web. Les requêtes au répondeur OCSP ne sont pas journalisées ; les
métriques les comptent.

Les commandes qu'un administrateur lance (cérémonies `aineca-signer`, `flask`)
écrivent toujours du texte simple, pour une personne. `AINECA_GUNICORN_LOG_LEVEL`
dans `/etc/default/aineca` fixe le niveau le plus bas qu'écrivent les services web
(`info` par défaut).

## Mettre AINECA à jour

Installez le nouveau paquet comme la première fois :
`sudo apt install ./aineca_<version>_amd64.deb`. Le paquet construit
l'environnement Python de la nouvelle version à côté de celui en service, et ne
bascule qu'une fois qu'il est complet. Si la construction échoue, les services
continuent avec la version d'avant, le paquet reste à moitié configuré, et le
message dit pourquoi : corrigez la cause, puis lancez
`sudo dpkg --configure -a`.

Quand la nouvelle version a besoin de ses migrations de base, le paquet arrête
les services au lieu de les redémarrer sur l'ancien schéma, et affiche quoi
lancer, par exemple :

```sh
sudo aineca-manage db upgrade && sudo systemctl start aineca-web.service aineca-worker.service
```

Lancez-le tel qu'il est affiché : la liste reprend les services qui tournaient.
Un service de signature qui ne peut pas lire son fichier de réglages n'y figure
pas, et il est nommé à part. Migrez pendant que les services sont arrêtés : le
code de la version d'avant ne doit pas écrire dans le nouveau schéma. Jusqu'au
redémarrage de la machine, le paquet retient ce qu'il a arrêté : une fois le
schéma à jour, `sudo dpkg-reconfigure aineca` ou la mise à jour suivante les
redémarre. Si quelqu'un en a démarré un entre-temps, même pour l'arrêter
ensuite, le paquet oublie toute la liste et n'en démarre aucun.

S'ils démarrent avant les migrations, par exemple au redémarrage de la
machine, les pages web, l'écoute mTLS, le traitement des tâches, le point de
contrôle d'audit et les services de signature refusent de tourner sur un autre
schéma que le leur, et disent pourquoi dans le journal. Un service de
signature vérifie avant d'ouvrir ses clés : un rôle de signature créé à la main
a besoin une fois de `sudo aineca-manage db upgrade`, ou de
`db grant-signer <rôle>`, pour lire la version du schéma, et le paquet dit quand
il ne le peut pas. Les services activés réessaient, et
tournent dès que le schéma est le bon. Ils ne démarrent sans vérifier que si la
base est injoignable à leur démarrage : ils l'attendent 5 secondes, sauf si
`connect_timeout` dans son adresse ou un `PGCONNECT_TIMEOUT` positif dit autrement.

`aineca-manage db status` dit à tout moment si le schéma est celui qu'il faut à
cette version : code de sortie 0 s'il l'est, 3 quand des migrations attendent, 4
quand la base vient d'une version plus récente d'AINECA, et 1 quand elle ne peut
pas être lue. Après un retour à un paquet plus ancien (code 4), ses services
restent arrêtés : réinstallez la version plus récente, qui les redémarre. Les
versions du paquet d'avant cette vérification laissent les environnements
`/opt/aineca/venv-*` quand elles remplacent celle-ci : supprimez-les à la main.

L'environnement de la version d'avant part à la mise à jour suivante, ou plus
tard si un processus s'en sert encore. `aineca-manage db upgrade` termine en
disant si la base est à jour.

### Désinstaller AINECA

`apt purge aineca` supprime les réglages, la clé secrète et les fichiers de la
partie web. Il ne supprime jamais les clés privées des signataires, les phrases
de passe chiffrées qui les ouvrent ni les notes des signataires
(`/var/lib/aineca-signer`, `/var/lib/aineca-signer-state`,
`/etc/aineca/credentials`), ni la base de données, et il dit lesquelles restent.
Supprimez-les vous-même quand les clés ne servent plus, après une sauvegarde si
elles servent encore.

## Ligne de commande

`aineca-manage` exécute les commandes côté serveur : `db` pour le schéma de la
base de données, sous l'utilisateur `aineca-owner`, puis `audit` pour la chaîne
d'audit et `user` pour les comptes quand aucun administrateur ne peut se
connecter, sous l'utilisateur `aineca`. Lancez-le en root
(`sudo aineca-manage ...`) ou sous cet utilisateur : depuis un autre compte, il
s'arrête en le disant, puisque la base de données n'accepte qu'eux.
`aineca-manage --help` les liste, et chaque commande a un `--help` avec ses
options et des exemples réels, par exemple `aineca-manage user create --help`.
L'aide et les messages sont en français quand la locale est française
(`LANG=fr_FR.UTF-8`, ou `LANGUAGE=fr`), et en anglais sinon ; un script qui
les lit fixe `LANGUAGE=en`.

Le paquet installe la complétion pour bash et zsh : appuyez sur Tab pour
compléter les commandes, les options et leurs valeurs. `aineca-manage user
reset` et `aineca-manage user update` complètent les noms d'utilisateur en
root ou en `aineca`. zsh affiche
les descriptions dans la langue de la locale. Dans zsh, la complétion a besoin
de `compinit`, que la plupart des configurations chargent déjà ; dans bash, du
paquet `bash-completion`.

## Logo

Le logo en haut à gauche existe en une version par thème. La page des réglages
ne les propose pas encore : l'exploitant du serveur les remplace dans
`/etc/aineca/aineca.toml` :

- `logo_path` : le logo du thème clair ;
- `logo_dark_path` : le logo du thème sombre. S'il n'est pas défini,
  `logo_path` sert dans les deux thèmes.

Chacun est un fichier PNG, WebP ou SVG, affiché sur 40 pixels de haut. Sans ces
réglages, ce sont les logos d'AINECA qui s'affichent.
