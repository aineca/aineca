# Autorité de certification

Les administrateurs d'AC gèrent les autorités de certification elles-mêmes.

AINECA fait fonctionner deux hiérarchies côte à côte : une hiérarchie classique
(courbe elliptique P-384), acceptée aujourd'hui par tous les clients, et une
hiérarchie post-quantique (ML-DSA-87). Une AC ne certifie jamais une clé de
l'autre hiérarchie.

AINECA n'accepte que des clés robustes pour ses AC : courbe elliptique P-384 ou
plus, RSA 3072 bits ou plus, ou ML-DSA (post-quantique).

Les pages [Certification](/ca/) demandent le rôle d'administrateur d'AC. Elles
présentent les AC et les profils de certificat. Les AC elles-mêmes sont créées
en ligne de commande, lors d'une cérémonie de clés (voir plus bas). Les
cérémonies avec dépositaires de clés sont prévues.

## Autorités

Après une cérémonie, importez le certificat de chaque AC avec
[Importer un certificat d'AC](/ca/import) : la racine d'abord, puis les AC
subordonnées. AINECA vérifie le certificat, sa signature, son émetteur et la
robustesse de sa clé, et tout le chemin jusqu'à la racine : aucune AC au-dessus
ne doit être révoquée ni expirée, et chacune doit permettre autant de niveaux
d'AC en dessous d'elle. Une AC doit pouvoir signer des CRL, et n'avoir aucune
extension critique qu'AINECA ne connaît pas. Une clé qu'une autre AC possède déjà
est refusée : un nouveau certificat pour cette clé met à jour l'AC qui l'a.

Recopiez dans le formulaire le `certificate sha256` du procès-verbal de la
cérémonie : si le fichier a été remplacé en chemin, l'import est refusé. Cette
empreinte est obligatoire quand aucun service de signature de cette instance ne
détient la clé qui a signé le certificat, comme pour une racine et les AC
qu'elle signe sur la machine hors ligne : l'empreinte, notée pendant la
cérémonie et transportée à part du fichier, est alors la seule preuve que le
fichier est bien celui signé là-bas. Il en va de même quand on remplace le
certificat d'une AC. N'importez que des certificats, jamais une clé privée.

Dès son import, une AC apparaît sur la page publique
[Autorités](/authorities/), où tout le monde peut voir son nom, son sujet et son
empreinte, et télécharger son certificat et sa chaîne, sans compte.
Quand un signataire de cette instance détient sa clé, sa première CRL est
demandée aussitôt, sans attendre la tournée suivante du signataire.

La page d'une AC montre ses empreintes, sa validité et ce qu'elle publie sur les
révocations, et propose les mêmes téléchargements. **Retirer** fait oublier à AINECA une AC importée par erreur,
tant qu'aucune autre AC ni aucune version de profil ne l'utilise. La clé de l'AC
n'est pas détruite et son certificat reste valable.

### Renouveler le certificat d'une AC

Le certificat d'une AC se renouvelle avant son expiration, ou après, avec la même
clé et le même nom :

1. Refaites la cérémonie avec la même clé et le même `--subject` : `create-root`
   pour une racine ; `create-request`, puis `sign-subordinate`, pour une AC
   subordonnée. Écrivez le résultat dans un nouveau fichier.
2. Sur la page de l'AC, choisissez **Mettre à jour le certificat** et importez le
   nouveau.

Les certificats émis par l'AC restent valides, ses profils continuent, et le
nouveau certificat est publié aux mêmes adresses. Le journal d'audit inscrit
`ca.update` et conserve l'ancien certificat. AINECA le garde aussi : il reste
valide jusqu'à son expiration, donc révoquer l'AC le révoque aussi, dans la CRL
de l'AC qui l'a émis.

Un certificat d'une autre émettrice change la chaîne de confiance de l'AC : deux
administrateurs d'AC en décident. **Mettre à jour le certificat** le propose
alors, avec son SHA-256, et un second administrateur d'AC l'approuve sur la page
de l'AC ou sous **Secondes approbations** ; les vérifications sont refaites à ce
moment-là. Dans l'API, `PUT /api/v1/authorities/<name>` répond `202` avec la
proposition.

AINECA refuse un certificat fait pour une autre clé, un autre nom ou un autre
identifiant de clé, un certificat plus ancien que celui en place, et un certificat
qui interdit les AC placées en dessous. Il vérifie le chemin au-dessus de l'AC
comme pour un import. Une AC avec une nouvelle clé est une autre
AC : importez-la sous un autre nom, puis choisissez-la dans les profils.

## Profils d'AC

Un profil d'AC dit ce que contient le certificat d'une racine ou d'une AC
subordonnée. La cérémonie de clés le lit dans un fichier : il sert donc aussi sur
la machine racine hors ligne. Il est facultatif : sans profil, la cérémonie suit
les règles données plus bas sous **Sans profil**.

1. Ouvrez [Profils d'AC](/ca/ca-profiles/), puis **Créer un profil de racine** ou
   **Créer un profil d'AC subordonnée**.
2. Choisissez les types de clé, les champs du nom et la durée : 30 ans au plus
   pour une racine, 15 pour une AC subordonnée. Les champs fixes, comme le nom de
   votre organisation, sont ajoutés au nom de l'AC pendant la cérémonie.
3. Choisissez combien de niveaux d'AC sont autorisés en dessous. Une AC émettrice
   n'en a pas besoin. Une AC intermédiaire, entre la racine et des AC émettrices,
   en demande 1.
4. Pour une AC subordonnée, vous pouvez donner les adresses de la liste de
   révocation et du certificat de l'AC qui signe. Elles restent dans le certificat
   pour toute sa vie, et les changer demande un nouveau certificat.

Chaque modification crée une nouvelle version, avec son propre fichier. La page du
profil propose le fichier et affiche son SHA-256. Notez cette empreinte dans le
procès-verbal, à part du fichier, puis ajoutez les deux à la commande :

```sh
aineca-signer create-root root-p384 root-p384-2026 --subject "CN=Example Root P-384" \
  --profile root-v1.json --profile-sha256 <empreinte> --out root-p384.pem
```

La commande refuse tout autre fichier, un nom ou une clé que le profil n'autorise
pas, et une durée trop longue. Donnez le profil de l'AC subordonnée à
`create-request` et à `sign-subordinate`. Le procès-verbal et le journal d'audit
nomment le profil, sa version et son empreinte.

### Télécharger le fichier par une commande

Quand la machine de la cérémonie peut joindre AINECA, **Créer une commande de
téléchargement**, sur la page du profil, évite de transporter le fichier. Lancez la
commande sur cette machine : elle télécharge le fichier sous le nom
`<profil>-v<version>.json` et vérifie son SHA-256.

- La commande sert une seule fois, dans les 15 minutes, et pour cette version
  seulement. Si elle répond *401*, créez-en une autre.
- Elle ne demande aucun compte sur cette machine. Quiconque a la commande peut lire le
  profil : ne la publiez pas.
- Si la machine ne fait pas confiance au certificat d'AINECA, ajoutez
  `--cacert <fichier de l'AC>` après `curl`.
- Notez toujours l'empreinte depuis la page, dans le procès-verbal.
- Gardez hors réseau la machine d'une racine en service : lancez la commande sur une
  autre machine, puis portez le fichier.

Le journal d'audit inscrit `ca-profile.download.allow`, puis `ca-profile.download.use`
avec l'adresse de la machine.

Un profil désactivé ne propose plus son fichier, mais les fichiers déjà
téléchargés fonctionnent toujours.

### Sans profil

Une racine n'a pas de limite de niveaux d'AC en dessous, et dure 20 ans. Une AC
subordonnée ne certifie aucune autre AC, et dure 10 ans. `--years` choisit une
autre durée. Aucune adresse n'est inscrite dans le certificat.

## Profils de certificat

Un profil dit ce qu'un certificat peut contenir, pour combien de temps, et
quelle AC l'émet. Il concerne les personnes, les serveurs et les programmes ; les
AC elles-mêmes suivent les [profils d'AC](/ca/ca-profiles/). Les [opérateurs
d'AE](ra) choisissent les abonnés qui peuvent l'utiliser.

La liste indique **prêt** quand un profil peut émettre. Sinon elle dit pourquoi :
désactivé, sous le plancher cryptographique, aucune AC émettrice, AC révoquée, AC
expirée, aucun service de signature ne détenant la clé de l'AC (ou aucun depuis
30 minutes), ou trop peu
d'opérateurs rattachés ; une raison liée à l'AC peut ne concerner qu'une de ses
hiérarchies. Une demande est refusée tant que l'AC de son type de clé est révoquée
ou expirée, ou qu'aucun service de signature ne détient la clé de cette AC. La page des AC énumère aussi les
demandes de révocation des abonnés dont aucun opérateur actif ne peut décider :
rattachez-en un à leur profil.

1. Ouvrez [Profils de certificat](/ca/profiles/), puis **Créer un profil**.
2. Choisissez un modèle : serveur TLS, client TLS, messagerie (S/MIME) ou
   signature de code. Il préremplit le formulaire, et vous pouvez tout modifier.
3. Choisissez l'AC émettrice. Il y en a une par hiérarchie : l'AC
   post-quantique certifie les clés ML-DSA, l'AC classique toutes les autres.
   Une racine ne peut pas être choisie, car elle ne certifie que des AC.
4. Pour chaque champ du sujet et chaque type de nom alternatif, indiquez s'il
   est interdit, facultatif ou obligatoire. Un champ du sujet peut aussi avoir
   une valeur fixe, comme le nom de votre organisation.
5. Sous **Domaines**, listez les domaines auxquels doivent appartenir les noms
   DNS, les adresses e-mail et les hôtes des URI. Une liste vide accepte tous
   les domaines. Sous **Réseaux**, listez les réseaux auxquels doivent
   appartenir les adresses IP, comme `192.0.2.0/24`, y compris dans une URI.
   Une liste vide accepte toutes les adresses. Les URI acceptées sont `http`,
   `https`, `spiffe` ou `urn`, sans nom d'utilisateur. L'hôte d'une URI doit
   appartenir aux domaines, ou aux réseaux quand c'est une adresse ; un profil
   avec des domaines mais sans réseaux y refuse les adresses. Les URN n'ont pas
   d'hôte : les domaines ne les limitent pas.

Les certificats sont valables 1825 jours (cinq ans) au maximum.

### Versions

Chaque modification crée une nouvelle version, et les versions précédentes sont
conservées telles quelles. La page d'un profil les liste, avec leur date et leur
auteur. Depuis une version antérieure, **Créer une nouvelle version à partir de
celle-ci** en reprend le contenu.

Si quelqu'un d'autre modifie le profil pendant votre saisie, votre modification
est refusée au lieu d'écraser la sienne.

Un profil ne peut pas être supprimé. **Désactivez**-le, et plus rien ne peut
être émis selon lui.

### Qui approuve les demandes

Sous **Qui approuve les demandes**, la page d'un profil indique quels opérateurs
d'AE décident, et combien doivent approuver chaque demande : un par défaut. Un
opérateur ne voit que les demandes des profils auxquels il est rattaché. Un
nouveau profil n'a pas d'opérateur à lui, et personne ne peut demander de
certificat selon ce profil tant que vous n'en avez pas rattaché un.

[Opérateurs d'AE](/ca/officers/) liste les opérateurs avec leurs profils, et
permet d'en rattacher un à tous les profils, y compris ceux à venir.

- Chaque approbation vient d'un opérateur différent, et jamais du demandeur s'il
  en faut plusieurs.
- Un profil ne peut pas demander plus d'approbations qu'il n'a d'opérateurs
  actifs. Une modification qui romprait cette règle est refusée.
- Les demandes déjà déposées gardent leurs opérateurs et leur nombre
  d'approbations. Pour arrêter un opérateur tout de suite, un administrateur
  désactive son compte ou lui retire son rôle.
- Ces réglages ne font pas partie des versions du profil. Le journal d'audit
  inscrit chaque changement, avant et après, sous `profile.approval`,
  `officer.every-profile.allow` ou `officer.every-profile.withdraw`.

### Approbation de ses propres demandes

Normalement, un opérateur d'AE ne peut pas approuver sa propre demande. Un
administrateur d'AC peut le permettre pour un profil, avec la case **Un
opérateur peut approuver sa propre demande dans ce profil** sous **Qui approuve
les demandes** sur la page du profil, par exemple s'il n'a qu'un opérateur. Les
opérateurs du profil le voient sur leur page [Abonnés](ra) mais ne le changent
pas. Ce réglage ne fait pas partie des versions du profil, et n'est possible que
si une seule approbation suffit : un profil qui le permet ne peut pas en
demander plus tant que la case reste cochée. Personne d'autre ne vérifie alors
ces demandes : la page du profil affiche donc un avertissement jaune. Le journal
d'audit inscrit `profile.self-approval.allow` ou
`profile.self-approval.withdraw`.

Il ne compte que si un administrateur permet l'auto-approbation, dans les
[réglages](admin), ce qui n'est pas le cas à l'installation d'AINECA. Sinon, aucun
opérateur d'AE n'approuve sa propre demande, quoi que permette le profil, et la
page du profil l'indique. Les versions enregistrées avant que ce réglage ne quitte
les versions du profil gardent leur ancienne valeur dans leur contenu, pour
mémoire seulement.

### Clés sous le plancher cryptographique

Par défaut, un profil n'accepte que des clés robustes : courbe elliptique P-384
ou plus, RSA 3072 bits ou plus, ou ML-DSA. Certains clients ne savent pas
produire de telles clés. Pour eux, un profil peut faire une exception pour les
clés EC P-256 ou RSA 2048, et pour rien de plus faible. L'exposant public d'une
clé RSA doit être compris entre 65537 et 2^256 − 1, avec ou sans exception.

L'exception demande un motif. Le profil est alors affiché en rouge, et le
[journal d'audit](/admin/audit/) inscrit l'exception sous le nom
`profile.legacy.allow`, avec votre nom et le motif. Il inscrit
`profile.legacy.withdraw` quand vous la retirez. Les clés d'AINECA elle-même
n'ont jamais d'exception.

Ouvrir ou élargir une exception demande deux administrateurs d'AC. Quand vous
enregistrez un profil qui autorise un type de clé sous le plancher qu'il
n'autorisait pas, rien n'est encore enregistré : c'est proposé, et un second
administrateur d'AC l'approuve sur la page du profil ou sous **Secondes
approbations** ; la nouvelle version est créée à ce moment. Il en va de même pour
activer un profil qui a une exception, y compris un nouveau : un tel profil est
créé désactivé. Seul celui qui a proposé peut retirer sa proposition ; tout autre
changement du profil, sa désactivation comprise, y met fin, de même que la
désactivation ou la réinitialisation du compte de l'auteur, ou le retrait de
son rôle. Restreindre ou fermer une exception, ou désactiver le profil, demande
un seul administrateur d'AC.

Le second administrateur d'AC doit avoir eu ce rôle avant la proposition, donné
par un autre compte que celui de l'auteur ; son compte ne doit pas avoir été
ouvert ou réinitialisé en dernier par l'auteur, ni réinitialisé depuis la
proposition. La proposition
montre chaque réglage qui change, avant et après. Vérifiez-la avec son auteur
par un autre moyen qu'AINECA avant de l'approuver. Le service de signature
ne signe un certificat pour une clé sous le plancher que si le journal d'audit
contient les deux étapes, par deux comptes différents, pour la version en
vigueur ou une version antérieure que les suivantes n'ont fait que restreindre,
et si le profil n'a pas été réactivé depuis. Après la mise à jour qui a apporté
cette règle, une exception déjà en place attend sa seconde approbation : la page
de son profil propose **Proposer cette exception** (dans l'API,
`POST /api/v1/profiles/<nom>/exception`). Tant qu'un second administrateur d'AC
ne l'a pas approuvée, le profil ne délivre aucun certificat pour une clé sous le
plancher : prévoyez les deux étapes juste après la mise à jour.

## Magasins de clés

Les clés privées sont dans des magasins de clés, que seul le service de
signature ouvre. Les pages web ne voient jamais une clé. Chaque magasin a son
propre service de signature, `aineca-signer@<nom>`, avec son propre fichier de
réglages, `/etc/aineca-signer/<nom>.toml` (propriétaire root, groupe
`aineca-signer`, mode 0640) ; les services de signature ne lisent jamais
`/etc/aineca/aineca.toml`. Ce fichier contient la table du magasin, et les
réglages que le service partage avec les pages web : `public_url`,
`validation_url`, la base et Valkey, `ocsp_keystore`, `audit_keystore`,
`audit_key_id`, les réglages `audit_syslog` et `demo_mode`.
Gardez-les identiques à ceux d'`aineca.toml` : le paquet le signale quand ils
diffèrent. Un exemple se trouve dans
`/usr/share/doc/aineca/examples/signer.toml`. Les tables :

```toml
[keystores.issuing]
backend = "software"            # clés chiffrées par une phrase de passe

[keystores.issuing-hsm]
backend = "pkcs11"              # clés dans un module de sécurité matériel
module = "/usr/lib/softhsm/libsofthsm2.so"
token_label = "aineca-issuing"
```

Un magasin logiciel est dans `/var/lib/aineca-signer/<nom>`, sauf si
`directory` indique un autre répertoire. Sa phrase de passe fait au moins
16 caractères. Les clés ML-DSA vont dans des magasins logiciels : les modules
matériels ne proposent pas encore ML-DSA.

Les services de signature, `aineca-signer@<nom>`, lisent les magasins mais ne
peuvent ni les modifier ni les supprimer : seules les cérémonies de clés
écrivent dans un magasin. Chaque service n'écrit que son propre état, dans
`/var/lib/aineca-signer-state/<nom>`. Ces services ne laissent pas non plus de
fichier core (image mémoire), et le système leur refuse les appels système
dont un service ordinaire n'a pas besoin.

### Démarrer le service de signature sans personne

Le service de signature, `aineca-signer@<nom>`, lit la phrase de passe ou le
PIN du magasin dans un identifiant chiffré par systemd. L'identifiant est lié à
la machine (et à son TPM s'il y en a un) : le secret n'est donc jamais stocké
en clair. Créez l'identifiant en tant que root :

```sh
systemd-ask-password "Phrase de passe :" \
  | systemd-creds encrypt --name=keystore-secret - /etc/aineca/credentials/issuing.cred
systemctl enable --now aineca-signer@issuing
```

Sans cet identifiant, ou si le magasin est endommagé, le service refuse de
démarrer.

## Cérémonies de clés

Lancez les cérémonies en root, par exemple `sudo aineca-signer …` : la
commande passe sous l'utilisateur du service de signature, `aineca-signer`,
qui doit donc avoir accès aux fichiers qu'elle lit ou écrit. Chaque étape
affiche des valeurs à reporter dans le procès-verbal de la cérémonie
(identifiants de clés et empreintes SHA-256) et les inscrit au
[journal d'audit](/admin/audit/). Sans identifiant systemd, la commande
demande la phrase de passe.

Chaque étape est consignée deux fois : comme *demandée* avant toute action, puis
avec son résultat. Si la demande ne peut pas être consignée, par exemple parce
que la base refuse le service de signature, la commande s'arrête et rien n'est
fait.

Sur une machine racine hors ligne, donnez à chaque magasin de racine son fichier,
`/etc/aineca-signer/<magasin>.toml`, qui ne déclare que ce magasin. Comme elle n'a pas de base de données,
donnez `--audit-log FICHIER` avant la commande, par exemple
`aineca-signer --audit-log /var/lib/aineca-signer/key-events.jsonl init-store root-p384`.
Chaque étape est alors ajoutée à ce fichier chaîné, que vous importez ensuite
dans le journal d'audit.

Travaillez dans un dossier où `aineca-signer` peut écrire, et donnez des
chemins complets : un fichier de votre dossier personnel ou de celui de root
lui est inaccessible. Les étapes ci-dessous utilisent celui-ci, créé une fois
sur chaque machine :

```sh
sudo install -d -o aineca-signer -g aineca-signer -m 0700 /var/lib/aineca-signer/ceremony
C=/var/lib/aineca-signer/ceremony
```

Seuls `aineca-signer` et root peuvent l'ouvrir : copiez les fichiers vers lui
et depuis lui avec `sudo`, par exemple
`sudo install -o aineca-signer -m 0600 issuing-v1.json $C/` et
`sudo cp $C/root-p384.pem /media/usb/`.

1. Créez le magasin et la clé, sur la machine racine hors ligne (avec
   `--audit-log`, omis ici) :

   ```sh
   sudo aineca-signer init-store root-p384
   sudo aineca-signer generate-key root-p384 root-p384-2026 ec-p384
   sudo aineca-signer create-root root-p384 root-p384-2026 \
     --subject "CN=Example Root P-384,O=Example,C=FR" --years 25 --out $C/root-p384.pem
   ```

2. De retour en ligne, importez d'abord `root-p384.pem`, comme expliqué plus
   haut sous **Autorités**. Sa page affiche alors, sous **Adresses inscrites
   dans les certificats**, les adresses de sa CRL et de son certificat :
   reportez-les dans le profil de l'AC subordonnée (voir **Profils d'AC**), et
   copiez le fichier du profil dans `$C` sur les deux machines.

3. Créez la clé et la demande de l'AC subordonnée sur le service de signature
   en ligne :

   ```sh
   sudo aineca-signer generate-key issuing issuing-p384 ec-p384
   sudo aineca-signer create-request issuing issuing-p384 \
     --subject "CN=Example Issuing CA P-384,O=Example,C=FR" \
     --profile $C/issuing-v1.json --profile-sha256 <sha256 du profil> --out $C/issuing-p384.csr
   ```

   Notez la valeur `request sha256` affichée.

4. Portez la demande jusqu'à la machine racine et signez-la là-bas. Donnez
   l'empreinte notée : si la demande a été échangée en chemin, la signature est
   refusée.

   ```sh
   sudo aineca-signer sign-subordinate root-p384 root-p384-2026 \
     --issuer $C/root-p384.pem --request $C/issuing-p384.csr \
     --request-sha256 <sha256 de la demande> --profile $C/issuing-v1.json \
     --profile-sha256 <sha256 du profil> --out $C/issuing-p384.pem
   ```

De retour en ligne, importez le journal d'événements de clés de la machine
racine depuis [Importer un journal d'événements de clés](/admin/audit/import),
puis `issuing-p384.pem`.

Sans profil, le certificat de l'AC subordonnée ne donne aucune adresse pour la
CRL de la racine : les programmes ne peuvent pas savoir si elle est révoquée, et
sa page ici le signale.

Refaites la cérémonie avec des clés `ml-dsa-87`, dans leur propre magasin
racine, pour la hiérarchie post-quantique. `aineca-signer list-keys <magasin>`
liste les clés d'un magasin. `aineca-signer destroy-key <magasin> <clé> --reason
"…"` détruit définitivement une clé, après que vous avez tapé son identifiant.
Les clés ne peuvent pas être exportées.

### Changer la phrase de passe d'un magasin

Arrêtez le signataire du magasin, puis lancez `aineca-signer change-passphrase
<magasin>`. La commande lit la phrase de passe actuelle là où le signataire la
lit, ou vous la demande, puis demande deux fois la nouvelle, et scelle de
nouveau chaque clé avec elle. Une fois seulement qu'elle a réussi, écrivez la
nouvelle phrase de passe là où le signataire la lit, puis redémarrez le
signataire. Si cet endroit contient déjà la nouvelle, ajoutez `--ask-current`
pour taper l'actuelle. L'étape est inscrite au journal d'audit, ou au journal
des événements de clés sur une machine hors ligne.

Si le changement s'arrête en cours de route, par exemple quand la machine
s'arrête, le magasin ne s'ouvre pas : relancez la commande avec les deux mêmes
phrases de passe pour le terminer. Ne supprimez jamais `keystore.json.previous`
entre-temps : lui seul ouvre les clés pas encore scellées de nouveau. Les
sauvegardes faites avant le changement demandent toujours l'ancienne phrase de
passe.

### Aide et complétion

`aineca-signer --help` liste les commandes, et chaque commande a un `--help`
avec ses options et des exemples réels, par exemple `aineca-signer
sign-subordinate --help`. L'aide et les messages suivent la locale : en
français avec `LANG=fr_FR.UTF-8` ou `LANGUAGE=fr`, en anglais sinon. Les noms
des champs du compte rendu d'une étape (`key id`, `public key sha256`...)
restent en anglais, comme dans la chaîne d'audit, pour que les témoins
comparent les mêmes mots.

Dans bash et zsh, Tab complète les commandes, les options, les algorithmes et
les noms de fichiers, ainsi que les noms des magasins de clés et de leurs
clés quand vous êtes root : depuis un compte ordinaire, même avec `sudo`, ces
noms ne sont pas proposés. Les noms des clés
sont lus sans la phrase de passe ni le PIN : les libellés des fichiers de clés
d'un magasin logiciel, et les objets de clé publique d'un jeton.

## Publier les révocations

AINECA dit aux programmes quels certificats sont révoqués de deux façons :

- une **CRL** (liste de révocation) par AC : un fichier signé qui énumère ses
  certificats révoqués ;
- **OCSP** : une réponse signée sur un seul certificat, pour les programmes qui la
  demandent.

Chaque certificat dit où les trouver. Un administrateur règle d'abord cette adresse,
une fois pour toutes, avant les premières émissions : voir *Adresse de vérification
des certificats* dans l'[aide de l'administration](/help/admin). La page de chaque AC
montre ce qui est publié et les adresses.

### CRL d'une AC en service

Il n'y a rien à faire. Le service de signature qui détient la clé de l'AC fait une
nouvelle CRL chaque jour, et dès qu'un certificat est révoqué. Chaque CRL est valable
une semaine, ce qui laisse le temps de réparer un service arrêté. Si la page de l'AC
annonce une nouvelle CRL attendue depuis plus de dix minutes, vérifiez le service :
`systemctl status aineca-signer@issuing`. Une fois l'AC expirée, le service de
signature ne fait plus de CRL pour elle, et sa page le dit.

Un service de signature qui ne peut pas signer une CRL, certifier sa clé OCSP
ou signer des réponses OCSP réessaie toutes les dix minutes, et le dit
chaque fois dans le journal système (`journalctl -u aineca-signer@issuing`). Le
journal d'audit inscrit l'échec (`crl.sign`, `ocsp.certify` ou `ocsp.sign`,
échec) une fois, puis une fois par jour tant qu'il dure pour la même raison. Un
échec pour une autre raison, après une réussite, après un redémarrage du
service, ou après des réponses OCSP signées, est inscrit aussitôt.

Une révocation, une fois dans une CRL, y reste jusqu'à l'expiration du
certificat. Le service de signature note la dernière CRL qu'il a signée pour
chaque AC dans son répertoire d'état,
`/var/lib/aineca-signer-state/<nom>/crl-*.der`, et liste de nouveau tout ce
qu'elle listait, même si la base l'a perdue : l'entrée d'audit de la nouvelle
CRL (`crl.sign`) nomme alors ces numéros de série sous `restored`. Cherchez-en
la raison : la base a été restaurée depuis une sauvegarde plus ancienne, ou
quelqu'un l'a modifiée. Sauvegardez ce répertoire avec les magasins de clés. Si
l'un de ces fichiers n'est pas une CRL de son AC, le service ne fait plus de CRL
pour cette AC et inscrit pourquoi ; une fois la raison connue, remettez le
fichier depuis la sauvegarde, ou supprimez-le.

### CRL d'une racine hors ligne

Une racine dont le magasin est hors ligne a aussi besoin d'une CRL : elle énumère les
AC que la racine a révoquées, en général aucune. Faites la première juste après la
racine, sur la machine hors ligne :

```sh
aineca-signer create-crl root-p384 root-p384-2026 --issuer root-p384.pem \
  --first --out root-p384-1.crl
```

Ouvrez ensuite la page de la racine et choisissez **Importer une CRL**. Le fichier
peut atteindre 16 Mio, en PEM ou DER. Les configurations de proxy d'exemple le
permettent sur cette page et dans l'API : votre propre proxy demande la
même exception.

Un service de signature en marche redit toutes les cinq minutes les clés qu'il
détient, même quand Valkey est injoignable. Celui qui ne l'a pas fait depuis
30 minutes ne compte plus : ses AC indiquent *aucun service de signature*, et
vous pouvez importer pour elles une CRL faite en cérémonie, par exemple une fois
un service de signature retiré. Les demandes sont encore déposées et approuvées
pendant 7 jours ; à son retour, le service de signature reprend celles approuvées
depuis moins de 7 jours, les plus anciennes sont à renvoyer par un opérateur.

Une CRL faite ainsi est valable 180 jours (`--days`, 400 au plus). Faites la suivante
avant cette échéance, toujours à partir de la dernière, pour ne rien oublier :

```sh
aineca-signer create-crl root-p384 root-p384-2026 --issuer root-p384.pem \
  --previous root-p384-1.crl --out root-p384-2.crl
```

### Révoquer une AC

Révoquez une AC si sa clé a fuité, ou si vous la remplacez. C'est définitif : l'AC
n'émet plus rien, et les programmes refusent tous les certificats qu'elle a émis.

- Si son émettrice est hors ligne, faites la prochaine CRL de l'émettrice avec
  `--revoke issuing-p384.pem --reason ca_compromise`, puis importez-la sur la page de
  l'émettrice.
- Si un service de signature détient la clé de son émettrice, deux
  administrateurs d'AC la révoquent : l'un utilise **Proposer de révoquer** sur
  la page de l'AC, avec le motif ; un second l'approuve sur la même page ou sous
  **Secondes approbations**, et l'AC est révoquée aussitôt. Seul celui qui a
  proposé peut retirer sa proposition ; elle prend fin si le compte de son
  auteur est désactivé, réinitialisé ou perd son rôle. Le second doit avoir eu
  ce rôle avant la proposition, donné par un autre compte que celui de
  l'auteur, et son compte ne doit pas avoir été ouvert ou réinitialisé en
  dernier par l'auteur, ni réinitialisé depuis : désignez le second
  administrateur d'AC avant une urgence. Le service de signature n'inscrit le
  certificat d'une AC dans sa CRL que si le journal d'audit contient les deux
  étapes, par deux comptes différents, pour cette AC ou pour une AC de même clé
  révoquée avec elle.

Un service de signature n'inscrit dans sa CRL que les certificats que son AC a
émis. Une CRL importée d'une cérémonie révoque l'AC, et la liste, seulement pour
sa propre émettrice : si un service de signature détient une autre émettrice de
l'AC, la page de l'AC propose de l'y révoquer aussi, par deux administrateurs
d'AC. Une clé compromise y garde son motif. Le nouveau certificat d'un
renouvellement garde le nom de l'AC encodé exactement comme avant. AINECA garde
une AC dont un service de signature détient ou a détenu la clé : **Importée par
erreur ?** est refusé pour elle.

Une AC révoquée avant qu'il faille deux administrateurs d'AC reste listée par
toutes ses émettrices. Si un service de signature ne trouve aucune trace de sa
révocation qu'il accepte, la page de l'AC le dit, et deux administrateurs d'AC
l'y révoquent de nouveau.

Ses anciens certificats, ceux qu'une mise à jour a remplacés, sont révoqués avec
elle. Si l'un d'eux a été émis par une autre AC, la prochaine CRL de cette AC le
liste aussi, une fois que deux administrateurs d'AC l'y ont révoquée. Une CRL
faite en cérémonie qui révoque une AC pour `ca_compromise`
ou `key_compromise` doit lister tous les certificats de sa clé (répétez
`--revoke`), sinon l'import est refusé. Une autre AC
ayant la même clé, importée avant qu'AINECA ne le refuse, est révoquée avec elle
pour ces deux motifs.

Révoquer seulement un ancien certificat, par exemple pour `superseded`, laisse
l'AC en service.

Les AC placées sous une AC révoquée indiquent *une AC au-dessus est révoquée*, et
chaque certificat qu'elles ont émis affiche *AC révoquée* au lieu de *valide*, sur
les pages et dans l'API (`ca_revoked`). Un tel certificat n'ouvre plus l'API sur
l'écoute mTLS, même avant que le mandataire n'apprenne la révocation.

Une racine ne se révoque pas : retirez-la des machines qui lui font confiance.

### Mettre en place OCSP

Les réponses OCSP sont signées par une clé à part, dans un magasin qui ne contient
rien d'autre. Les AC certifient cette clé d'elles-mêmes, par périodes de 30 jours.

1. Donnez au magasin son fichier de réglages, `/etc/aineca-signer/ocsp.toml`, et
   nommez-le dans `/etc/aineca/aineca.toml` et dans le fichier de chaque
   service de signature :

   ```toml
   ocsp_keystore = "ocsp"

   [keystores.ocsp]
   backend = "software"
   ```

   `ocsp_keystore` se place au-dessus de la première table `[keystores.…]`. Les
   services de signature des AC ont aussi besoin de la table
   `[keystores.ocsp]` : ils lisent les clés OCSP dans ce magasin pour les
   certifier.

2. Créez le magasin, et une clé par hiérarchie :

   ```sh
   sudo aineca-signer init-store ocsp
   sudo aineca-signer generate-key ocsp ocsp-p384-2026 ec-p384
   sudo aineca-signer generate-key ocsp ocsp-mldsa-2026 ml-dsa-65
   ```

3. Confiez sa phrase de passe à systemd, puis démarrez son service de signature et
   redémarrez les autres :

   ```sh
   systemd-ask-password "Phrase de passe :" \
     | sudo systemd-creds encrypt --name=keystore-secret - /etc/aineca/credentials/ocsp.cred
   sudo systemctl enable --now aineca-signer@ocsp
   sudo systemctl restart aineca-web aineca-signer@issuing
   ```

Dans les dix minutes, la page de chaque AC en service montre la clé OCSP. Seuls les
certificats émis à partir de là mentionnent OCSP ; les autres gardent la CRL.

Le service OCSP signe les réponses à l'avance, chacune valable un jour, et les
renouvelle deux fois par jour. Une révocation est signée en quelques secondes. Pour
remplacer une clé OCSP, générez-en une dont le libellé vient après dans l'ordre
alphabétique, comme `ocsp-p384-2027`, puis redémarrez `aineca-signer@ocsp`. Gardez
l'ancienne pendant un jour.

Les services de signature des AC lisent la partie publique des clés OCSP directement
dans leur magasin : ils doivent donc tourner sur la même machine que le service OCSP.

Pour vérifier un certificat comme le ferait un programme :

```sh
openssl ocsp -issuer issuing-p384.pem -cert www.pem -CAfile root-p384.pem \
  -url http://pki.example.org/pki/ocsp
```

L'avertissement `WARNING: no nonce in response` est normal : les réponses sont
signées à l'avance.

## Mode démo

Avec `demo_mode = true`, chaque page affiche un bandeau rouge, et un magasin
logiciel peut être créé sans phrase de passe (`init-store <nom>
--no-passphrase`). Ses clés sont alors stockées en clair. N'utilisez jamais le
mode démo en production.
