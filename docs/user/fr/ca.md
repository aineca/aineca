# Autorité de certification

Les administrateurs d'AC gèrent les autorités de certification elles-mêmes.

AINECA fait fonctionner deux hiérarchies côte à côte : une hiérarchie classique
(courbe elliptique P-384), acceptée aujourd'hui par tous les clients, et une
hiérarchie post-quantique (ML-DSA-87). Une AC ne certifie jamais une clé de
l'autre hiérarchie.

AINECA n'accepte que des clés robustes pour ses AC : courbe elliptique P-384 ou
plus, RSA 3072 bits ou plus, ou ML-DSA (post-quantique).

Fonctions prévues :

- la gestion des AC depuis cette page ; en attendant, les cérémonies de clés
  ci-dessous se font en ligne de commande ;
- les profils de certificats : modèles, éditeur de formulaire avec validation, et
  versions ;
- les cérémonies de clés avec les dépositaires de clés.

## Magasins de clés

Les clés privées sont dans des magasins de clés, que seul le service de
signature ouvre. Les pages web ne voient jamais une clé. Chaque magasin est
déclaré dans `/etc/aineca/aineca.toml` :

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

Sur une machine racine hors ligne, utilisez un fichier de configuration qui ne
déclare que les magasins des racines. Comme elle n'a pas de base de données,
donnez `--audit-log FICHIER` avant la commande, par exemple
`aineca-signer --audit-log /var/lib/aineca-signer/key-events.jsonl init-store root-p384`.
Chaque étape est alors ajoutée à ce fichier chaîné, que vous importez ensuite
dans le journal d'audit.

1. Créez le magasin et la clé, sur la machine racine hors ligne (avec
   `--audit-log`, omis ici) :

   ```sh
   aineca-signer init-store root-p384
   aineca-signer generate-key root-p384 root-p384-2026 ec-p384
   aineca-signer create-root root-p384 root-p384-2026 \
     --subject "CN=Example Root P-384,O=Example,C=FR" --years 25 --out root-p384.pem
   ```

2. Créez la clé et la demande de l'AC subordonnée sur le service de signature
   en ligne :

   ```sh
   aineca-signer generate-key issuing issuing-p384 ec-p384
   aineca-signer create-request issuing issuing-p384 \
     --subject "CN=Example Issuing CA P-384,O=Example,C=FR" --out issuing-p384.csr
   ```

   Notez la valeur `request sha256` affichée.

3. Portez la demande jusqu'à la machine racine et signez-la là-bas. Donnez
   l'empreinte notée : si la demande a été échangée en chemin, la signature est
   refusée.

   ```sh
   aineca-signer sign-subordinate root-p384 root-p384-2026 \
     --issuer root-p384.pem --request issuing-p384.csr \
     --request-sha256 <empreinte> --years 10 --out issuing-p384.pem
   ```

De retour en ligne, importez le journal d'événements de clés de la machine
racine depuis [Importer un journal d'événements de clés](/admin/audit/import).

Refaites la cérémonie avec des clés `ml-dsa-87`, dans leur propre magasin
racine, pour la hiérarchie post-quantique. `aineca-signer list-keys <magasin>`
liste les clés d'un magasin. `aineca-signer destroy-key <magasin> <clé> --reason
"…"` détruit définitivement une clé, après que vous avez tapé son identifiant.
Les clés ne peuvent pas être exportées.

### Aide et complétion

`aineca-signer --help` liste les commandes, et chaque commande a un `--help`
avec ses options et des exemples réels, par exemple `aineca-signer
sign-subordinate --help`. L'aide suit la locale : en français avec
`LANG=fr_FR.UTF-8` ou `LANGUAGE=fr`, en anglais sinon.

Dans bash et zsh, Tab complète les commandes, les options, les algorithmes et
les noms de fichiers, ainsi que les noms des magasins de clés et de leurs
clés quand vous êtes root : depuis un compte ordinaire, même avec `sudo`, ces
noms ne sont pas proposés. Les noms des clés
sont lus sans la phrase de passe ni le PIN : les libellés des fichiers de clés
d'un magasin logiciel, et les objets de clé publique d'un jeton.

## Mode démo

Avec `demo_mode = true`, chaque page affiche un bandeau rouge, et un magasin
logiciel peut être créé sans phrase de passe (`init-store <nom>
--no-passphrase`). Ses clés sont alors stockées en clair. N'utilisez jamais le
mode démo en production.
