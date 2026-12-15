# Administration

Les administrateurs gèrent AINECA lui-même : les comptes et les rôles, et les
réglages. Les auditeurs voient les mêmes pages, en lecture seule.

Fonctions prévues :

- les réglages, dont le logo affiché en haut à gauche de chaque page ;
- la durée de conservation du journal d'audit.

## Comptes et rôles

**Administration › Utilisateurs et rôles** liste les comptes, leurs rôles et
leur état. Les administrateurs créent et modifient les comptes ; les auditeurs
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
chemin. Les liens de configuration l'utilisent, et les clés de sécurité et
clés d'accès ne fonctionnent qu'à cette adresse exacte : sans elle, elles ne
sont pas proposées et seules les applications d'authentification sont
utilisables.

### Créer un compte

**Créer un compte** demande un nom d'utilisateur (lettres minuscules,
chiffres, points, tirets et tirets bas), un nom affiché, une adresse de
courriel et les rôles. AINECA affiche alors le lien de configuration, une
seule fois. Transmettez-le à son titulaire par un canal de confiance, par
exemple en personne ou par téléphone : la première personne qui l'ouvre
configure le compte. Il expire au bout de 72 heures.

### Modifier, désactiver et réinitialiser

Sur la page d'un compte, vous pouvez modifier son nom, son adresse de
courriel et ses rôles, ou décocher **Le compte peut se connecter** pour le
désactiver. La désactivation met fin à ses sessions et arrête ses jetons
d'API. Pour éviter qu'AINECA ne se retrouve sans administrateur, vous ne
pouvez ni retirer votre propre rôle d'administrateur ni désactiver votre
propre compte, et le dernier administrateur actif le reste.

**Réinitialiser et créer un lien de configuration** sert quand une clé de
sécurité ou un téléphone est perdu, ou qu'un moyen d'authentification a pu
fuiter. Cette action retire le mot de passe, les seconds facteurs, les jetons
d'API et les certificats clients, met fin à toutes les sessions, et donne un
nouveau lien de configuration.

Les mêmes actions existent en ligne de commande : `aineca-manage user list`,
`create`, `update` (`--role`, `--no-roles`, `--enable`, `--disable`) et
`reset`. Chaque modification, d'où qu'elle vienne, est inscrite au journal
d'audit avec ses valeurs avant et après.

### Sessions et limites de connexion

`auth_idle_minutes` (30 par défaut) et `auth_session_hours` (12) fixent la
fin des sessions. Après cinq échecs de connexion consécutifs, un compte est
verrouillé, d'une minute jusqu'à une heure ; une adresse qui cumule 30 échecs
en un quart d'heure est refusée un moment. Les deux sont inscrits au journal
d'audit en `auth.login` `failed` ou `refused`.

### Certificats clients

Les comptes peuvent aussi présenter un certificat client, émis par une AC de
votre choix (celle d'AINECA, plus tard). Le mandataire inverse vérifie le
certificat et le transmet à AINECA dans un en-tête ; AINECA le rapproche
seulement des certificats que les utilisateurs ont enregistrés depuis la page
de leur compte. Sur le web, il remplace le mot de passe, pas le second
facteur ; sur l'API, il suffit à lui seul.

1. Dans le mandataire, faites confiance à l'AC des clients, demandez un
   certificat sans l'exiger, et transmettez le certificat vérifié dans
   `X-Client-Cert`. Les configurations d'exemple de
   `/usr/share/doc/aineca/examples/deploy/` ont les lignes prêtes, en
   commentaire. Pour Nginx :

   ```nginx
   ssl_client_certificate /etc/ssl/aineca/client-ca.pem;
   ssl_verify_client optional;
   ...
   proxy_set_header X-Client-Cert $ssl_client_escaped_cert;
   ```

2. Vérifiez que le mandataire remplace ou retire **toujours** cet en-tête dans
   les requêtes entrantes, comme le font les exemples : sinon, n'importe qui
   pourrait en envoyer un.
3. Dans `/etc/aineca/aineca.toml`, indiquez
   `auth_client_cert_header = "X-Client-Cert"` et redémarrez `aineca-web`.

AINECA lit l'en-tête sous les formes de la RFC 9440 (`:base64:`, HAProxy), de
Nginx (PEM échappé) et d'Apache (PEM), et en base64 DER simple.

## Journal d'audit

Le [journal d'audit](/admin/audit/) consigne toute action sur une clé ou une
AC : magasins de clés créés, clés générées et détruites, certificats et
demandes d'AC signés, démarrage et arrêt du service de signature, ainsi que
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
qui se termine avec le code 1 quand la chaîne ne se vérifie pas.

### Mettre en place la clé d'audit et les points de contrôle

1. Créez la clé d'audit dans un magasin du service de signature en ligne, et
   reportez son identifiant et son empreinte dans le procès-verbal de la
   cérémonie :

   ```sh
   sudo -u aineca-signer aineca-signer generate-key issuing audit-2026 ec-p384
   ```

2. Autorisez le service de signature à écrire dans le journal d'audit. Il se
   connecte à PostgreSQL sous son propre utilisateur, avec les seuls droits
   dont il a besoin :

   ```sh
   sudo -u postgres createuser aineca-signer
   sudo -u aineca aineca-manage db grant-signer aineca-signer
   ```

3. Dans `/etc/aineca/aineca.toml` :

   ```toml
   signer_database_url = "postgresql+psycopg://aineca-signer@/aineca"
   audit_keystore = "issuing"          # le magasin qui détient la clé d'audit
   audit_key_id = "<identifiant>"      # affiché par generate-key
   ```

4. Redémarrez le service de signature et lancez le minuteur des points de
   contrôle :

   ```sh
   systemctl restart aineca-signer@issuing
   systemctl enable --now aineca-audit-checkpoint.timer
   ```

**Signer un point de contrôle maintenant**, sur la page du journal d'audit, en
demande un tout de suite, par exemple avant une inspection.

### Machine racine hors ligne

Une machine sans base de données, comme la machine racine hors ligne, consigne
ses cérémonies de clés dans un journal d'événements de clés : donnez
`--audit-log FICHIER` à chaque commande `aineca-signer` (voir la page d'aide
de l'AC). Ce fichier est chaîné de la même façon. Rapportez-le sur un support
amovible et importez-le depuis
[Importer un journal d'événements de clés](/admin/audit/import), ou par l'API.
Un import vérifie d'abord tout le fichier : si une ligne a été modifiée, rien
n'est importé et le refus est lui-même consigné. Importer une copie plus
récente du même fichier n'ajoute que ses nouvelles lignes.

## Copie du journal d'audit vers syslog

Chaque entrée d'audit est aussi envoyée à syslog, pour qu'un serveur de
journaux central ou un SIEM comme Wazuh la reçoive aussitôt. Le journal
d'audit en base reste la référence ; syslog n'en détient qu'une copie. Quand
syslog est injoignable, l'action a quand même lieu : la première copie perdue
est consignée dans le journal d'audit (`audit.syslog.failed`), tout comme le
retour à la normale (`audit.syslog.restored`, avec le nombre de copies
perdues).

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

## Logo

Le logo en haut à gauche existe en une version par thème. En attendant la page
des réglages, l'exploitant du serveur peut les remplacer dans
`/etc/aineca/aineca.toml` :

- `logo_path` : le logo du thème clair ;
- `logo_dark_path` : le logo du thème sombre. S'il n'est pas défini,
  `logo_path` sert dans les deux thèmes.

Chacun est un fichier PNG, WebP ou SVG, affiché sur 40 pixels de haut. Sans ces
réglages, ce sont les logos d'AINECA qui s'affichent.

[Toutes les rubriques d'aide](index)
