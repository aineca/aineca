# Administration

Les administrateurs gèrent AINECA lui-même.

Fonctions prévues :

- les comptes et les rôles des utilisateurs, avec authentification multifacteur ;
- les réglages, dont le logo affiché en haut à gauche de chaque page ;
- la durée de conservation du journal d'audit.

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
