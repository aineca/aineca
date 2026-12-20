# Autorité d'enregistrement

Les opérateurs d'AE vérifient que chaque demande de certificat correspond à son
profil et que le demandeur est bien celui qu'il prétend être, puis l'approuvent
ou la refusent. Ils gèrent aussi les comptes des abonnés et révoquent les
certificats. Les pages [Enregistrement](/ra/) demandent le rôle d'opérateur
d'AE.

Vous ne voyez que les demandes et les certificats des profils auxquels vous êtes
rattaché. Un [administrateur d'AC](ca) vous rattache à certains profils, ou à
tous. D'ici là, la liste des demandes est vide.

## Abonnés

Un abonné est un compte qui demande des certificats pour lui-même. Pour en
inviter un :

1. Ouvrez [Abonnés](/ra/subscribers/), puis **Inviter un abonné**.
2. Choisissez un nom d'utilisateur et cochez les profils de certificat que
   l'abonné peut utiliser. Seuls vos propres profils sont proposés. Sans profil,
   il ne peut rien demander.
3. Transmettez-lui le lien de configuration par un canal de confiance. Le lien
   fonctionne une seule fois, pendant 72 heures. L'abonné choisit un mot de passe
   et un second facteur.

Si les administrateurs le permettent, le formulaire propose aussi **Envoyer le
lien de configuration par e-mail**, décoché par défaut. Cochez-le et indiquez
l'adresse de l'abonné : AINECA y envoie le lien, valable une seule fois pendant
24 heures, et ne vous le montre pas. La première personne qui lit cette boîte peut
configurer le compte : ne cochez la case que pour une adresse de confiance. Si le
lien n'arrive pas, l'abonné peut en demander un nouveau depuis la page de
connexion, ou vous pouvez réinitialiser le compte et lui remettre le lien
vous-même.

La page d'un abonné permet de modifier ses profils, son nom et son adresse
e-mail, de désactiver son compte, ou de le réinitialiser s'il a perdu un
facteur (cochez la case pour confirmer ; le lien d'un compte désactivé ne s'ouvre
qu'une fois le compte réactivé).
Désactiver un compte ne révoque pas ses certificats.

Vous voyez les abonnés qui ont un de vos profils, 50 à la fois par nom
d'utilisateur (**Abonnés suivants**). Vous ne modifiez,
désactivez ou réinitialisez que ceux dont tous les profils sont les vôtres ;
pour les autres, demandez à un administrateur ou à un opérateur de tous leurs
profils. Un abonné sans profil n'est atteint que par un administrateur ou un
opérateur rattaché à tous les profils : un abonné que vous créez reçoit donc
au moins un de vos profils. Si le compte a aussi un autre rôle, vous ne pouvez
choisir que ses profils : un administrateur s'occupe du reste. Quand vous ou
un administrateur réinitialisez un compte, AINECA prévient son titulaire par
e-mail, à la dernière adresse qu'il a confirmée, même si quelqu'un en a saisi
une autre depuis. Les personnes qui s'enregistrent elles-mêmes choisissent l'un
des profils ouverts, et ne reçoivent que celui-là : un opérateur peut leur en
donner d'autres parmi les profils auxquels il est rattaché.

À côté d'une adresse e-mail, *confirmée* signifie que son propriétaire a prouvé
qu'il la lit. Une adresse que vous saisissez est *non confirmée*, jusqu'à ce que
son propriétaire la confirme depuis la page de son compte.

### Auto-enregistrement

Si un [administrateur](admin) l'autorise, chacun peut créer son compte d'abonné.
Sous **Auto-enregistrement**, en bas de la page [Abonnés](/ra/subscribers/),
cochez les profils utilisables ainsi. Seuls vos propres profils sont proposés, et
les choix des autres opérateurs pour les leurs sont conservés.

Une adresse confirmée prouve que la personne lit cette boîte, rien de plus :
vérifiez qui elle est avant d'approuver sa première demande. Fermer un profil ne
le retire pas aux comptes qui l'ont déjà.

## Traiter une demande

[Demandes](/ra/) affiche d'abord celles dont il faut décider, avec leur nombre :
celles qui attendent une approbation, et celles que le service de signature a
refusées, que tout le monde approuve de nouveau une fois la cause corrigée. La page
d'une demande montre ce que dira le certificat, qui le demande, et les autres
demandes faites avec la même clé.

AINECA a déjà vérifié que la demande est signée par sa propre clé, et que sa clé
et ses noms respectent le profil. Il ne peut vérifier ni l'identité de la
personne, ni qu'elle contrôle ces noms : **c'est votre rôle**.

- **Approuver et émettre** envoie la demande au service de signature, qui
  revérifie tout puis émet le certificat, en général en quelques secondes. La
  page suit l'avancement.
- **Refuser** demande un motif, que l'abonné lira.

Si le profil a changé depuis le dépôt de la demande, la page montre ce que le
certificat dirait maintenant, et c'est cela que vous approuvez.

### Caractères homographes

Certaines lettres ressemblent à d'autres : le « а » cyrillique et le « a » latin se
dessinent de la même façon, et « Example Ltd » peut donc être un autre nom que celui
que vous lisez. AINECA les accepte, car elles existent dans de vrais noms, mais marque
la demande **Caractères homographes** et donne la liste de ces lettres sur sa page.
Elle montre aussi comment des logiciels peuvent afficher un nom de domaine qui commence
par `xn--`.

Demandez à l'abonné pourquoi le nom est écrit ainsi. Sans bonne raison, refusez la
demande. L'avertissement ne couvre pas tout : `l` et `1`, ou `rn` et `m`, se
ressemblent aussi.

### Plusieurs approbations

Un profil peut demander l'approbation de plusieurs opérateurs. La page indique
alors combien il en manque, et qui a déjà approuvé. La dernière approbation
envoie la demande au service de signature. Vous ne pouvez approuver une demande
qu'une fois. Un seul opérateur suffit pour la refuser.

La première approbation fixe la version du profil : si le profil change
entre-temps, les opérateurs suivants approuvent toujours le même certificat. Si
le service de signature refuse la demande, tout le monde approuve de nouveau.

Une demande garde les opérateurs et le nombre d'approbations que son profil
avait au moment du dépôt. Si vous avez été rattaché au profil plus tard, la
demande apparaît dans votre liste, mais ce sont les opérateurs d'alors qui
décident.

### Votre propre demande

Vous ne pouvez pas approuver votre propre demande, sauf si le profil le permet.
Ce n'est possible que si une seule approbation suffit. Un administrateur d'AC en
décide sur la page du profil ; la page Abonnés liste ceux de vos profils qui le
permettent, sous **Approuver vos propres demandes**, et cela ne compte que si un
administrateur permet l'auto-approbation dans les réglages. La page du profil
affiche alors un cadre jaune. Le journal d'audit indique alors que le demandeur
a approuvé lui-même la demande.

Pour un compte que vous avez créé ou réinitialisé il y a moins de 14 jours, ou
dont vous avez changé l'adresse avant sa configuration, vous en avez remis le
lien de configuration, ou auriez pu le faire. Dans un profil qui demande une seule
approbation, votre approbation compte comme celle de l'abonné : un autre
opérateur l'approuve. Dans un profil qui en demande plusieurs, vous pouvez être
l'un des approbateurs, mais jamais sans un opérateur qui n'a ni créé ni
réinitialisé le compte : la page de la demande le signale. Le journal
d'audit dit que vous avez ouvert le compte.

Une approbation ne compte que tant que le compte de son opérateur est actif et
a le rôle d'opérateur, et tant que le compte de l'abonné est actif. Quand un
administrateur désactive l'un d'eux, réinitialise le compte de l'opérateur, ou
retire le rôle d'opérateur, les demandes concernées reviennent en approbation,
auprès de tous les opérateurs. Avant de signer, le service de signature vérifie
à nouveau que les comptes sont actifs et que les opérateurs ont toujours le
rôle ; une réinitialisation n'est vérifiée qu'ici.

### Messages

Au bas de la page d'une demande, vous et son auteur pouvez vous écrire tant
qu'elle est ouverte : demandez un détail plutôt que de la refuser. Tous les
opérateurs qui voient la demande lisent le fil ; l'auteur voit « Autorité
d'enregistrement », pas votre nom. Texte brut seulement, 2000 caractères au
plus, 20 messages par demande et 50 par jour pour chaque compte. Quand l'auteur
écrit, les opérateurs qui voient la demande sont prévenus par e-mail, avec un
lien et jamais le texte. Un message n'est pas une décision : approuvez ou
refusez comme d'habitude. Les messages sont supprimés 30 jours après
l'émission, le refus ou le retrait de la demande.

## Quand le certificat n'arrive pas

- **Aucun service de signature ne détient la clé de l'AC de ce profil** : le
  service qui détient la clé de l'AC n'a pas démarré depuis l'installation ou la
  mise à jour d'AINECA. Un administrateur vérifie
  `systemctl status aineca-signer@<magasin>`.
- **approuvée, en cours de signature** depuis plus d'une minute : le service de
  signature ou Valkey est sans doute arrêté. Une fois relancés, le service de
  signature reprend lui-même la demande en une vingtaine de minutes ;
  **Renvoyer au service de signature** le fait tout de suite. Le certificat n'est
  jamais émis deux fois.
- **refusée par le service de signature** : la page indique pourquoi. Une fois le
  problème réglé, vous pouvez approuver de nouveau la demande.
- **approval(s) without their entry in the audit chain** (approbation sans son
  entrée dans la chaîne d'audit) : le service de signature ne compte une
  approbation que si le journal d'audit contient la décision de l'opérateur,
  pour cette demande telle qu'elle a été approuvée. Une demande approuvée, même
  en partie, avant la mise à jour d'AINECA est refusée ainsi : chaque opérateur
  l'approuve de nouveau. Sinon, la demande ou son approbation a été modifiée
  dans la base par un autre moyen : un administrateur vérifie le journal
  d'audit, car c'est un signe d'intrusion.
- **the audit chain does not verify** (la chaîne d'audit ne se vérifie pas) :
  approuver de nouveau n'y change rien. Un administrateur lance
  `aineca-manage audit verify` ; aucun certificat n'est émis tant que la chaîne
  n'est pas saine.
- **Un abonné ne peut pas déposer de demande**, car trop peu d'opérateurs peuvent
  l'approuver : un administrateur d'AC rattache d'autres opérateurs au profil.

## Révoquer un certificat

Ouvrez le certificat depuis [Certificats](/ra/certificates), choisissez un motif
et révoquez-le. Une révocation est définitive. Si vous choisissez *La clé a
fuité*, AINECA inscrit la clé comme compromise : il la refuse dans les nouvelles
demandes, et le service de signature ne signe plus rien pour elle, pas même une
demande déjà approuvée.

La page du certificat énumère alors les autres certificats valides de la même
clé, parmi vos profils, et les révoque aussi en une fois. Ceux des profils
auxquels vous n'êtes pas rattaché y sont comptés, et figurent sous **Certificats
à révoquer** sur la page d'accueil de leurs opérateurs, jusqu'à leur révocation.

Une clé peut fuiter après que son certificat a été révoqué pour un autre motif,
ou a expiré. Sur la page de ce certificat, **Signaler la clé comme compromise** :
le motif de révocation devient une compromission de clé, à la même date, et la
clé est inscrite. Faites de même pour les autres certificats de la clé révoqués
pour un autre motif.

Les programmes n'apprennent une révocation que par les adresses que le
certificat indique, et la page du certificat dit lesquelles valent :

- sa CRL et OCSP : AINECA publie la révocation en quelques minutes, y compris
  quand le signataire revient après une absence ;
- une CRL faite en cérémonie : la révocation y entre à la cérémonie suivante ;
- aucune, pour un certificat émis avant que l'adresse de validation soit
  réglée : rien n'apprend sa révocation aux programmes.

Les programmes peuvent garder l'ancienne réponse un moment : un jour au plus avec
OCSP, une semaine avec une CRL. En cas d'urgence, retirez aussi le certificat des
endroits où il est accepté.

### Demandes des abonnés

Les abonnés peuvent demander la révocation de leurs propres certificats. Leurs
demandes sont sous [Demandes de révocation](/ra/revocations), pour les profils
auxquels vous êtes rattaché. Ouvrez le certificat, puis :

- **révoquez-le** pour accepter. Le motif donné par l'abonné est déjà choisi ; vous
  pouvez le changer ;
- ou dites pourquoi il reste valide, et **refusez la révocation**. L'abonné lit votre
  réponse et peut redemander.

Un seul opérateur suffit pour révoquer, même sous un profil qui demande plusieurs
approbations. Si une clé a fuité, n'attendez pas. Quand un certificat dont la clé
a fuité expire avant une décision, sa demande reste dans la liste : ouvrez-le et
**signalez la clé comme compromise**, pour qu'aucun certificat ne soit plus signé
pour elle (`POST /api/v1/registration/certificates/<numéro>/key-compromise` par
l'API). Les demandes pour d'autres motifs prennent fin avec le certificat.

## Journal d'audit

Le [journal d'audit](/admin/audit/) inscrit `request.create`, `request.approve`,
`request.reject`, `request.cancel`, `request.send` (renvoyée au signataire), `certificate.issue`, `certificate.revoke`,
`certificate.key-compromise`, `request.start-over`, `revocation.request`, `revocation.refuse`,
`subscriber.profiles` et `profile.self-registration`. Il désigne les demandes par leur numéro. Les
commentaires, motifs et notes restent avec la demande, car le journal ne peut
jamais oublier ce qu'il contient.
