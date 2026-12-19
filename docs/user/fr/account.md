# Votre compte

Chaque personne a son propre compte. Un administrateur ou un opérateur d'AE le
crée et vous remet un **lien de configuration**, qui ne sert qu'une fois, pendant
72 heures. Si votre organisation le permet, le lien d'un abonné peut aussi
arriver par e-mail : il ne sert alors qu'une fois, pendant 24 heures.

Si votre lien est arrivé par e-mail et a expiré, ou n'est jamais arrivé, la page
de connexion propose **Recevoir un lien de configuration par e-mail** : indiquez
votre adresse, et AINECA envoie un nouveau lien si un compte en attente de
configuration l'utilise. La page répond de la même façon pour toute adresse. Cela
ne vaut que pour un compte d'abonné jamais configuré ; sinon, adressez-vous à
votre opérateur d'AE.

## Créer votre compte vous-même

Si votre organisation le permet, le [portail](/) propose **Créer un compte** :

1. Indiquez votre adresse e-mail. AINECA y envoie un lien qui fonctionne une seule
   fois, pendant 24 heures.
2. Ouvrez le lien, choisissez un nom d'utilisateur et l'un des profils proposés :
   le type de certificat que vous demanderez. Un opérateur pourra vous en donner
   d'autres ensuite, parmi ses propres profils.
3. Choisissez un mot de passe et un second facteur, comme ci-dessous.

Si vous avez fermé la page avant la fin, redemandez le lien : le nouveau message
vous ramène là où vous vous étiez arrêté.

## Configurer votre compte

1. Ouvrez le lien de configuration et choisissez un mot de passe : au moins
   12 caractères. Une phrase dont vous vous souviendrez fait très bien
   l'affaire. Il ne peut pas être votre nom d'utilisateur.
2. Ajoutez un **second facteur**, qu'AINECA demande après le mot de passe à
   chaque connexion :
   - une **clé de sécurité ou clé d'accès** (une clé USB ou NFC, ou celle
     intégrée à votre ordinateur ou à votre téléphone). C'est le choix le plus
     sûr : elle ne fonctionne qu'à la véritable adresse d'AINECA, donc un faux
     site ne peut pas s'en servir ;
   - ou une **application d'authentification** sur votre téléphone (n'importe
     quelle application TOTP). Scannez le code QR, ou saisissez la clé
     affichée en dessous, puis entrez le code à six chiffres que montre
     l'application.

Sans second facteur, le compte ne peut pas se connecter. Si vous perdez le
seul que vous aviez, demandez à un administrateur de **réinitialiser** le
compte ; un abonné peut aussi le demander à un opérateur d'AE. Vous recevrez un
nouveau lien de configuration.

## Se connecter

Saisissez votre nom d'utilisateur et votre mot de passe, puis confirmez avec
votre clé de sécurité ou avec un code de votre application. Chaque code ne
sert qu'une fois ; si l'un est refusé, attendez le suivant, et vérifiez que
l'horloge de votre téléphone est juste.

Après cinq échecs consécutifs depuis un même endroit, le compte y est
verrouillé un moment : une minute, puis deux, quatre, et jusqu'à une heure.
Pendant ce temps, même le bon mot de passe y est refusé, avec le même message ;
depuis un autre endroit, vous pouvez encore vous connecter. Après trois codes
ou réponses de clé de sécurité faux, redonnez votre mot de passe. Après dix
seconds facteurs faux pour votre compte, d'où qu'ils viennent, votre second
facteur est verrouillé un moment : quelqu'un a peut-être votre mot de passe,
changez-le une fois connecté. Donnez le second facteur depuis l'endroit où
vous avez donné le mot de passe : si votre adresse change entre les deux,
reconnectez-vous. Les échecs trop nombreux depuis une même adresse sont aussi
freinés pendant un quart d'heure. Donnez le second facteur dans les cinq
minutes qui suivent le mot de passe ; quand la connexion doit recommencer, la
page dit pourquoi.

Vous êtes déconnecté après 30 minutes d'inactivité, et après 12 heures dans
tous les cas. **Se déconnecter**, en haut à droite, met fin à la session
immédiatement, sur le serveur aussi : une copie de son cookie n'ouvre plus
rien. Un formulaire envoyé après la fin de la session n'est pas enregistré : la
page le dit. Revenez en arrière avec votre navigateur pour copier ce que vous
aviez saisi, connectez-vous, rouvrez le formulaire et collez-le.

## La page de votre compte

Votre nom, en haut à droite, ouvre la page de votre compte. Elle indique vos
rôles et vous permet de :

- **changer votre mot de passe**. Vos autres sessions prennent fin, ainsi
  que vos jetons d'API sauf si vous décochez la case ;
- **changer votre adresse e-mail**, ou confirmer l'adresse actuelle. AINECA envoie
  un lien à l'adresse ; ouvrez-le en étant connecté, puis confirmez. Votre ancienne
  adresse est prévenue du changement ;
- **ajouter ou retirer des seconds facteurs** : ajouter une deuxième clé de
  sécurité en secours, ou remplacer votre application d'authentification.
  Vous ne pouvez pas retirer le dernier ;
- **vous déconnecter partout ailleurs**, si vous avez laissé une session
  ouverte sur un autre ordinateur ; vos jetons d'API sont révoqués en même
  temps, sauf si vous décochez la case. Comme les autres changements, cela
  demande une connexion de moins de 15 minutes, et votre session garde l'âge de cette connexion ;
- **créer des jetons d'API** pour vos scripts (voir [API REST](api)). Un
  jeton n'est affiché qu'une fois, à sa création : copiez-le à ce moment-là.
  Il agit avec les rôles que vous lui avez choisis parmi les vôtres, jusqu'à
  son expiration (365 jours au plus) ou sa révocation. Si vous perdez un
  rôle, vos jetons le perdent aussi, jusqu'à ce que vous le retrouviez. Le
  journal d'audit nomme un jeton par son nom quand il agit : nommez-le
  d'après ce qu'il fait, pas d'après une personne. Chaque nom ne sert qu'une
  fois : un nom déjà donné à un jeton, même révoqué depuis, est refusé, même
  s'il ne diffère que par la casse, les espaces, des caractères invisibles
  ou des lettres qui se ressemblent ;
- **enregistrer un certificat client**, si votre organisation en utilise
  pour ses programmes. Il authentifie à lui seul les appels à l'API REST sur
  l'adresse mTLS d'AINECA ; il ne sert pas à se connecter à ces pages. Vous
  prouvez que vous détenez sa clé : **Enregistrer un certificat** donne un
  code, valable dix minutes, et affiche les commandes. Soit vous envoyez le
  code sur l'adresse mTLS avec le certificat et sa clé
  (`curl --cert … --key …`), et il apparaît sur la page de votre compte ;
  soit vous signez le texte affiché avec la clé du certificat (`openssl`) et
  vous déposez le certificat (PEM) avec le fichier de signature. Un nouveau
  code remplace le précédent, se déconnecter partout ou changer de mot de
  passe y met fin, et un code enregistre un seul certificat ;

Pour ces modifications, AINECA vous demande de vous reconnecter si votre
dernière connexion date de plus de 15 minutes.

## Rôles

| Rôle | Ce qu'il permet |
| --- | --- |
| Administrateur | Gère les comptes et les rôles, ainsi que les réglages d'AINECA lui-même ; lit, vérifie et importe les journaux d'audit |
| Administrateur d'AC | Gère les autorités de certification, leurs clés et leurs profils ; lit, vérifie et importe les journaux d'audit |
| Opérateur d'AE | Vérifie et approuve les demandes de certificat, révoque les certificats et gère les comptes des abonnés |
| Auditeur | Lit et vérifie le journal d'audit et la liste des comptes, sans rien modifier |
| Abonné | Demande des certificats et les télécharge |

Une même personne peut avoir plusieurs rôles. Le menu n'affiche que les
parties que vos rôles ouvrent.
