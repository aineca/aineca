# API REST

Ce que permettent les pages web est aussi possible par l'API REST, avec les
mêmes rôles, sauf la configuration d'un compte et de ses seconds facteurs,
qui demande un navigateur.

La [référence de l'API](/api/) liste tous les appels, avec leurs champs, le rôle
nécessaire et un exemple `curl`. Elle contient aussi un formulaire pour essayer
chaque appel : collez un jeton d'API, remplissez le formulaire et envoyez. Ces
appels sont réels. La page est produite à partir de la spécification OpenAPI 3.1,
disponible sur `/api/openapi.json`, et ses descriptions sont en anglais.

## Authentification

Hormis `/api/v1/health`, chaque appel demande les identifiants d'un compte.
L'API ignore la session du navigateur : une page connectée ne peut pas servir
à l'appeler.

- **Jeton d'API.** Créez-en un depuis la page de votre compte, rubrique
  **Jetons d'API**. Envoyez-le dans l'en-tête `Authorization` :

  ```sh
  curl -H "Authorization: Bearer aineca_..." https://pki.example.org/api/v1/me
  ```

  Un jeton agit avec les rôles choisis à sa création, parmi ceux que son
  titulaire détient encore, jusqu'à son expiration
  (365 jours au plus) ou sa révocation. AINECA n'en garde qu'une empreinte :
  un jeton perdu ne peut pas être réaffiché, créez-en un autre. Le journal
  d'audit nomme le jeton utilisé, par exemple
  `max (API token backup script)`, et garde ce nom : nommez un jeton d'après
  ce qu'il fait, pas d'après la personne à qui il sert. Un compte ne donne
  chaque nom qu'une fois.
- **Certificat client.** Quand l'administrateur a mis en place l'adresse
  mTLS (un port ou un nom dédié, par exemple
  `https://mtls.pki.example.org`), un certificat enregistré depuis la page de
  votre compte, avec la preuve de sa clé, authentifie à lui seul chaque appel
  qui y est fait, sans jeton :

  ```sh
  curl --cert robot.pem --key robot.key https://mtls.pki.example.org/api/v1/me
  ```

  Cette adresse ne sert que l'API et les protocoles d'inscription. Sur
  l'adresse habituelle, les certificats ne sont pas examinés. Pour y
  enregistrer un certificat, envoyez le code donné par **Enregistrer un
  certificat** sur la page de votre compte :

  ```sh
  curl --cert robot.pem --key robot.key -H "Content-Type: application/json" \
    -d '{"code": "…"}' https://mtls.pki.example.org/api/v1/certificate-registrations
  ```

Tout appel qui modifie quelque chose (`POST`, `PUT`, `PATCH`, `DELETE`)
envoie `Content-Type: application/json`, même sans corps ; les appels qui
envoient un fichier utilisent `multipart/form-data` (`curl -F`). Tout autre
type reçoit la réponse `415`. Un appel qu'un navigateur envoie depuis une page
d'un autre site, comme les navigateurs actuels l'indiquent dans leur en-tête
`Sec-Fetch-Site` ou `Origin`,
reçoit la réponse `403`. Les scripts et programmes n'envoient aucun de ces
en-têtes et ne sont pas concernés. Les exemples de la page de l'API indiquent
déjà le bon type.

Sans identifiants valides, la réponse est `401`, avec un en-tête
`WWW-Authenticate: Bearer` ; avec des identifiants mais sans le rôle
nécessaire, elle est `403`. Les erreurs sont des objets JSON avec `code`,
`status` et, s'il y en a un, `message`.

## Points d'accès

| Chemin | Ce qu'il fait | Qui |
| --- | --- | --- |
| `/api/v1/health` | Indique si AINECA, sa base de données et sa file de tâches fonctionnent | tout le monde |
| `/api/v1/ca-certificates` | Certificats des AC en PEM ; `/api/v1/ca-certificates/<nom>` ajoute la `chain` | tout le monde |
| `/api/v1/me` | Votre compte, vos rôles et vos permissions | chaque compte |
| `/api/v1/me/tokens` | Vos jetons ; `DELETE /api/v1/me/tokens/<id>` en révoque un | chaque compte |
| `/api/v1/users` | Comptes : lister, créer (renvoie le lien de configuration, ou envoie celui d'un abonné avec `send_link`), lire, modifier, réinitialiser | administrateurs ; les auditeurs lisent |
| `/api/v1/settings` | Auto-enregistrement, liens de configuration par e-mail et serveur d'e-mail : lire, modifier (`PATCH`) | administrateurs |
| `/api/v1/admin/requests/<numéro>/messages` | Les messages sur toute demande : lire, écrire | administrateurs |
| `/api/v1/authorities` | AC : liste, import, lecture, mise à jour du certificat (`PUT`), retrait | administrateurs d'AC |
| `/api/v1/ca-profiles` | Profils d'AC ; `/versions` ajoute le `file` destiné à la cérémonie et son `file_sha256` ; `POST …/versions/<n>/downloads` crée une commande qui le télécharge une fois | administrateurs d'AC |
| `/api/v1/profiles` | Profils de certificat : liste, création, lecture, modification (`PUT`, avec la `base_version` de départ), activation ou désactivation (`PATCH`), `/versions`, `/approval` (opérateurs et nombre d'approbations), et `/templates` comme point de départ | administrateurs d'AC |
| `/api/v1/officers` | Opérateurs d'AE : liste avec leurs profils, rattachement à tous les profils (`PATCH`) | administrateurs d'AC |
| `/api/v1/my/...` | Vos profils, vos demandes (lister, déposer, suivre, retirer, `…/messages` : lire et écrire) et vos certificats | abonnés |
| `/api/v1/registration/...` | Demandes (approuver, refuser, renvoyer au service de signature, `…/messages` : lire et écrire) et certificats (révoquer) des profils auxquels vous êtes rattaché ; `/open-profiles` : ceux ouverts à l'auto-enregistrement | opérateurs d'AE |
| `/api/v1/subscribers` | Abonnés : lister, inviter (renvoie le lien de configuration, ou l'envoie avec `send_link`), lire, modifier, réinitialiser | opérateurs d'AE |
| `/api/v1/audit/...` | Journal d'audit : entrées, vérification, points de contrôle, import | voir [Administration](admin) |

## Listes

Les listes de demandes, de certificats, de comptes, d'abonnés, d'opérateurs
d'AE et de demandes de révocation arrivent page par page : 50 entrées, sauf
si `limit` en demande jusqu'à 500, y compris pour un programme qui les
lisait en entier. Celles des demandes et des certificats, les plus récents
d'abord, continuent avec `before`, le plus petit numéro reçu ; celles des
comptes, des abonnés et des opérateurs d'AE, par nom d'utilisateur, avec
`after`, le dernier nom reçu ; les demandes de révocation, les plus
anciennes d'abord, avec `after`, le plus grand numéro reçu. Une réponse plus
courte que la limite est la dernière page.

## Ce qui est accepté

Chaque champ a une limite, indiquée dans sa description : longueur maximale, plus
petit et plus grand nombre. Au-delà, ou avec un champ inconnu, la réponse est 422.
Quand les valeurs sont justes mais se heurtent à d'autres comptes ou à qui
demande, par exemple une adresse qu'un autre compte a confirmée, ou le dernier
administrateur actif, la réponse est 409. Déposer de nouveau la même demande de
certificat pendant que la première attend renvoie la première.

Les textes contenant des caractères de contrôle, ou des marques qui inversent le sens
de lecture, sont refusés avec une erreur 400. Les noms refusent aussi les retours à la
ligne, les caractères invisibles et les points de code auxquels Unicode n'a pas encore
donné de caractère. Rien n'est coupé ni corrigé : le message donne le nom du champ à
modifier.

Les lettres qui ressemblent à d'autres, comme un « а » cyrillique, sont acceptées. Les
demandes et les abonnés en donnent la liste dans `lookalikes` : montrez-la à qui décide.

## Télécharger les certificats des AC

Aucun jeton n'est nécessaire. Les fichiers de la page
[Autorités](/authorities/) ont des adresses fixes, pour les scripts :

```sh
curl -fO https://pki.example.org/authorities/root/certificate.pem
curl -fO https://pki.example.org/authorities/issuing/chain.pem
```

En DER, ce sont `certificate.crt` et `chain.p7b` (PKCS#7).

## Demander un certificat

Avec le jeton d'un abonné dans `$TOKEN`, et `jq` installé :

```sh
jq -n --rawfile csr www.csr '{profile: "web-server", csr: $csr}' \
  | curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      -d @- https://pki.example.org/api/v1/my/requests
```

La réponse contient l'`id` de la demande. Lisez `/api/v1/my/requests/<id>`
jusqu'à ce que son `status` soit `issued` : son champ `certificate` est alors le
numéro à lire sur `/api/v1/my/certificates/<numéro>`, dont le champ `chain` est
prêt pour un serveur web.

Un opérateur d'AE approuve en indiquant la version du profil sur laquelle porte
sa décision, pour qu'un changement de profil entre-temps soit remarqué :

```sh
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"profile_version": 1}' \
  https://pki.example.org/api/v1/registration/requests/12/approval
```

Si le profil demande plusieurs approbations, le `status` reste `pending` tant que
`approvals_given` n'atteint pas `approvals_required`.
