# API REST

Ce que permettent les pages web est aussi possible par l'API REST, avec les
mêmes rôles, sauf la configuration d'un compte et de ses seconds facteurs,
qui demande un navigateur.

L'API est décrite par une spécification OpenAPI 3.1, disponible à l'adresse
`/api/openapi.json`.

## Authentification

Hormis `/api/v1/health`, chaque appel demande les identifiants d'un compte.
L'API ignore la session du navigateur : une page connectée ne peut pas servir
à l'appeler.

- **Jeton d'API.** Créez-en un depuis la page de votre compte, rubrique
  **Jetons d'API**. Envoyez-le dans l'en-tête `Authorization` :

  ```sh
  curl -H "Authorization: Bearer aineca_..." https://pki.example.org/api/v1/me
  ```

  Un jeton agit avec les rôles de son titulaire, jusqu'à son expiration
  (365 jours au plus) ou sa révocation. AINECA n'en garde qu'une empreinte :
  un jeton perdu ne peut pas être réaffiché, créez-en un autre. Le journal
  d'audit nomme le jeton utilisé, par exemple
  `max (API token backup script)`.
- **Certificat client.** Quand l'administrateur a mis en place l'adresse
  mTLS (un port ou un nom dédié, par exemple
  `https://mtls.pki.example.org`), un certificat enregistré depuis la page de
  votre compte authentifie à lui seul chaque appel qui y est fait, sans
  jeton :

  ```sh
  curl --cert robot.pem --key robot.key https://mtls.pki.example.org/api/v1/me
  ```

  Cette adresse ne sert que l'API et les protocoles d'inscription. Sur
  l'adresse habituelle, les certificats ne sont pas examinés.

Sans identifiants valides, la réponse est `401`, avec un en-tête
`WWW-Authenticate: Bearer` ; avec des identifiants mais sans le rôle
nécessaire, elle est `403`. Les erreurs sont des objets JSON avec `code`,
`status` et, s'il y en a un, `message`.

## Points d'accès

| Chemin | Ce qu'il fait | Qui |
| --- | --- | --- |
| `/api/v1/health` | Indique si AINECA, sa base de données et sa file de tâches fonctionnent | tout le monde |
| `/api/v1/me` | Votre compte, vos rôles et vos permissions | chaque compte |
| `/api/v1/me/tokens` | Vos jetons ; `DELETE /api/v1/me/tokens/<id>` en révoque un | chaque compte |
| `/api/v1/users` | Comptes : lister, créer (renvoie le lien de configuration), lire, modifier, réinitialiser | administrateurs ; les auditeurs lisent |
| `/api/v1/authorities` | AC : liste, import, lecture, retrait | administrateurs d'AC |
| `/api/v1/profiles` | Profils de certificat : liste, création, lecture, modification (`PUT`, avec la `base_version` de départ), activation ou désactivation (`PATCH`), `/versions`, et `/templates` comme point de départ | administrateurs d'AC |
| `/api/v1/audit/...` | Journal d'audit : entrées, vérification, points de contrôle, import | voir [Administration](admin) |
