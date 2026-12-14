# Administration

Les administrateurs gèrent AINECA lui-même.

Fonctions prévues :

- les comptes et les rôles des utilisateurs, avec authentification multifacteur ;
- les réglages, dont le logo affiché en haut à gauche de chaque page ;
- le journal d'audit, qui enregistre chaque action et ne peut pas être modifié
  sans que cela se voie, ainsi que sa durée de conservation.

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
