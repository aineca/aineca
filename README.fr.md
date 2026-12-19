# AINECA

*Ancre Is Not EjbCA* — une PKI web écrite en Python avec Flask, sous licence GPLv3.

[Read in English](README.md)

AINECA a pour but de faire fonctionner les autorités de certification d'une
organisation : d'abord une AC avec une autorité d'enregistrement (AE), une
autorité de validation (AV : LCR et OCSP) et une API REST, puis les protocoles
d'inscription (ACME, EST, SCEP) et les profils de certificats eIDAS. Il est conçu
pour aider les opérateurs à respecter leurs obligations eIDAS, RGPD, NIS2 et CRA ;
il ne revendique lui-même aucune certification.

## État

**Fin de la phase 1 (produit minimum viable), en cours de revue.** AINECA fait
fonctionner des AC racines et subordonnées dont les clés restent dans un service
de signature séparé, en magasin logiciel ou sur jeton PKCS#11 ; il émet des
certificats finaux selon des profils versionnés, après l'approbation d'un ou de
plusieurs opérateurs pour chaque demande, et publie les révocations en CRL et en
réponses OCSP, avec un journal d'audit chaîné. Il n'est pas encore prêt pour la
production : les protocoles d'inscription (ACME, EST, SCEP) et les profils eIDAS
viendront dans les phases suivantes.

## Conception en bref

- Les clés privées ne sont jamais dans les processus web. Un processus de
  signature dédié par magasin de clés effectue toutes les opérations sur les clés
  privées ; la partie web ne fait que mettre des tâches en file d'attente.
- Plancher cryptographique strict pour les clés détenues par AINECA : EC P-384 ou
  plus, RSA 3072 ou plus, ML-DSA.
- Flask, flask-smorest, SQLAlchemy 2, Alembic, PostgreSQL, RQ sur Valkey, Jinja et
  htmx, Flask-Babel. Pas de chaîne de construction npm ni d'application monopage.
- Interface en anglais et en français, accessibilité WCAG 2.2 AA.

Les décisions et leurs raisons se trouvent dans [docs/adr/](docs/adr/) (en
anglais), et le modèle de menaces dans [docs/threat-model.md](docs/threat-model.md).

## Développement

Prérequis : Python 3.13, PostgreSQL 17, Valkey (ou Redis).

```sh
python3.13 -m venv .venv
. .venv/bin/activate
pip install --require-hashes -r requirements/dev.txt
pip install --no-deps --no-build-isolation -e .
pybabel compile -d src/aineca/translations
pre-commit install

export AINECA_SECRET_KEY=dev-uniquement-pas-secret-32-octets-au-moins
export AINECA_DATABASE_URL=postgresql+psycopg://aineca@localhost/aineca
# Valkey avec mot de passe : aineca-worker refuse celui qui laisse entrer n'importe qui
export AINECA_REDIS_URL=redis://:dev-uniquement@localhost:6379/0
flask --app aineca db upgrade
flask --app aineca run --debug     # web
aineca-worker                       # traitement des tâches, dans un autre terminal
```

Les vérifications, comme dans l'intégration continue :

```sh
ruff check . && ruff format --check .
mypy
pytest                              # tests unitaires
bandit -c pyproject.toml -r src migrations scripts
pip-audit --disable-pip --require-hashes --strict -r requirements/dev.txt
semgrep scan --error --metrics=off --config p/python --config p/flask \
  --config p/owasp-top-ten .          # environnement à part : requirements/semgrep.txt
gitleaks git -c .gitleaks.toml .    # https://github.com/gitleaks/gitleaks
python scripts/i18n_check.py
pytest tests/e2e tests/a11y         # Playwright : python -m playwright install chromium
```

Les tests qui ont besoin de PostgreSQL et de Valkey lisent `TEST_DATABASE_URL`
et `TEST_REDIS_URL`, et sont ignorés sans eux. Ce Valkey doit avoir un mot de
passe, comme dans l'intégration continue. Les tests de conformité des
certificats lancent le programme [zlint](https://github.com/zmap/zlint) désigné
par `TEST_ZLINT`. Les tests de la chaîne lancent `openssl` (3.5 ou plus récent
pour ML-DSA) et, pour le navigateur, `certutil` du paquet Debian
`libnss3-tools`.

Voir [CONTRIBUTING.md](CONTRIBUTING.md) (en anglais) pour le mode de travail et
les conventions.

## Installation sur Debian 13

L'intégration continue construit `aineca_<version>_amd64.deb`. Le paquet installe
l'application dans son propre environnement virtuel sous `/opt/aineca`, à partir
de paquets wheel épinglés et vérifiés par empreinte, car le paquet
`python3-cryptography` de Debian 13 est trop ancien pour ML-DSA. PostgreSQL,
Valkey et le serveur web viennent de Debian. Des exemples de configuration de
mandataire inverse pour Apache, Nginx et HAProxy se trouvent dans
[deploy/](deploy/).

```sh
# PostgreSQL d'abord : le paquet crée les rôles du propriétaire et du signer
apt install postgresql valkey-server nginx
sudo -u postgres createuser aineca
sudo -u postgres createuser aineca-owner
sudo -u postgres createdb -O aineca-owner aineca
apt install ./aineca_<version>_amd64.deb
aineca-manage db upgrade
systemctl enable --now aineca-web aineca-worker
```

Les réglages se trouvent dans `/etc/aineca/aineca.toml`. Placez ensuite devant
l'application l'exemple de configuration Nginx fourni dans
`/usr/share/doc/aineca/examples/deploy/nginx/`, avec votre certificat TLS.
AINECA n'est pas terminé : ne l'exposez pas au-delà d'un réseau de test.

## Sécurité

Merci de signaler les vulnérabilités en privé comme décrit dans
[SECURITY.md](SECURITY.md).

## Licence

Copyright © 2026 les contributeurs d'AINECA. AINECA est un logiciel libre : vous
pouvez le redistribuer et le modifier selon les termes de la licence publique
générale GNU publiée par la Free Software Foundation, soit la version 3 de la
licence, soit (à votre choix) toute version ultérieure. Voir [LICENSE](LICENSE).
