# Portail public

Le portail est le point d'entrée des personnes qui ont besoin d'un certificat.
Pour en demander un, il vous faut un compte avec le rôle d'abonné. Si le portail
propose **Créer un compte**, utilisez-le ; sinon, demandez un lien d'invitation à
l'autorité d'enregistrement de votre organisation. Suivez ensuite
[Votre compte](account).

## Créer une demande

Un certificat certifie une clé que vous créez sur votre propre machine. AINECA
ne voit jamais la clé : vous ne lui envoyez qu'une *demande de certificat*
(PKCS#10, aussi appelée CSR).

Avec OpenSSL, pour un serveur web nommé `www.example.org` :

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout www.key -out www.csr \
  -subj "/CN=www.example.org" -addext "subjectAltName=DNS:www.example.org"
```

`www.key` est votre clé privée : gardez-la sur la machine, lisible par le seul
service qui l'utilise. `www.csr` est la demande.

## Demander un certificat

1. Ouvrez [Mes certificats](/my/), puis **Demander un certificat**.
2. Choisissez à quoi servira le certificat. La page montre ce que le profil
   accepte : types de clé, champs du sujet, noms et domaines.
3. Choisissez le fichier `www.csr`, ou collez son contenu.
4. Ajoutez des noms alternatifs s'il en manque dans la demande, et choisissez la
   durée de validité.
5. **Déposer la demande**. Si quelque chose ne respecte pas le profil, la page
   indique quoi, et rien n'est déposé. La même demande envoyée deux fois
   pendant que la première attend, par exemple par un double clic, n'est
   déposée qu'une fois.

Seuls la clé, le sujet et les noms alternatifs sont repris de la demande. Le
profil décide de tout le reste, par exemple de l'usage du certificat.

Si la page de votre demande signale des **Caractères homographes**, un nom contient des
lettres qui ressemblent à d'autres, souvent après un copier-coller : un « а » cyrillique
au lieu d'un « a » latin, par exemple. Si ce n'est pas voulu, retirez la demande,
retapez le nom et faites-en une nouvelle.

## Suivre une demande

Un opérateur d'AE approuve ou refuse la demande. Sa page montre son état, et le
motif en cas de refus. Vous pouvez la retirer tant que son certificat n'est pas
signé, même une fois approuvée.

Une fois le certificat émis, téléchargez-le :

- **le certificat et sa chaîne (PEM)** : ce qu'attendent la plupart des serveurs
  web ;
- le certificat seul, en PEM ou en DER.

La racine n'est pas dans la chaîne : les machines qui lui font confiance doivent
déjà l'avoir.

## Messages sur une demande

Tant qu'une demande est ouverte (en attente, approuvée, ou refusée par le
service de signature), vous et l'autorité d'enregistrement pouvez vous écrire au
bas de sa page : une question sur un nom, un détail manquant. Texte brut
seulement, 2000 caractères au plus, sans pièce jointe ; n'y écrivez jamais une
clé privée ni un mot de passe. Les opérateurs et les administrateurs les lisent.

Quand un opérateur répond, AINECA vous prévient par e-mail si votre adresse est
confirmée. L'e-mail contient un lien vers la demande et jamais le message :
connectez-vous pour le lire. Vous pouvez écrire 20 messages sur une demande, et
50 par jour.

Une fois la demande émise, refusée ou retirée, ses messages restent lisibles, et
sont supprimés 30 jours plus tard.

## Faire confiance aux certificats

[Autorités](/authorities/) dessine les arbres de certification : chaque racine,
et les AC qu'elle a certifiées. Tout le monde peut l'ouvrir, sans compte, et y
télécharger :

| Fichier | À quoi il sert |
| --- | --- |
| Certificat d'une **racine** | Faire accepter par une machine ou un navigateur tout ce qui est émis sous elle |
| Certificat d'une AC **intermédiaire** | Compléter un serveur qui ne l'envoie pas |
| **Chaîne** | L'AC et toutes celles au-dessus, racine comprise, dans un seul fichier |

Choisissez PEM pour la plupart des logiciels sous Linux et des serveurs web, DER
pour Windows, Java et les équipements qui le demandent. Une chaîne en DER est un
fichier PKCS#7 (`.p7b`).

Avant de faire confiance à une racine, vérifiez que son empreinte SHA-256 est
celle que votre organisation vous a donnée par un autre moyen. Pour comparer,
retirez les deux-points et passez en minuscules :

```sh
openssl x509 -in root.pem -noout -fingerprint -sha256
```

Sous Debian, pour faire confiance à une racine sur toute la machine :

```sh
sudo cp root.pem /usr/local/share/ca-certificates/root.crt
sudo update-ca-certificates
```

Beaucoup de programmes n'acceptent pas encore les racines post-quantiques
(ML-DSA).

## Si votre clé fuite

Cessez tout de suite d'utiliser le certificat. Sur sa page, sous **Demander une
révocation**, choisissez *La clé a fuité, ou a pu fuiter* : un opérateur d'AE
révoque alors le certificat. Créez une nouvelle clé pour le suivant : AINECA refuse
l'ancienne.

Vous pouvez aussi demander une révocation quand vous n'utilisez plus un certificat.
Si l'opérateur refuse, la page dit pourquoi. Une révocation est définitive. Si
aucun opérateur ne peut en décider pour l'instant, la page le dit, et votre
demande est signalée aux administrateurs d'AC. Si le certificat expire avant une
décision, une demande pour un autre motif prend fin avec lui ; pour une clé qui a
fuité, un opérateur doit encore signaler la clé, pour qu'aucun certificat ne
soit plus signé pour elle.

## Vérifier un certificat

Chaque certificat dit où trouver la liste de révocation (CRL) de l'AC qui l'a émis,
et où poser la question pour lui seul (OCSP), si ce service est en place. La plupart
des programmes le font d'eux-mêmes. Les CRL sont aussi sur la page
[Autorités](/authorities/). Pour vérifier un certificat à la main :

```sh
curl -O http://pki.example.org/pki/crl/<nom de l'AC>.crl
openssl verify -crl_check -CAfile root.pem -untrusted issuing.pem \
  -CRLfile <nom de l'AC>.crl www.pem
```

## Prévu

- une page d'accueil rédigée par votre organisation ;
- la consultation, l'export et la correction des données personnelles qu'AINECA
  détient sur vous.
