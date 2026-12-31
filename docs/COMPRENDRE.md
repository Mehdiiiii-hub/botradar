# Comprendre BotRadar

Ce guide est écrit pour que tu puisses expliquer le projet sans le lire. Compte une heure, exercices compris.

## L'idée en une minute

Un site web écrit une ligne dans un journal à chaque visite : qui, quand, quelle page, avec quel navigateur. Le problème, c'est que le navigateur est une simple phrase envoyée par le visiteur. N'importe quel script peut écrire « je suis Chrome ».

BotRadar ne croit pas cette phrase. Il regarde ce que le visiteur fait, et la façon dont il ouvre la connexion. Ensuite il additionne des indices, et il montre pour chacun l'explication innocente.

## Le chemin d'une ligne

`parse.py` lit la ligne et la transforme en `Hit` : une requête avec une heure, une adresse, une page.

`sessions.py` regroupe les requêtes en visites. Une visite, c'est une adresse avec un navigateur, sans silence de plus de 30 minutes.

`rules.py` contient les 15 règles. Chacune regarde une visite et rend un `Signal` (des points, une preuve, une explication innocente) ou rien.

`campaigns.py` compare les visites entre elles, pour trouver un robot qui se cache derrière plusieurs adresses.

`engine.py` additionne et donne le verdict. `report.py` et `page.py` l'affichent.

## Les quatre idées à savoir expliquer

### 1. Mesurer la régularité

Un script qui attend 5 secondes entre deux pages est régulier. Une personne lit une page 3 secondes et la suivante 2 minutes. Il faut un nombre pour dire « régulier ».

On trie les pauses et on regarde le premier quart (Q1) et le troisième quart (Q3). La dispersion vaut (Q3 − Q1) / (Q3 + Q1).

Exemple avec un script qui attend entre 1 et 3 secondes : Q1 = 1,5 et Q3 = 2,5. Dispersion = 1 / 4 = 0,25. C'est faible, donc suspect.

Exemple avec une personne : Q1 = 4 s et Q3 = 28 s. Dispersion = 24 / 32 = 0,75. C'est élevé, donc normal.

Pourquoi pas la moyenne et l'écart type ? Parce qu'une seule pause café de 15 minutes les fait exploser, et le robot passerait pour un humain. Les quarts ignorent les extrêmes.

### 2. L'empreinte JA4

Avant d'envoyer la moindre page, un navigateur et un serveur se mettent d'accord sur le chiffrement. Le client envoie la liste de ce qu'il sait faire. Chrome, Firefox et Python n'envoient pas la même liste.

JA4 résume cette liste en un code court, par exemple `t13d1517h2_8daaf6152771_344585cda68d`. On lit : TCP, TLS 1.3, nom de domaine présent, 15 chiffrements, 17 extensions, HTTP/2.

L'astuce de BotRadar : il n'a pas de base de données d'empreintes. Si un visiteur honnête se présente comme Python avec une empreinte, et qu'un « Chrome » arrive avec exactement la même, alors le second ment. Le journal contient déjà la réponse.

### 3. Apprendre ce qui est normal ici

« Il ne charge pas d'images » est un bon indice, sauf si les images du site sont sur un autre serveur. Dans ce cas personne n'en charge, et la règle accuserait tout le monde.

La fonction `learn` vérifie donc d'abord que des pages du site demandent bien des images. Si ce n'est pas le cas, la règle s'éteint et le rapport le dit dans « Not checked ».

### 4. L'examen à l'aveugle

Comment savoir si ça marche sur un vrai journal, où personne n'a noté les réponses ? Les robots honnêtes signent leur nom (Googlebot, lecteurs RSS). On cache ce nom aux règles, on les laisse juger, puis on regarde les signatures pour corriger la copie.

Résultat : 79 % des robots retrouvés quand la visite fait au moins 5 pages, et 8 % toutes visites confondues. Donne toujours les deux chiffres. Un recruteur préfère quelqu'un qui connaît les limites de son outil.

## Trois exercices

### Sois l'humain

Lance `python lab/site.py`, ouvre `https://localhost:8443`, accepte l'alerte du certificat (c'est ton propre site) et navigue deux minutes comme sur une vraie boutique. Puis :

```
python -m botradar lab/access.jsonl --html moi.html
```

Tu devrais lire « nothing found ». Regarde ta bande : elle ne ressemble pas à un minuteur. Si l'outil t'accuse, c'est un faux positif, et c'est encore plus intéressant : note lequel et cherche pourquoi.

### Casse une règle

Dans `rules.py`, remplace `0.33` par `0.60` et relance `python -m pytest`. Un test échoue. Lis son nom : il t'explique ce que tu viens de casser. Remets ensuite la valeur d'origine.

### Ajoute ta règle

Idée simple : un visiteur qui demande `/sitemap.xml`. Écris une fonction de cinq lignes sur le modèle de `reads_rules`, ajoute-la à `RULES`, puis écris un test qui l'attrape et un test où une personne normale est laissée tranquille. Le deuxième test est le plus important.

## Les questions qu'on te posera

**Un robot peut-il t'échapper ?** Oui. Un vrai Chrome piloté par un script, qui prend son temps, laisse un journal normal. C'est écrit dans le README et vérifié par un test. Il faudrait des informations que le journal n'a pas, comme ce qui se passe dans la page.

**Pourquoi ne pas bloquer automatiquement ?** Parce qu'un lecteur d'écran, une école ou un proxy d'entreprise ressemblent à un robot. L'outil aide un analyste à décider, il ne décide pas.

**Pourquoi pas d'IA ?** Les règles suffisent, elles sont rapides et chaque point se vérifie à la main. Une IA n'ajouterait que du doute.

**Comment tu vérifies un Googlebot ?** Soit avec les adresses publiées par Google, soit par DNS dans les deux sens. On cherche le nom de l'adresse, puis l'adresse de ce nom. Le premier sens seul ne prouve rien, car le propriétaire d'une adresse choisit le nom qu'il veut.

**Pourquoi se méfier d'un journal ?** Parce que l'attaquant écrit dedans. Un user agent peut contenir du code qui s'exécuterait dans le navigateur de l'analyste. Le rapport neutralise tout et interdit les scripts.

**Quelle erreur as-tu trouvée grâce aux tests ?** Un PDF ouvert dans un navigateur se télécharge en dizaines de morceaux par seconde. Sans correction, l'outil prenait le lecteur pour un robot très rapide.

## Le résumé à savoir par cœur

« J'ai fait un outil qui trouve les robots dans les journaux d'un site web. Il regarde le rythme, ce que le visiteur ne charge jamais, et son empreinte TLS, qui trahit un script Python même s'il dit être Chrome. Je l'ai testé sur un vrai journal en cachant les noms : il retrouve 79 % des robots déclarés dès cinq pages. Et je sais ce qu'il rate : un vrai navigateur piloté lentement. »
