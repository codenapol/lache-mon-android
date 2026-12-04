# Politique de sécurité

**Lâche mon Android !** sert notamment à chercher des logiciels espions sur le téléphone de personnes qui pensent être surveillées. Une faille dans l'outil peut donc mettre quelqu'un en danger : merci de la signaler **en privé**, jamais dans une issue publique.

> [!CAUTION]
> **Tu penses être espionné·e ?** Cette page sert à signaler une faille *dans le programme*, pas à demander de l'aide pour ton téléphone.
> N'ouvre pas d'issue publique : la personne qui te surveille pourrait la voir. Contacte plutôt :
> - [Echap](https://echap.eu.org/) (France) ;
> - la [Coalition Against Stalkerware](https://stopstalkerware.org/fr/) ;
> - en cas de soupçon de logiciel espion étatique : [Access Now Digital Security Helpline](https://www.accessnow.org/help/) ou Amnesty Tech.
>
> Si possible, fais ces démarches depuis un autre appareil que celui que tu soupçonnes.

## Versions prises en charge

Seule la **dernière version publiée** dans les [Releases](https://github.com/codenapol/lache-mon-android/releases) reçoit des correctifs de sécurité. Pense à mettre à jour avant de signaler un problème.

| Version | Prise en charge |
|---|---|
| Dernière version 0.1.x | ✅ |
| Versions plus anciennes | ❌ |

## Signaler une faille

1. Va dans l'onglet **Security** du dépôt, puis **Report a vulnerability**, ou ouvre directement [ce formulaire privé](https://github.com/codenapol/lache-mon-android/security/advisories/new).
2. Décris :
   - la version du programme (affichée dans la fenêtre, ou nom de l'AppImage) et la distribution Linux ;
   - le problème et ses conséquences possibles ;
   - les étapes pour le reproduire (une preuve de concept minimale suffit).
3. **Ne joins aucune donnée personnelle** : ni journal `--debug` non relu, ni rapport réel, ni dossier de preuve. Le mode `--debug` affiche en clair l'adresse IP, le numéro de série et les données du téléphone. Remplace-les par des valeurs fictives.

Seul le mainteneur voit le signalement. Il en accuse réception sous **7 jours**, tient la personne informée de l'avancement et publie un avis de sécurité (GitHub Security Advisory) une fois le correctif disponible. La personne qui a signalé la faille y est remerciée, sauf si elle préfère rester anonyme.

Merci de laisser le temps de corriger avant toute publication (en général **90 jours** au plus).

## Ce qui est concerné

Exemples de problèmes à signaler en privé :

- **Injection de commandes** : un nom de paquet, une adresse, un fichier d'indicateurs ou une liste téléchargée qui ferait exécuter une commande sur le PC ou sur le téléphone ;
- **Lecture de données non fiables** : plantage ou comportement inattendu à la lecture d'un fichier STIX2, de la liste UAD-ng, d'une réponse F-Droid, d'un certificat d'APK ou d'une sortie `dumpsys` piégée ;
- **Faux résultat rassurant dû à un bug** : un « aucun logiciel espion connu détecté » affiché alors qu'une vérification a échoué ou n'a pas eu lieu ;
- **Dossier de preuve et rapports** : fichier écrasé, droits trop ouverts (autres que `0600` / `0700`), lien symbolique suivi, empreinte SHA-256 incorrecte dans `hashes.csv` ou `acquisition.json` ;
- **Fuite d'informations** : adresse IP du téléphone dans le rapport basique, code d'association à 6 chiffres écrit dans un journal, données envoyées à un service extérieur sans que l'utilisateur l'ait demandé ;
- **Action non voulue sur le téléphone** : modification pendant une collecte censée être en lecture seule, ou suppression d'un logiciel espion sans l'avertissement prévu ;
- **Distribution** : problème dans la construction de l'AppImage ou dans la CI qui permettrait de publier un binaire modifié.

## Ce qui n'est pas concerné

Ces cas ne sont pas des failles du programme. Ils peuvent faire l'objet d'une issue publique classique (sans données personnelles) :

- **un logiciel espion non détecté** parce qu'il est absent des bases d'indicateurs : le programme ne détecte que les logiciels espions *connus*. Les indicateurs manquants se signalent aux projets qui les publient ([mvt-indicators](https://github.com/mvt-project/mvt-indicators), [stalkerware-indicators d'Echap](https://github.com/AssoEchap/stalkerware-indicators)…) ;
- une erreur dans la liste de debloat : à signaler à [UAD-ng](https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation) ;
- une faille dans `adb`, Android, SDL2, OpenSSL ou Dear ImGui : à signaler à leurs auteurs ;
- les informations affichées par `--debug` : c'est voulu et documenté (rien n'est masqué) ;
- l'absence de vérification de la signature de l'autorité d'horodatage RFC 3161 : limite connue, décrite dans le README ;
- une attaque qui suppose un accès complet au PC (compte utilisateur compromis) ou un téléphone déjà rooté par l'attaquant.

## Vérifier ce que tu télécharges

Seule l'AppImage publiée dans les [Releases](https://github.com/codenapol/lache-mon-android/releases) de ce dépôt est officielle. **Aucun APK n'existe** : le programme tourne sur le PC, jamais sur le téléphone. Une version proposée ailleurs, ou une « appli Lâche mon Android ! » à installer sur un téléphone, n'est pas officielle : merci de la signaler en privé.

Vérifie l'empreinte avant de lancer le programme :

```bash
sha256sum -c lache_mon_android-*.AppImage.sha256
```
