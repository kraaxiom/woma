# Politique de sécurité

## Signaler une vulnérabilité dans WOMA

Si vous découvrez une faille de sécurité **dans WOMA lui-même** (par exemple : contournement de l'authentification, exposition de l'interface, fuite de l'adresse IP malgré l'anonymisation, falsification d'une signature de rapport), **ne créez pas de ticket public**.

Signalez-la de façon privée :

- de préférence via l'onglet **Security › Report a vulnerability** de ce dépôt GitHub (signalement privé) ;
- ou par e-mail à **contact@kraaxiom.site**, objet « [WOMA] Sécurité ».

Merci d'indiquer :

- la version de WOMA et le système (Windows, Linux, Docker) ;
- la description du problème et son impact ;
- les étapes pour le reproduire, **sur un environnement de test vous appartenant** ;
- si possible, une proposition de correctif.

Nous accusons réception dans les meilleurs délais, puis nous vous tenons informé de l'analyse et de la correction. Nous vous remercions publiquement dans les notes de version si vous le souhaitez, une fois le correctif publié.

## Versions maintenues

| Version | Correctifs de sécurité |
|---|---|
| 1.0.x | Oui |

## Hors périmètre

- Les failles découvertes **avec** WOMA sur des systèmes tiers : signalez-les à leurs propriétaires (ou au CERT compétent), jamais ici.
- Les résultats d'audit (faux positifs, modules à améliorer) : utilisez un ticket public classique, sans données réelles.

*English: please report security issues in WOMA privately (GitHub "Report a vulnerability" or contact@kraaxiom.site), never in a public issue.*
