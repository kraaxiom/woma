# Contribuer à WOMA

Merci de votre intérêt ! WOMA est un logiciel libre (GNU GPL v3) : correctifs, nouveaux modules, améliorations de l'interface, traductions et documentation sont les bienvenus. Les échanges peuvent se faire en français ou en anglais.

> *English: contributions are welcome in English or French. Please read the rules below, especially the legal and security ones.*

## Règles essentielles

1. **Usage légal uniquement.** Développez et testez **uniquement** sur des systèmes qui vous appartiennent ou sur des environnements de test prévus à cet effet (par exemple OWASP Juice Shop, DVWA, WebGoat installés en local). Aucun test contre un système tiers sans autorisation écrite.
2. **Jamais de données réelles** dans une contribution : ni domaine, IP, rapport, capture ou extrait d'audit d'un vrai client ; ni identifiant, clé ou jeton. Utilisez `exemple.ci`, `example.com` ou les plages d'adresses de documentation (`192.0.2.0/24`, `203.0.113.0/24`).
3. **Faille de sécurité dans WOMA** : ne l'exposez pas dans un ticket public, suivez [SECURITY.md](SECURITY.md).
4. **Licence** : en proposant une contribution, vous acceptez qu'elle soit distribuée sous GNU GPL v3.

## Préparer son environnement

```bash
git clone <url-de-votre-fork> woma
cd woma
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS : source .venv/bin/activate
pip install -r requirements.txt
python app.py                     # suivre le lien de configuration affiché dans la console
```

Python 3.13 est la version de référence.

## Proposer une modification

1. Ouvrez d'abord un ticket (*issue*) pour discuter des changements importants.
2. Créez une branche depuis `main` : `fix/description-courte` ou `feat/description-courte`.
3. Faites des commits petits et clairs (format conseillé : `fix(module): …`, `feat(core): …`, `docs: …`).
4. Vérifiez avant d'envoyer :
   - `python -m compileall -q app.py desktop.py core modules scanners utils config` ne signale aucune erreur ;
   - WOMA démarre (`python app.py`) et la fonction modifiée a été testée sur un environnement autorisé ;
   - aucun secret ni donnée réelle n'a été ajouté (`git diff --staged`).
5. Ouvrez une *pull request* en remplissant le modèle proposé.

## Conventions de code

- Code et noms de variables en anglais ou en français, **commentaires en français**, messages affichés à l'utilisateur en français correct (avec les accents).
- Sécurité d'abord : requêtes et entrées validées, sorties échappées, jamais de secret en dur, échecs « fermés » (en cas de doute, bloquer plutôt qu'exposer).
- Tout trafic d'audit doit respecter l'anonymisation configurée (passer par le client HTTP de WOMA, `core/secure_http_client.py`). Si une fonction ne peut pas passer par Tor, elle doit le signaler clairement à l'utilisateur.

## Ajouter un module OWASP

Les modules se trouvent dans `modules/<famille>/<famille>_<numéro>.py` et sont découverts automatiquement par `core/engine.py`. Un module :

- hérite de `BaseModule` (`modules/base.py`) et définit une classe dont le nom commence par `WSTG_` ;
- renseigne `self.name`, `self.wstg_id` (identifiant du guide OWASP) et `self.description` ;
- produit des `Vulnerability` avec une sévérité, un score CVSS, une preuve et une recommandation de correction ;
- reste non destructif : il détecte et démontre, il n'altère pas les données de la cible.

Inspirez-vous d'un module existant de la même famille.

## Documentation

La documentation utilisateur est publiée sur [woma.kraaxiom.site/docs](https://woma.kraaxiom.site/docs). Les propositions de corrections sont les bienvenues via un ticket.
