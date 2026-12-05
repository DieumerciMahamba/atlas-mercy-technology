# Contribuer à Atlas

Merci de contribuer à la boîte à outils Windows de Mercy Technology.

## Signaler un problème

Utilisez les [issues GitHub](https://github.com/DieumerciMahamba/atlas-mercy-technology/issues) avec la version Windows, la version Atlas, les étapes et le résultat attendu. Retirez les chemins personnels, noms de clients et données confidentielles des captures et journaux avant de les publier.

Pour un problème de sécurité, utilisez les coordonnées de `SECURITY.md` plutôt qu’une issue publique contenant les détails sensibles.

## Développer

Python 3.12+, Windows 10/11 x64. L’inventaire utilise la bibliothèque standard ; le partage HTTPS/QR emploie les dépendances épinglées dans `requirements-runtime.txt`.

```powershell
python -m pip install -r requirements-runtime.txt
python app.py
python -m unittest discover -s tests -v
node --check web/app.js
node --check web/toolkit.js
```

Gardez les tests de nettoyage isolés dans leurs propres fichiers temporaires. Les tests de maintenance doivent simuler les commandes système ; n’exécutez pas de réparation, d’analyse antivirus ou de vidange personnelle dans la CI.

Soumettez une branche et une pull request décrivant le changement, sa validation et les éventuelles limites. Les contributions sont distribuées sous la licence MIT du projet.

## Construire une distribution

```powershell
python -m pip install --target .atlas/build-tools -r requirements-build.txt
python -S build_windows.py
python scripts/bootstrap_inno.py
python scripts/build_installer.py
python tests/check_portable.py
python tests/check_installer.py
python scripts/package_release.py
```

Les artefacts générés restent dans `dist/` et sont publiés dans les Releases, pas dans l’historique Git. `.atlas/` et `test-results/` contiennent l’état local et sont exclus de Git et des archives publiques.
