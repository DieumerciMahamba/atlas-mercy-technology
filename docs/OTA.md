# Mises à jour d’Atlas

La version 2.2 introduit un canal OTA sur les Releases publiques du dépôt `DieumerciMahamba/atlas-mercy-technology`. Les clients 2.1 et antérieurs doivent d’abord recevoir l’installateur 2.2.

## Fonctionnement

Lorsque le moteur de la version installée est ouvert, il vérifie GitHub après le démarrage puis toutes les six heures. Une version stable plus récente doit comporter `atlas-update.json`, signé par la clé de publication du projet. La clé publique est embarquée dans `atlas/update-public-key.json` et dans le module d’installation externe. Aucune clé privée n’est distribuée avec l’application.

Le manifeste lie la version, le nom, l’URL, la taille et le SHA-256 de l’installateur. Le client vérifie une signature RSA PKCS#1 v1.5/SHA-256 avec un encodage strict, les hôtes HTTPS autorisés, la version et le fichier téléchargé. Le module externe répète les vérifications avant l’installation et contrôle l’emplacement enregistré de l’application. Une mise à jour vers une version ancienne ou identique est refusée.

L’installation attend qu’il n’y ait ni analyse, ni doublons en cours, ni nettoyage, ni réparation, ni sélection ou confirmation ouvertes. Après 45 secondes sans interaction, Atlas annonce le redémarrage, ferme son moteur proprement et laisse un module externe lancer Inno Setup en mode silencieux, sans redémarrer Windows. Les préférences et journaux sont conservés. Le bouton de report permet d’attendre 30 minutes ; l’automatisme peut être désactivé dans la page Mises à jour.

Le moteur ne s’ajoute pas au démarrage de Windows et ne fonctionne pas après « Quitter Atlas ». Une erreur réseau ou de vérification laisse la version actuelle en place. La version portable peut télécharger un installateur, mais n’est pas convertie silencieusement en installation enregistrée.

## Clé de publication

La clé privée OTA est dans le secret chiffré GitHub Actions `ATLAS_OTA_PRIVATE_KEY`, configuré avec l’autorisation de l’éditeur. Une sauvegarde locale chiffrée par DPAPI existe sur le poste de publication dans le dossier ignoré `.atlas/ota-signing`. Elle n’est pas copiée dans les archives et n’est jamais affichée par les outils de construction. La clé de test située dans `tests/fixtures` est publique, artificielle et ne permet pas de signer les distributions réelles.

La publication de tag construit les binaires, exécute les tests, signe le manifeste après finalisation de l’installateur et joint le manifeste à la Release. Ne régénérez pas la clé au fil des versions : une rotation exige un plan de migration des clients existants.

## Signature Windows

La signature OTA protège le canal de mise à jour d’Atlas. Elle ne donne pas une réputation SmartScreen et n’est pas un certificat Authenticode public. La signature publique de Mercy Technology reste en attente d’un certificat délivré à l’éditeur ou d’un compte Artifact Signing validé.

La chaîne de publication peut utiliser un certificat valide via les secrets `ATLAS_AUTHENTICODE_PFX_BASE64` et `ATLAS_AUTHENTICODE_PFX_PASSWORD`. Le script `scripts/sign_authenticode.ps1` refuse un certificat auto-signé, signe les deux exécutables puis l’installateur et vérifie les signatures avant la création du manifeste OTA. Sans ces secrets, les binaires restent non signés au sens d’Authenticode et cette limite est annoncée.

Même une signature publique valide ne garantit pas l’absence immédiate de tout avertissement SmartScreen : la réputation de l’éditeur se construit avec les distributions.


## Préparation fiable depuis 4.0.1

La phase de préparation réserve la mise à jour avant de lancer le helper et travaille en arrière-plan, avec un délai de démarrage de 120 secondes. La page Mises à jour indique cette activité et permet de la reporter. Un nonce associe la vérification du helper à la décision explicite du moteur ; sans accord, le helper ne lance aucun installateur. Un verrou Windows par installation empêche deux nouveaux helpers simultanés. Si le moteur initial ne quitte pas normalement, le helper ne lance ni installation ni seconde instance d’Atlas. Les versions antérieures peuvent nécessiter une mise à niveau via l’installateur vérifié si leur ancien helper dépasse son délai de démarrage.
