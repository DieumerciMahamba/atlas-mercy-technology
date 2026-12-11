# Atlas 4 — Mercy Technology

Boîte à outils locale pour Windows 10/11 64 bits : stockage, nettoyage contrôlé, sauvegardes chiffrées, synchronisation, mémoire, découverte réseau, assistance Windows, transferts, partage Wi-Fi, impression, matériel et maintenance. Tout le projet reste sous **licence MIT**, gratuit et sans abonnement ni compteur d'utilisation. L’assistance, la formation et les déploiements peuvent être proposés séparément par Mercy Technology.

[Télécharger l’installateur Windows](https://github.com/DieumerciMahamba/atlas-mercy-technology/releases/latest) · [Code source](https://github.com/DieumerciMahamba/atlas-mercy-technology) · [Signaler un problème](https://github.com/DieumerciMahamba/atlas-mercy-technology/issues)

## Lancer l’application

Téléchargez **Atlas-Setup-4.1.0-x64.exe** depuis la dernière Release et ouvrez-le. L’assistant français/anglais installe l’application pour votre compte, ajoute un raccourci au menu Démarrer et propose un raccourci Bureau. **Python et toutes les dépendances sont inclus.** L’installation ne lance aucune réparation. Le démarrage avec Windows s'active séparément dans **Assistant en arrière-plan**.

La désinstallation se fait depuis les applications Windows. Les mises à niveau conservent vos préférences et journaux. Une réparation en cours bloque la mise à niveau et la désinstallation jusqu’à sa fin ; aucun processus n’est arrêté de force.

La version portable reste disponible : ouvrez **Atlas/Atlas.exe** après extraction. Dans le projet source, utilisez **dist/Atlas/Atlas.exe** ou **Lancer Atlas.cmd**. Conservez l’ensemble du dossier `Atlas` (y compris `_internal`) dans un emplacement où vous pouvez écrire : son sous-dossier `.atlas` contient les préférences, les journaux de maintenance et le fichier de session. Ce format évite de réextraire les ressources à chaque démarrage.

Les premières distributions ne sont pas signées avec un certificat Authenticode. Les empreintes SHA-256 sont jointes aux fichiers de la Release.

La version source se lance avec `python app.py`, avec Python **3.12 ou plus récent**, après `python -m pip install -r requirements-runtime.txt` (cryptography et qrcode). Le lanceur préfère l’exécutable s’il est présent.

L’interface s’ouvre dans une fenêtre Microsoft Edge, ou le navigateur par défaut. Le moteur d’administration écoute exclusivement sur `127.0.0.1`, avec port aléatoire et secret de session. Une seule instance par installation est autorisée sous Windows. Utilisez **Quitter Atlas** pour arrêter le moteur ; fermer seulement la fenêtre permet de retrouver la session au prochain lancement.

## Nouveautés d'Atlas 4

Depuis **4.1**, le partage propose trois parcours (téléphone, point d'accès mobile, deux PC), une sélection d'interface nommée et un diagnostic de connexion. Windows fournit l'adresse réelle : Atlas ne crée pas d'adresse IP artificielle. Les réceptions Atlas sont recherchées par interface ; le téléphone ouvre simplement le QR code. Les autorisations ciblées de pare-feu peuvent être préparées depuis ce même écran, y compris pour Atlas seul sur un point d'accès classé public. Voir [le partage et ses limites réseau](docs/QUICK_SHARE.md).

- **Sauvegarde & synchro** : coffres chiffrés avec versions, restauration sans écrasement et plans manuels ou automatiques vers un disque/serveur SMB. Synchronisation à sens unique avec historique et conflits conservés. Voir [le guide des sauvegardes](docs/BACKUP.md).
- **Mémoire vive** : pression réelle, historique et applications gourmandes, fermeture propre confirmée, allègement ponctuel et trois services facultatifs avec effets expliqués. Aucun arrêt forcé.
- **Découverte réseau & assistance** : recherche autorisée de machines sur un réseau privé connecté, indices de services, favoris, client RDP Windows avec validation et outils Assistance rapide. Voir [le guide réseau et mémoire](docs/ASSISTANCE.md).
- **Pare-feu & autorisations** : diagnostic et autorisations ciblées centralisés, réception RDP avec NLA et comptes Windows existants, après confirmation/UAC. Le pare-feu reste actif, les politiques d'entreprise sont respectées.
- **Assistant en arrière-plan** : icône près de l'horloge, planificateur, moniteur mémoire et démarrage Windows facultatif pour votre session.
- **Interface animée** : scènes natives de lancement, chargements explicites et progression de travail ; réduction des animations respectée.

## Atelier du technicien et partage rapide

- **Exploration directe** : dossiers locaux ou SMB, aperçu de textes/images, ouverture explicite de documents et sélection de fichiers/dossiers à transférer.
- **Transferts** : copie ou déplacement, manifeste SQLite, quatre traitements parallèles, pause/reprise/arrêt, contrôle de l’espace et aucun écrasement. Les déplacements vérifient le SHA-256 avant suppression de la source.
- **Partage rapide Wi-Fi** : session HTTPS temporaire, QR code et code d’accès, fichiers et textes téléphone ↔ PC et PC ↔ PC, boîte de réception et copie vers Word/Excel/PowerPoint. Le téléphone utilise son navigateur. Le certificat de session est local ; comparez son empreinte lorsqu’une confirmation du navigateur est demandée.
- **Réseau & NAS** : partages SMB, lecteurs réseau montés, accès direct par chemin connu, analyses en lecture seule et création de partage chiffré via le service Windows vers un compte nominatif.
- **Imprimantes** : files du spouleur local ou d’un serveur renseigné, pause/reprise/annulation de travaux après confirmation et publication d’imprimantes déjà installées.
- **Matériel & pilotes** : périphériques présents, codes de problème, identifiants et versions des pilotes, détection Windows et accès aux pilotes facultatifs.
- **Disques & partitions** : carte physique et assistants USB pour formatage, redimensionnement NTFS, nouvelle partition et GPT/MBR sur support vide. Le disque Windows est protégé.

La migration NTFS → FAT/FAT32/exFAT nécessite une **sauvegarde vérifiée, un formatage confirmé séparément et une restauration**. Aucune conversion directe sans perte n’est promise. FAT32 refuse les fichiers de 4 Gio ou plus.

Le partage inclut le **glisser-déposer**, les sélecteurs de fichiers/photos/caméra, les miniatures et la recherche dans la sélection. Le mode **Accès récurrent** mémorise les appareils après validation sur le PC, chiffre les clés avec Windows DPAPI et permet leur révocation. Les photos et textes reçus peuvent faire l’objet d’une demande d’impression, avec choix de l’imprimante et confirmation sur le PC. Les documents PDF/Office s’impriment depuis leur application Windows.

Guides : [partage rapide téléphone et PC](docs/QUICK_SHARE.md) · [transferts, NAS, impression et disques](docs/TECHNICIAN.md). La réception réseau ne démarre jamais automatiquement à l’installation ou à l’ouverture d’Atlas. Elle se ferme après quinze minutes en mode temporaire ou à votre demande en mode récurrent.

## Stockage et périphériques

- **Nouvelle analyse** permet de cocher plusieurs disques, tous les disques accessibles, ou de choisir un dossier précis.
- **Disques & périphériques** présente les volumes internes, USB et externes accessibles, leur système de fichiers, leur occupation et leur capacité.
- Le parcours successif évite de solliciter tous les supports simultanément. Les racines identiques ou imbriquées sont dédupliquées.
- L’explorateur propose recherche, classement par taille/date/nom, filtres, fichiers cachés et navigation par dossier.
- Les liens, jonctions, points de réanalyse, fichiers cloud concernés, corbeilles et éléments inaccessibles sont ignorés et signalés. Aucun contournement des permissions ni déverrouillage de volume.
- La vue Développement indique les projets et dépendances préservés, sans parcourir leur contenu. Les anciens journaux de WampServer restent analysables.

Les tailles inventoriées sont **logiques**. Les éléments exclus, la compression et l’espace réservé par Windows expliquent les écarts avec l’occupation physique. **Aucun plafond programmé de fichiers ou de dossiers n’arrête l’analyse.** L’inventaire, la file des dossiers et les totaux sont traités par lots dans un index SQLite temporaire local, avec cache mémoire limité à 8 Mio. L’espace disponible pour cet index, les permissions et le matériel restent des contraintes réelles ; une erreur ou une interruption est signalée.

Les dossiers Windows, programmes installés, sources WampServer, dépendances et dossiers sensibles sont exclus avant d’en parcourir le contenu. Les fichiers système, exécutables et bases protégées ne sont pas proposés dans l’inventaire. La page **Zones préservées** explique ces exclusions. Les temporaires Windows reconnus restent analysables directement, sans parcourir le reste de Windows. Leur accès dépend toujours de leurs permissions. Les volumes exclus ne sont pas estimés.

Le parcours peut être **mis en pause, repris ou arrêté**. L’explorateur pagine les dossiers pour atteindre les sous-dossiers au-delà des 200 premières entrées.

## Nettoyage et Corbeille

| Candidats | Règle |
| --- | --- |
| Anciens fichiers temporaires | TEMP, TMP, Windows/Temp ; non modifiés depuis 48 h |
| Caches de développement | pip, npm `_cacache`, uv sous LocalAppData ; non modifiés depuis 7 jours |
| Journaux WampServer | fichiers `.log` dans `wamp*/logs` ; non modifiés depuis 7 jours |

Un candidat n’est pas forcément inutile. Fermez les applications concernées et examinez les chemins. La sélection est manuelle, limitée à 500 fichiers par opération. Aucun dossier n’est supprimé.

La **Corbeille** est le choix par défaut pour les fichiers personnels : saisissez **CORBEILLE** après l’aperçu. L’espace reste occupé jusqu’à la vidange. Si Windows ne peut pas recycler un fichier, il peut afficher son avertissement de suppression définitive : annulez si vous souhaitez conserver la restauration.

La **suppression définitive** est disponible pour les fichiers personnels sélectionnés non protégés, après aperçu et saisie **SUPPRIMER**. Elle est irréversible. Les fichiers système, bases et dossiers sensibles restent exclus. Les fichiers modifiés, remplacés ou utilisés sont ignorés. Sous Windows, le moteur vérifie et supprime le fichier exact par handle, sans forcer les accès.

La **vidange de Corbeille** dispose de son propre aperçu, exige **VIDER**, puis conserve la confirmation native Windows. Elle concerne les corbeilles accessibles du compte sur les volumes connectés. Une modification de taille ou de nombre depuis l’aperçu fait refuser la demande. Elle est irréversible ; aucun test de développement ne vide la Corbeille personnelle de l’utilisateur.

Les exécutables, composants système, programmes installés, dossiers sensibles, bases de données et projets WampServer sont protégés par les règles de nettoyage. Les quarantaines et bases antivirus ne sont jamais proposées au nettoyage.

## Doublons

Recherche séparée et annulable, à partir de **1 Mio**, par taille puis **SHA-256 complet**. Aucun rapprochement sur le seul nom. Les liens physiques sont comptés une seule fois et exclus des suppressions. Aucune copie n’est automatiquement cochée ; sélectionner tout un groupe vérifié conserve une copie. Recalculez les groupes après nettoyage.

## Performances et démarrage

La page **Performances** lit les compteurs CPU et mémoire de Windows, les processus et leur mémoire de travail, les états déclarés des disques/volumes et, si accessible, le dernier événement de durée de démarrage. Le CPU d’un processus nécessite deux échantillons ; le premier est affiché comme non mesuré. L’état « Healthy » ne garantit pas l’absence de panne. Les températures, le débit réel et les indicateurs SMART détaillés ne sont pas mesurés.

La page **Démarrage** lit les clés Run/RunOnce utilisateur et machine ainsi que les dossiers Démarrage. L’état déclaré est affiché quand il est disponible. Les tâches planifiées, services et applications packagées ne sont pas tous couverts. Le nom d’un programme ne prouve ni un consentement, ni une menace. Les changements réversibles se font via le lien vers les contrôles Windows ; Atlas ne supprime pas les entrées du registre.

## Diagnostic et réparation Windows

Chaque opération expose ses effets et sa commande, requiert un mot de confirmation, puis une demande **UAC Windows**. Seul un helper de maintenance limité est élevé, jamais le serveur web. Les tâches sont fixées dans une liste autorisée ; aucun endpoint ne permet d’exécuter une commande libre.

| Action | Outil Windows |
| --- | --- |
| Vérifier les fichiers système | `sfc /verifyonly` |
| Examiner l’image système | `DISM /Online /Cleanup-Image /ScanHealth` |
| Vérifier un volume local ou amovible | `chkdsk X:` en lecture seule |
| Optimiser un volume fixe | `defrag X: /O /U /V` ; Windows choisit l’optimisation selon le support |
| Réparation automatique confirmée | `DISM /Online /Cleanup-Image /RestoreHealth`, puis `sfc /scannow` uniquement si DISM réussit |

Les outils peuvent prendre du temps. N’interrompez pas une réparation en cours. Le journal et les codes de sortie sont affichés ; une exécution terminée ne prouve pas que tout a été réparé. DISM peut contacter Windows Update. Branchez la machine sur secteur, sauvegardez vos données et installez les mises à jour avant une réparation. Un redémarrage demandé reste une action manuelle. Aucun CHKDSK `/f`, `/r`, démontage forcé ni redémarrage automatique.

Une panne matérielle, une usure de disque ou une insuffisance de RAM ne sont pas réparées par un nettoyage logiciel. Aucun score de santé inventé, « boost » de RAM, nettoyage de registre ou arrêt forcé de processus.

Références : [Microsoft — DISM et SFC](https://support.microsoft.com/en-us/windows/experience/backup-recovery/using-system-file-checker-in-windows), [optimisation adaptée au support](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/defrag), [CHKDSK](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk).

## Antivirus

La page **Sécurité & antivirus** lit les produits enregistrés dans Windows, l’état Defender disponible et son historique de détections. Un historique vide n’est pas une preuve d’absence de menace. Un autre antivirus peut rendre certaines données Defender indisponibles.

Des **analyses rapide, complète ou d'un dossier personnel local** peuvent être demandées après confirmation **ANALYSER** et autorisation Windows. La mise à jour des signatures dispose de sa propre confirmation. Defender peut mettre en quarantaine ou supprimer les menaces selon ses règles. Atlas ne désactive aucune protection et ne restaure aucune menace. La suppression ou restauration de quarantaine reste une fonction propre à l’antivirus, accessible dans son interface.

Référence : [Microsoft — Start-MpScan](https://learn.microsoft.com/en-us/powershell/module/defender/start-mpscan).

## Apparence, rapports et confidentialité

Thème clair sobre par défaut, thème sombre, caractères agrandis, mode confort et réduction des animations. Les préférences sont enregistrées dans `.atlas/preferences.json` et survivent aux changements de port.

L’actualisation automatique peut être activée toutes les 5/15/30/60 minutes, uniquement pendant que l’interface est visible, ouverte, au repos, sans sélection ni confirmation. Elle reprend les racines de la dernière analyse. Aucun nettoyage ou réparation automatique sans confirmation. Les mises à jour du logiciel disposent de leur propre automatisme décrit ci-dessous. Ce n’est ni un service Windows ni une tâche planifiée.

Export **JSON** : résumé, diagnostics de stockage, 200 plus gros fichiers, historique, mesures et opérations de maintenance de session. Export **CSV** : 200 plus gros fichiers. Les chemins locaux et noms de processus peuvent être présents : choisissez ce que vous partagez. L’inventaire utilise un index temporaire sur disque, nettoyé à la fermeture normale du moteur ; les journaux de maintenance restent sur disque dans `.atlas/jobs`.

Aucune télémétrie ni envoi automatique de rapport. Les transferts SMB et les partages rapides envoient les fichiers/textes que vous choisissez vers les appareils que vous autorisez. Le canal OTA contacte GitHub pour rechercher et télécharger les mises à jour ; il n’envoie aucun inventaire de fichiers. Les liens de contact et de produits ouvrent les services externes uniquement à votre initiative. Les réparations Windows et analyses antivirus peuvent utiliser leurs services habituels.

## Mises à jour automatiques

La version 2.2 introduit les mises à jour OTA. Elles sont vérifiées au démarrage et toutes les six heures pendant que le moteur reste ouvert. Une version stable plus récente est téléchargée automatiquement, puis installée silencieusement après 45 secondes d’inactivité. Les analyses, nettoyages, réparations, sélections et confirmations font attendre l’installation. Atlas annonce le redémarrage, conserve vos préférences et rouvre l’application. Aucun redémarrage de Windows n’est forcé.

Le manifeste RSA/SHA-256 signé et l’empreinte de l’installateur sont vérifiés avant l’application. Les clients ne contiennent que la clé publique ; la clé privée de publication est conservée dans le secret GitHub Actions autorisé. La page **Mises à jour** permet de vérifier, de reporter l’installation ou de désactiver l’automatisme. Le moteur doit être ouvert ; son démarrage avec Windows est facultatif dans **Assistant en arrière-plan**. Une sauvegarde active fait également attendre la mise à niveau.

La signature OTA est distincte de la signature Authenticode reconnue par Windows. Le certificat public Mercy Technology reste en attente ; les premières distributions demeurent non signées au sens Authenticode. Aucun certificat auto-signé n’est présenté comme une identité publique validée. La chaîne est prête à recevoir ultérieurement un certificat valide.

Voir [le fonctionnement et la sécurité OTA](docs/OTA.md). La version 2.1 doit être mise à niveau une première fois pour recevoir automatiquement les versions suivantes.

## Mercy Technology

Conception & développement : **Mercy Technology**.

- Email : [mercytechcorp@gmail.com](mailto:mercytechcorp@gmail.com)
- WhatsApp : [+243 895 999 082](https://wa.me/243895999082)
- [Edu Manage Pro / Edu RDC](https://www.edurdc.com/) — gestion scolaire, portails et accès Android.
- [JPCloud / JPBusiness Network Cloud](https://jpbusiness.online/store.php) — WifiZone, tickets, gestion et configuration MikroTik.

Les descriptions de produits ont été vérifiées le **4 décembre 2026**. Tarifs et conditions restent sur les sites officiels. Le code et les contributions sont disponibles sur [GitHub](https://github.com/DieumerciMahamba/atlas-mercy-technology). Les demandes de soutien passent par vos contacts. Les composants tiers conservent leurs licences, détaillées dans `THIRD_PARTY_NOTICES.md`.

## Développement et compilation

```powershell
python -m pip install -r requirements-runtime.txt
python app.py
python -m unittest discover -s tests -v
node --check web/app.js
node --check web/toolkit.js
node --check web/workbench.js
node --check web/resilience.js
node --check web/phone.js
```

Tests d’interface facultatifs : `python tests/check_ui.py`, `python tests/check_workbench_ui.py` et `python tests/check_resilience_ui.py` (Playwright et Edge requis). Ils créent leurs propres fichiers et vérifient les interactions, y compris une sauvegarde/restauration isolée. Aucune réparation, analyse antivirus, modification de service, session distante, vidange de Corbeille ou suppression personnelle n'est déclenchée. Les commandes de maintenance sont simulées dans les tests unitaires.

Compilation portable :

```powershell
python -m pip install --target .atlas/build-tools -r requirements-build.txt
python -S build_windows.py
python scripts/bootstrap_inno.py
python scripts/build_installer.py
python tests/check_portable.py
python tests/check_installer.py
python tests/check_large_inventory.py --files 500010
python scripts/package_release.py
```

`-S` isole la compilation des paquets globaux installés sur la machine. PyInstaller est utilisé uniquement à la compilation. Le moteur et l’interface n’utilisent pas de CDN.

L’installateur est construit avec Inno Setup 7.1.1, téléchargé depuis la distribution officielle et vérifié par SHA-256. Le compilateur est préparé en mode portable dans `.atlas/tools`.

Les workflows GitHub exécutent les tests Windows sur les modifications et construisent les distributions à la publication d’un tag de version. Voir `CONTRIBUTING.md` pour contribuer et `SECURITY.md` pour signaler une vulnérabilité.
