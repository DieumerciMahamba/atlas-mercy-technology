# Atlas 3.0 : outils du technicien

## Exploration et transferts

**Exploration directe** affiche des dossiers locaux ou un chemin SMB explicite `\\serveur\partage`, sans nécessiter d’analyse préalable. L’explorateur des résultats conserve le classement par taille. Les détails des fichiers personnels incluent un aperçu de texte limité à 128 Kio ou d’image courante limitée à 5 Mio. Les documents et médias compatibles s’ouvrent à la demande dans leur application Windows. Les scripts se lisent comme du texte et ne sont pas exécutés par cet aperçu.

Les transferts se préparent avec une sélection de fichiers ou de dossiers, une destination existante et un mode copie/déplacement. Un manifeste SQLite inventorie les dossiers sans plafond de nombre de fichiers. Quatre traitements copient par blocs ; les noms en conflit reçoivent un suffixe et les fichiers existants ne sont jamais écrasés. La préparation contrôle l’espace libre et les incompatibilités de taille connues des destinations FAT/FAT32.

Un déplacement vérifie obligatoirement le SHA-256 de chaque copie avant de supprimer sa source. Un changement de fichier, une erreur réseau, un lien, un fichier verrouillé ou une collision tardive laisse la source en place. Les dossiers sources ne sont retirés que s’ils sont vides. Les permissions NTFS spécifiques, flux alternatifs, points de réanalyse et dépendances protégées ne sont pas migrés : cet outil copie les données courantes, pas une image système complète.

Pause, reprise et arrêt concernent la session active. Après une fermeture anormale, le journal indique une interruption : examinez les copies terminées et préparez un nouveau transfert. Aucun déplacement destructif ne reprend à l’insu de l’utilisateur. Les mises à jour OTA et l’arrêt normal attendent la fin ou l’arrêt des transferts.

## Réseau, NAS et partages

Le panneau Réseau énumère les partages SMB du PC ou d’un serveur renseigné, ainsi que les lecteurs réseau montés dans Windows. L’énumération native `NetShareEnum` n’exige pas WinRM sur un NAS. Si le serveur refuse l’énumération, un chemin connu peut rester accessible. Atlas utilise les droits et connexions SMB Windows ; il ne conserve pas de mot de passe de serveur.

Les analyses SMB sont en lecture seule. Le nettoyage des résultats réseau est désactivé. Une suppression liée à un déplacement réseau n’intervient qu’après sa copie vérifiée et confirmation explicite de ce déplacement.

L’assistant de serveur de fichiers utilise **le service SMB Windows**, sans installer un autre protocole ou activer SMB1. Il crée un partage d’un dossier personnel vers un compte/groupe nominatif résolu par Windows, avec lecture ou modification, chiffrement SMB requis et énumération selon les droits. Les autorisations NTFS et règles de pare-feu restent applicables. Le retrait intégré concerne seulement les partages portant la marque de création Atlas et n’efface aucun fichier.

## Impression et périphériques

Le panneau Imprimantes lit le spouleur Windows local ou un serveur nommé : imprimante, pilote, port, partage, documents en attente, propriétaire, statut et pages déclarées. La pause, reprise ou annulation d’un travail exigent un aperçu, un mot de confirmation et les droits Windows nécessaires. L’identité du travail est revérifiée pour ne pas agir sur un identifiant réutilisé. Les travaux terminés ne constituent pas un historique durable du spouleur.

Une imprimante déjà installée peut être publiée par le serveur d’impression Windows depuis son assistant. Les pilotes et autorisations de cette imprimante restent administrés par Windows. Atlas ne simule pas le contenu des pages et ne reconstruit pas un aperçu visuel de documents spoolés.

Le diagnostic matériel liste les périphériques présents et les pilotes déclarés. Le code 28 signale un pilote absent ; d’autres codes, comme 10 ou 43, ont des causes différentes. Les identifiants matériels sont accessibles pour le support constructeur. Une nouvelle détection Windows et l’accès aux pilotes facultatifs de Windows Update sont proposés ; aucun site de pilotes tiers n’est utilisé automatiquement.

## Disques USB et migrations

Le relevé distingue disque physique, numéro, identité unique, série, bus, capacité, schéma et partitions. Les assistants intégrés modifient uniquement un **disque USB identifié, non système, en ligne et accessible en écriture**. Un disque qui héberge Atlas actif, une partition de démarrage, de pagination ou un volume BitLocker en conversion/chiffré est refusé selon l’opération. Le module administrateur revérifie disque et partition immédiatement avant l’appel aux outils Storage Windows.

- Formatage rapide de volume : NTFS, exFAT, FAT32 (volume ≤ 32 Gio dans cet assistant) et FAT classique (≤ 2 Gio). **Le formatage efface les données du volume**.
- Redimensionnement NTFS : augmentation/réduction dans les limites retournées par Windows ; l’agrandissement dépend de l’espace contigu disponible.
- Nouvelle partition NTFS : utilise l’espace non alloué sur un disque initialisé, sans supprimer de partition existante.
- Initialisation/conversion GPT ↔ MBR : uniquement sur un disque USB vide, sans commande `Clear-Disk`. MBR est limité ici à 2 Tio.

Windows ne fournit pas une conversion générale NTFS → FAT/FAT32 préservant directement les fichiers. Le guide intégré suit **sauvegarde vérifiée sur un autre support → vérification des erreurs/exclusions → formatage confirmé séparément → restauration vérifiée**. FAT32 ne stocke pas un fichier de 4 Gio ou plus. Aucune copie terminée ne déclenche automatiquement un formatage.

Les autres opérations restent accessibles dans Gestion des disques Windows. Les tests automatisés vérifient les refus de cibles système, l’identité, les confirmations et la syntaxe des commandes sans exécuter de formatage ni redimensionnement réel sur le poste de développement.

## Références Microsoft

- [Storage : Format-Volume](https://learn.microsoft.com/en-us/powershell/module/storage/format-volume)
- [Storage : Resize-Partition](https://learn.microsoft.com/en-us/powershell/module/storage/resize-partition)
- [Conversion d’un disque vide en GPT](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/convert-gpt)
- [Conversion de système de fichiers Windows](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/convert)
- [Gestion des impressions](https://learn.microsoft.com/en-us/powershell/module/printmanagement/)
- [Création de partage SMB](https://learn.microsoft.com/en-us/powershell/module/smbshare/new-smbshare)
