# Sauvegarde et synchronisation — Atlas 4

Dans **Sauvegarde & synchro**, choisissez un dossier source et une destination existante séparée : disque externe ou partage SMB accessible avec votre compte Windows. Une copie sur le même disque ne protège pas d'une panne de ce disque. Plusieurs PC peuvent publier vers des dossiers distincts d'un serveur local ; Atlas n'est pas une console centrale d'administration de parc.

## Coffres et versions

Chaque exécution inventorie les fichiers ordinaires accessibles, puis crée une version dans `Atlas-Vault-…`. Les contenus et les chemins sont chiffrés en AES-256-GCM. La clé aléatoire du coffre est enveloppée par une clé dérivée de la phrase secrète avec scrypt (N=32768, r=8, p=1). Des clés séparées dérivées par HKDF servent aux identifiants privés des objets et à l'authentification HMAC du catalogue de chaque version. La déduplication s'effectue dans un coffre ; les noms d'objets ne révèlent pas directement le SHA-256 du contenu.

Les objets sont authentifiés et leur contenu vérifié avant la publication d'une entrée. Le catalogue complet est authentifié avant exploration ou restauration. Une version interrompue reste marquée incomplète et ne peut pas être restaurée automatiquement. Les tailles, nombres et dates des versions restent visibles dans le catalogue ; le chiffrement ne masque pas tout le volume d'activité.

Conservez votre phrase secrète d'au moins douze caractères hors de l'ordinateur. Sans elle ni une clé déjà disponible, Mercy Technology ne peut pas récupérer le coffre. L'option **Mémoriser la clé** utilise Windows DPAPI pour le compte courant : elle permet la sauvegarde planifiée après relancement, mais ne remplace pas la phrase de récupération. Ne copiez pas uniquement le catalogue : conservez tout le dossier du coffre, y compris ses objets et `atlas-vault.json`.

Pour récupérer des données, ouvrez **Versions et restauration**, explorez la version et saisissez **RESTAURER**. Atlas crée un nouveau sous-dossier et n'écrase pas les fichiers existants. Sur un autre ordinateur, utilisez **Importer un coffre** avec sa phrase secrète ; le coffre importé sert à la restauration et ne devient pas automatiquement un plan de sauvegarde.

Les fichiers système, liens, fichiers cloud non téléchargés, bases actives et autres chemins protégés par la politique Atlas sont exclus et signalés. Les fichiers modifiés pendant leur lecture sont ignorés. Ce mécanisme protège des fichiers ordinaires ; il ne crée pas une image système ni un instantané VSS cohérent d'une base ouverte. Utilisez l'export natif de votre base de données avant de sauvegarder cet export. Atlas ne purge aucune ancienne version automatiquement. Surveillez l'espace disponible et testez régulièrement une restauration.

## Synchronisation à sens unique

La source est copiée vers une destination initialement vide. Les copies sont vérifiées par SHA-256. Les versions remplacées sont conservées dans `.atlas-sync-history` à destination. Un fichier modifié indépendamment à destination devient un conflit et n'est pas remplacé ; un fichier disparu de la source reste à destination et est signalé. La synchronisation ne fusionne pas deux versions et ne propage pas les suppressions. Les fichiers synchronisés et leur historique ne sont pas chiffrés par le coffre : utilisez les permissions et le chiffrement du serveur ou du disque.

Réservez un dossier de destination à chaque plan/PC. L'accès SMB utilise les identifiants Windows existants ; Atlas ne conserve pas de mot de passe réseau. Le VPN et le chiffrement SMB relèvent de la configuration Windows et du serveur.

## Planification et arrière-plan

Un nouveau plan est manuel. Vérifiez une première exécution, puis activez son calendrier séparément. Les intervalles disponibles sont 5, 15, 30, 60, 360 ou 1440 minutes. Le moteur doit rester ouvert et le coffre déverrouillé ; après fermeture ou redémarrage, une clé non mémorisée doit être déverrouillée de nouveau. Les tâches attendent la fin des autres opérations importantes. Une source inaccessible ou une clé verrouillée provoque un nouvel essai ultérieur, sans suppression de destination.

Dans **Assistant en arrière-plan**, le démarrage avec votre session Windows est facultatif. L'icône Atlas près de l'horloge permet d'ouvrir l'interface, de suspendre les sauvegardes ou de quitter lorsque le moteur est libre. Aucun service Windows permanent n'est installé. Un arrêt de tâche attend le retour des lectures disque/réseau en cours ; un serveur déconnecté peut retarder cette réponse.

Le chiffrement protège la confidentialité et l'authenticité des objets, pas leur disponibilité : un compte ayant accès en écriture au coffre peut encore le supprimer. Conservez aussi une copie indépendante ou hors connexion selon vos besoins. Ces fonctions restent sous licence MIT, sans abonnement ni compteur d'utilisation.
