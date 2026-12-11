# Partage rapide Atlas

Atlas 3.0 permet les échanges de fichiers et de textes entre un téléphone et un PC, ou deux PC Atlas. Il utilise le navigateur du téléphone : aucune application Android ou iOS supplémentaire n’est nécessaire. Il ne reproduit pas le protocole propriétaire Quick Share/AirDrop ni la découverte Bluetooth des téléphones.

## Glisser-déposer, photos et recherche

Le navigateur accepte une sélection de documents, une sélection de photos, la caméra si l’appareil la propose et le glisser-déposer. La liste montre les noms, tailles et miniatures des images courantes ; une recherche et le retrait d’éléments permettent de préparer l’envoi. La recherche porte sur la sélection choisie et sur les fichiers proposés par le PC, pas sur tout le stockage privé du téléphone. Le sélecteur dépend du navigateur et des permissions du système ; utilisez un navigateur récent et les contrôles Documents/Photos/Caméra disponibles sur votre appareil.

Dans Atlas sur le PC, un dépôt depuis le sélecteur du navigateur ou par glisser-déposer **copie** les fichiers vers le dossier affiché. Ils peuvent ensuite être ajoutés au partage. Le déplacement de fichiers déjà explorés se prépare via l’assistant de transfert ; un glisser-déposer interne propose une copie et une confirmation de destination, sans suppression implicite de la source.

## Appareils mémorisés et accès récurrent

Le mode par défaut demeure une session de quinze minutes. En choisissant **Accès récurrent**, le PC garde le service ouvert jusqu’à sa fermeture explicite ou jusqu’à l’arrêt d’Atlas. Le navigateur peut demander **Mémoriser cet appareil** ; le propriétaire doit alors cliquer **Mémoriser et autoriser** sur le PC, même si le QR code a été utilisé.

Une clé dédiée à l’appareil est conservée dans le stockage local du navigateur. Sur le PC, les associations et l’identité TLS stable sont chiffrées par Windows DPAPI pour le compte courant dans `.atlas/quick-share/approved-devices.dpapi`. Le port et le certificat restent stables pour une même adresse réseau pendant leur validité, ce qui permet la reconnexion après réouverture du service. La clé n’accorde que l’accès à la réception et aux fichiers/textes explicitement proposés, jamais à l’administration générale d’Atlas ou à tout le disque.

**Révoquer l’accès** supprime l’association et invalide ses jetons actifs. Le navigateur propose aussi **Oublier cet appareil**. Un changement d’adresse IP, de port, de navigateur ou le renouvellement du certificat peut demander une nouvelle vérification. Le certificat stable expire au bout d’un an. Le service ne devient pas un service Windows autonome et ne se lance pas au démarrage de Windows ; le propriétaire doit le rouvrir après le lancement d’Atlas. Les mises à jour attendent la fermeture d’un service de partage actif pour ne pas couper les échanges.

## Demander une impression depuis le téléphone

Après réception d’une photo JPG/PNG/BMP ou d’un texte TXT, le téléphone peut demander son impression. La demande apparaît dans Atlas ; le PC examine le document, choisit une imprimante Windows installée et le nombre de copies, puis confirme **IMPRIMER**. Les images sont ajustées à la page et les textes paginés. Les fichiers sont revérifiés avant leur soumission au spouleur Windows. La soumission ne garantit pas la sortie physique des pages.

Les PDF et documents Office reçus peuvent être ouverts et imprimés dans leur application Windows. Atlas ne remplace pas un moteur de rendu Office/PDF et ne publie pas un serveur AirPrint universel. Une imprimante USB ou réseau déjà installée peut être partagée par le service Windows ; un assistant permet aussi de créer un port TCP/IP et d’utiliser un pilote Windows existant pour une imprimante réseau.

## Recevoir depuis un téléphone

1. Ouvrez **Partage rapide Wi-Fi**, choisissez **Téléphone et PC** ou **Point d'accès du téléphone**. Dans ce second cas, connectez le PC au Wi-Fi fourni par le téléphone, puis actualisez les réseaux dans Atlas. L'interface connectée est proposée avec son nom, sa passerelle et son adresse réelle ; les cartes virtuelles/VPN sont signalées. Choisissez le dossier local de réception et cliquez sur **Autoriser la réception**.
2. Le PC ouvre une session HTTPS de quinze minutes avec un quota de réception, un QR code, un lien et un code à six chiffres. Le téléphone doit pouvoir joindre cette adresse sur le même réseau privé.
3. Scannez le QR code avec la caméra du téléphone, ouvrez le lien puis saisissez le code affiché sur le PC. Une connexion commencée sans l’invitation du QR code exige aussi une validation dans Atlas.
4. Sélectionnez des fichiers ou collez du texte. Les transferts du navigateur affichent leur progression réelle. Atlas reçoit les fichiers dans le dossier choisi et les textes dans sa boîte de réception. Le bouton **Copier** permet de coller ensuite dans Word, Excel, PowerPoint ou une autre application.

Le téléphone peut demander de confirmer le **certificat HTTPS local**, temporaire en session courte ou stable en accès récurrent, et non émis par une autorité publique. Comparez son empreinte SHA-256 avec celle du PC avant un échange sensible. Ce certificat ne modifie pas la signature publique Windows de l’installateur. Aucune autorité racine n’est installée par Atlas.

## Envoyer depuis le PC

Les fichiers cochés dans l’analyse, ou choisis dans l’exploration directe, peuvent être proposés pendant la session. Le navigateur autorisé les télécharge sans charger tout le fichier en mémoire. Chaque téléchargement emploie un lien à usage unique de courte durée. Les fichiers sont revérifiés par rapport à leur identité lors du partage.

Le texte publié par le PC apparaît dans le navigateur de l’autre appareil, avec un bouton Copier. Il n’est pas inséré automatiquement dans un document ou dans le presse-papiers de l’autre appareil.

Pour un envoi **Atlas → Atlas**, ouvrez la réception sur le destinataire, copiez son lien complet et son code sur l’émetteur, sélectionnez les fichiers ou un texte, puis envoyez. Le client vérifie l’empreinte exacte du certificat reçue dans le lien avant d’envoyer son code ou ses données. L’envoi peut être arrêté ; les sources restent en place.

## Réseau et durée

- La découverte des sessions Atlas utilise UDP 37947 sur les interfaces privées connectées. Chaque interface envoie vers sa propre diffusion et sa passerelle. Elle annonce un nom, un port et une empreinte, sans publier le code, l’invitation ou les fichiers. Seules les réceptions Atlas ouvertes répondent : un téléphone n'a pas besoin d'apparaître dans cette liste pour scanner le QR code. Une annonce UDP n'est pas une preuve d'identité.
- Entre PC, un destinataire détecté peut être choisi sans recopier le lien complet. Comparez d'abord son empreinte sur son écran, cochez la confirmation puis saisissez son code. La demande reste en attente jusqu'à l'approbation explicite du destinataire ; aucun fichier/texte ne part avant cette approbation. Le client épingle le certificat exact. L'autre possibilité demeure le lien complet du QR code avec son invitation et le code.
- Le service HTTPS écoute uniquement sur l'adresse privée sélectionnée. Le port TCP 38443 est préféré afin de faciliter une règle précise ; s'il est déjà occupé, un port libre est choisi et affiché. L'administration habituelle d'Atlas reste en boucle locale, avec un autre jeton.
- Les règles du pare-feu Windows et de l’entreprise restent applicables. Atlas ne les désactive pas et n’installe pas de règle globale. Un réseau Wi-Fi invité peut isoler les appareils ; le QR code ne contourne pas cette isolation.
- Le bouton **Préparer une autorisation réseau** propose une règle limitée au programme Atlas, à l'interface, au port HTTPS effectif ou à UDP 37947, au profil Windows réel et à une adresse privée/32 ou un segment connecté d'au plus 1024 adresses. Le propriétaire examine et confirme avant l'UAC. Pour un point d'accès classé public, seul le programme Atlas est concerné ; RDP/SMB restent réservés aux profils privés/domaine. Ces règles sont persistantes et retirables dans **Pare-feu & autorisations** ; aucune règle n'est créée automatiquement par le scan du QR code.
- Le diagnostic local vérifie HTTPS et l'empreinte du service sur le PC. Il ne prouve pas que le téléphone le rejoint. Les étapes distinguent l'ouverture réelle de la page d'une autorisation de transfert. Une connexion échouée ne prouve pas à elle seule un problème de pare-feu.
- Si Windows ne retrouve plus l'adresse de la session après un changement de réseau, Atlas retire le lien et le QR code. Fermez la session et ouvrez-en une nouvelle sur l'interface connectée.
- Le cache voisin affiche des adresses déjà observées par Windows, y compris des entrées anciennes. Il ne prouve ni la présence actuelle de tous les appareils, ni leur identité ou leurs droits.
- Une session temporaire ferme son écoute après quinze minutes ; un accès récurrent se ferme sur **Fermer la session** ou à l’arrêt du processus Atlas. Les jetons de session sont révoqués. Les copies PEM temporaires du certificat sont retirées dès leur chargement ; l’identité récurrente reste uniquement dans le stockage DPAPI chiffré.
- Deux flux de fichiers au maximum et un nombre borné de connexions sont acceptés simultanément. Le quota et l’espace libre sont contrôlés avant et pendant l’admission des fichiers. Les messages sont limités à 32 000 caractères, avec les cinquante derniers textes conservés en mémoire pendant cette session ; les fichiers reçus restent sur disque.

Les noms reçus ne peuvent pas contenir de chemin, de flux alternatif Windows ni de nom réservé. Les fichiers incomplets restent temporaires puis sont supprimés en cas d’échec. Un fichier terminé est publié sans écraser un fichier existant ; un suffixe est ajouté en cas de conflit. Aucun fichier reçu n’est ouvert ou exécuté automatiquement. Le SHA-256 calculé est affiché dans le suivi local.
