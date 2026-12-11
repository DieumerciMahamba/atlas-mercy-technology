# Réseau, assistance et mémoire — Atlas 4

## Trouver un serveur local

**Découverte réseau** lit les interfaces IPv4 privées connectées et propose une plage locale. Confirmez que vous êtes autorisé à explorer ce réseau, puis lancez la découverte. Atlas effectue des sondes limitées sur ICMP et les ports TCP 445, 3389, 631, 9100, 443 et 80. Les résultats sont des indices de services, pas une identification certaine ni un audit de vulnérabilités. Aucun identifiant n'est essayé. Un pare-feu peut masquer une machine présente.

Chaque passage accepte au plus 1024 adresses dans un sous-réseau privé connecté, avec douze traitements simultanés. Cette limite maîtrise la charge réseau ; elle ne limite pas les analyses de fichiers. Choisissez plusieurs plages locales si nécessaire. Un favori mémorise le nom et l'adresse du poste, sans mot de passe. Depuis un résultat, ouvrez ses partages SMB ou préparez une connexion RDP.

## Assistance autorisée

Atlas prépare une connexion avec **le client Bureau à distance Windows** vers une adresse IPv4 privée de LAN/VPN. L'aperçu et la confirmation **CONNECTER** sont requis. Le fichier de connexion exige l'authentification du serveur et CredSSP ; les identifiants sont demandés par Windows. Les lecteurs, imprimantes et autres ressources locales ne sont pas redirigés automatiquement. Le presse-papiers est facultatif et désactivé par défaut. Vérifiez l'identité et le certificat du poste distant avant de vous connecter.

Le poste cible doit autoriser votre compte et prendre en charge l'hébergement RDP. Windows Home ne fournit pas l'hébergement RDP natif. Dans **Pare-feu & autorisations**, Atlas centralise le diagnostic local, l'activation/désactivation RDP, l'exigence NLA, l'ajout/retrait d'un compte Windows existant au groupe RDP et les règles entrantes ciblées. Chaque modification a son aperçu, son mot de confirmation et son UAC. Les politiques d'entreprise sont respectées ; aucun compte ni mot de passe n'est créé. Les droits des administrateurs et stratégies peuvent exister indépendamment du groupe RDP affiché. Utilisez un VPN pour un réseau distant, sans exposer RDP directement sur Internet.

Une autorisation pare-feu Atlas vise un service fixe (SMB TCP 445, RDP TCP 3389 ou le port HTTPS Atlas effectivement ouvert), une adresse d'interface, une plage privée de 1024 adresses maximum et un profil privé/domaine. Le programme Atlas ou le service RDP est restreint dans la règle correspondante. Le profil public n'est pas reclassé, le pare-feu reste actif et les règles de blocage ne sont pas contournées. Un port RDP personnalisé exige une configuration administrateur spécifique. SMB n'accorde pas de droits NTFS et cette règle n'ouvre pas les ports RPC dynamiques du spouleur d'impression. Les règles créées sont persistantes et peuvent être retirées individuellement dans le panneau, y compris avant une désinstallation ; les règles extérieures à Atlas ne sont pas modifiées. Le retrait d'une règle Atlas ne garantit pas que d'autres règles ne donnent pas déjà accès. Après toute modification, testez depuis le poste autorisé : le routeur, le VPN, le Wi-Fi et un antivirus tiers peuvent encore filtrer la communication.

Exception ciblée depuis 4.1 : l'écran Partage rapide peut demander une règle pour le programme Atlas seul sur le profil public d'un point d'accès mobile, pour son port HTTPS exact ou UDP 37947. La plage privée et l'interface restent limitées ; le profil lui-même n'est pas changé. Cette exception ne permet pas d'ouvrir RDP ou SMB sur le profil public.

Référence : [Microsoft — règles de pare-feu ciblées](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule).

**Assistance rapide** ouvre l'outil Microsoft pour une assistance consentie, selon sa disponibilité, ses comptes et les étapes de validation affichées sur les deux postes. L'assistance Windows classique reste également accessible. Atlas ne fournit pas de relais Internet propriétaire, d'agent caché ou d'enregistrement des écrans. Les échanges de fichiers Atlas passent par les fonctions de transfert/partage explicitement autorisées, séparément de la session distante.

Références : [Microsoft — Assistance rapide](https://learn.microsoft.com/en-us/windows/client-management/client-tools/quick-assist), [accès Bureau à distance](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access).

## Comprendre la RAM

**Mémoire vive** montre les compteurs Windows, un historique local de session et les applications classées par mémoire résidente. Plusieurs processus partagent des pages ; leur somme n'est pas la RAM totale utilisée. Le moniteur léger en arrière-plan prélève un échantillon toutes les quinze secondes. Une pression d'au moins 90 % sur trois mesures produit une indication locale, avec un délai entre indications ; il n'arrête aucun programme.

Les actions ciblées revérifient le PID, la date de création et le propriétaire du processus. Les composants système, de sécurité et Atlas sont protégés. **Fermer proprement** demande à l'application du compte courant de fermer sa fenêtre, après confirmation **FERMER** ; enregistrez votre travail. Il n'y a pas d'arrêt forcé.

**Allègement ponctuel**, après **ALLEGER**, demande à Windows `EmptyWorkingSet` sur le processus autorisé. Sa mémoire peut remonter et le prochain accès être plus lent. Cela ne corrige pas une fuite mémoire et ne garantit pas un gain de vitesse. Aucun gain arbitraire n'est affiché.

Seuls Windows Search, Cartes téléchargées et Expériences des utilisateurs connectés sont proposés comme services facultatifs. Leurs effets sont expliqués. L'arrêt/démarrage exige un aperçu, un mot de confirmation et l'UAC ; les dépendances actives empêchent l'arrêt. Le mode de démarrage n'est pas changé. Respectez les politiques de l'entreprise.

Référence : [Microsoft — EmptyWorkingSet](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-emptyworkingset).

## Microsoft Defender

Atlas peut demander une mise à jour des signatures, une analyse rapide, complète ou d'un dossier personnel local. Les actions sont confirmées et exécutées par le helper Windows limité. Defender applique ses propres règles de quarantaine et de suppression. Atlas ne désactive pas la protection, n'efface pas les quarantaines et ne restaure pas les menaces. L'historique affiché comprend des événements passés ; un résultat vide ne prouve pas l'absence de menace.
