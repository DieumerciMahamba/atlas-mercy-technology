# Sécurité

Atlas ne remplace pas un antivirus et ne garantit pas la réparation d’une panne matérielle. Les opérations sensibles utilisent une liste d’actions autorisées, un aperçu, une confirmation explicite et, quand nécessaire, l’autorisation administrateur Windows.

Signalez une vulnérabilité confidentiellement à **mercytechcorp@gmail.com**, objet **Atlas — sécurité**. N’envoyez pas de mots de passe, jetons, bases de données clients ou journaux non expurgés. Aucun délai de réponse contractuel n’est annoncé.

Les rapports publics peuvent être déposés après coordination, dans les [issues du projet](https://github.com/DieumerciMahamba/atlas-mercy-technology/issues). Une absence de détection antivirus ou un contrôle de disque réussi ne prouve pas l’absence de toute menace ou défaillance.

Les premières distributions ne disposent pas d’une signature Authenticode. Les empreintes SHA-256 de chaque version sont jointes à la Release. Une signature éditeur pourra être ajoutée lorsqu’un certificat sera disponible.

Le canal OTA introduit en 2.2 vérifie un manifeste RSA/SHA-256 signé et l’empreinte du binaire. Sa clé privée reste dans le secret GitHub Actions ATLAS_OTA_PRIVATE_KEY ; seule la clé publique est distribuée. La signature publique Authenticode reste en attente d’un certificat valide. Voir docs/OTA.md.

Depuis 3.0, le partage rapide utilise un service HTTPS distinct, ouvert seulement après autorisation pour quinze minutes sur une adresse IPv4 privée choisie. Son certificat est local et temporaire ; le client Atlas vérifie l’empreinte présente dans le lien du destinataire. Le téléphone peut demander une confirmation de certificat. Les fichiers incomplets ne sont pas publiés, aucun fichier reçu n’est ouvert automatiquement et aucun mot de passe SMB n’est stocké. Voir [le protocole et ses conditions réseau](docs/QUICK_SHARE.md).

Les transferts et modifications du stockage utilisent des confirmations séparées. Un déplacement vérifie sa copie avant de supprimer la source. Les assistants de partition ne modifient que les supports USB non système identifiés et revérifiés, sans effacement automatique de partitions pour une conversion MBR/GPT. Les commandes Windows sont fixes et validées sans exécution destructive dans les tests. Voir [les outils du technicien](docs/TECHNICIAN.md).

Le mode d’accès récurrent exige une activation explicite. La mémorisation d’un appareil exige une approbation sur le PC ; ses clés et l’identité TLS stable sont chiffrées par DPAPI pour le compte Windows courant. La révocation invalide les jetons associés. Ce mode reste soumis aux règles de réseau et n’installe aucun service Windows permanent. Les demandes d’impression mobile ne lancent pas d’impression à distance sans validation sur le PC.
