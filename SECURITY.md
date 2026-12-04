# Sécurité

Atlas ne remplace pas un antivirus et ne garantit pas la réparation d’une panne matérielle. Les opérations sensibles utilisent une liste d’actions autorisées, un aperçu, une confirmation explicite et, quand nécessaire, l’autorisation administrateur Windows.

Signalez une vulnérabilité confidentiellement à **mercytechcorp@gmail.com**, objet **Atlas — sécurité**. N’envoyez pas de mots de passe, jetons, bases de données clients ou journaux non expurgés. Aucun délai de réponse contractuel n’est annoncé.

Les rapports publics peuvent être déposés après coordination, dans les [issues du projet](https://github.com/DieumerciMahamba/atlas-mercy-technology/issues). Une absence de détection antivirus ou un contrôle de disque réussi ne prouve pas l’absence de toute menace ou défaillance.

Les premières distributions ne disposent pas d’une signature Authenticode. Les empreintes SHA-256 de chaque version sont jointes à la Release. Une signature éditeur pourra être ajoutée lorsqu’un certificat sera disponible.

Le canal OTA introduit en 2.2 vérifie un manifeste RSA/SHA-256 signé et l’empreinte du binaire. Sa clé privée reste dans le secret GitHub Actions ATLAS_OTA_PRIVATE_KEY ; seule la clé publique est distribuée. La signature publique Authenticode reste en attente d’un certificat valide. Voir docs/OTA.md.
