# Composants tiers

Le code propre au projet Atlas est sous licence MIT, copyright 2026 Mercy Technology. Les noms et logos des solutions présentées restent ceux de leurs titulaires.

La version Windows portable utilise des composants tiers qui conservent leurs licences :

- Python 3.12, Python Software Foundation License : https://docs.python.org/3/license.html
- Tcl/Tk, utilisé pour le sélecteur de dossiers natif : https://www.tcl-lang.org/software/tcltk/license.html
- Bootloader PyInstaller 6.22.3, GPL avec exception permettant la distribution de l’application : https://pyinstaller.org/en/stable/license.html
- cryptography 51.0.1, Apache 2.0 / BSD, pour le certificat HTTPS temporaire ; ses composants Rust et OpenSSL conservent leurs licences : https://github.com/pyca/cryptography/blob/main/LICENSE
- qrcode 8.2, BSD, pour les matrices QR : https://github.com/lincolnloop/python-qrcode
- cffi, pycparser et colorama, dépendances embarquées sous leurs licences respectives MIT/BSD. Les textes fournis par ces paquets sont conservés dans le dossier `licenses` de la distribution.

Les outils Windows (DISM, SFC, CHKDSK, optimiseur et Microsoft Defender) sont appelés depuis l’installation Windows de l’utilisateur. Ils ne sont pas redistribués avec Atlas. Leurs droits et conditions restent ceux de Microsoft.

Les descriptions commerciales résumées dans l’interface renvoient vers https://www.edurdc.com/ et https://jpbusiness.online/store.php. Leurs services, tarifs, marques et conditions ne sont pas couverts par la licence MIT d’Atlas.
