# APPi — ROM & GSI App Analyser, Debloater & Extractor

APPi est une application Android 100 % hors-ligne destinée aux développeurs et moddeurs de Custom ROMs / GSIs.

## Fonctionnalités principales

- **Sélection multi-partitions & détection intelligente** : Parcourt des partitions déballées (`system`, `vendor`, `product`, `system_ext`, `odm`, `apex`, GSI complet) et `/data/local` via un gestionnaire de répertoires intégré en **ignorant strictement tous les liens symboliques (`symlink`)**.
- **App Analyser** : Détecte toutes les dépendances d'une application (`.so` via ELF `DT_NEEDED` et symboles JNI, `.jar` framework, permissions `privapp-permissions`, contextes SELinux, lignes `init.*.rc` et `build.prop`, overlays RRO).
- **App Debloater sécurisé** : Effectue un audit de dépendances inverses anti-bootloop et isole les fichiers dans une **quarantaine réversible** (`/sdcard/APPPORT/Quarantine`) avec restauration en un clic.
- **App Extractor** : Exporte l'application, ses dépendances brutes, un quasi-code source déballé (AXML décodé, classes DEX, en-têtes ELF) et un guide complet des **points d'ancrage ROM** (`ROM_GRAFTING_GUIDE.md` & `graft_anchors.json`) dans `/sdcard/APPPORT/ExtractAPP`.
- **Paramètres** : Test/demande Root (`su`) avec ouverture directe de **Magisk** ou **KernelSU** en cas d'échec, et gestion de l'accès complet au stockage.

## Compilation via GitHub Actions

Le workflow `.github/workflows/android-ci.yml` compile automatiquement l'APK Debug et exécute les tests unitaires à chaque `push` ou `pull_request` sur `main`/`master`.
