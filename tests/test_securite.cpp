// Lache mon Android ! - Tests de l'analyse de sécurité (securite.cpp) avec un faux adb
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test
//
// Un faux « adb » (script shell) est placé en tête du PATH : il répond comme un téléphone, et
// chaque vérification peut être mise en échec (code ≠ 0 sans message « error: » d'adb, comme
// « cmd: Failure calling service package »). Une vérification en échec ne doit jamais passer
// pour « rien trouvé » : elle doit apparaître dans non_verifies.

#include "../src/securite.h"
#include "../src/outils.h"
#include "outils_test.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
using test::egal;
namespace ctl = securite::controle;

namespace
{
    fs::path dossier;            // dossier temporaire du test
    const std::string CIBLE = "adb -s 192.168.1.45:34411 ";
    const std::string APK = "/data/app/com.appli.tierce-1/base.apk";

    void ecrire(const fs::path& chemin, const std::string& contenu)
    {
        fs::create_directories(chemin.parent_path());
        std::ofstream(chemin, std::ios::binary) << contenu;
    }

    // Faux adb : « adb -s CIBLE <commande> ». Les vérifications listées dans $DOSSIER/echecs échouent.
    void installer_faux_adb()
    {
        const std::string script = R"SH(#!/bin/sh
shift 2
commande="$*"
echec() { grep -qx "$1" ")SH" + (dossier / "echecs").string() + R"SH(" 2>/dev/null; }
panne() { echo "cmd: Failure calling service package: Broken pipe (32)"; exit 20; }
case "$commande" in
  "shell pm list packages -3 -f")
      echec pm && panne
      echo "package:)SH" + APK + R"SH(=com.appli.tierce" ;;
  "shell sha256sum )SH" + APK + R"SH(")
      echec sha256 && { echo "sha256sum: )SH" + APK + R"SH(: Permission denied"; exit 1; }
      echo "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  )SH" + APK + R"SH(" ;;
  "shell ps -A -o NAME")
      echec ps && { echo "bad -o NAME"; exit 1; }
      printf 'NAME\ninit\nsystem_server\n' ;;
  "shell pm list packages -3 -i")
      echec installeurs && panne
      echo "package:com.appli.tierce  installer=com.android.vending" ;;
  "shell settings get secure enabled_accessibility_services")
      echec settings && panne
      echo "com.appli.tierce/com.appli.tierce.Service" ;;
  "shell settings get secure enabled_notification_listeners")
      echec settings && panne
      echo "null" ;;
  "shell dumpsys device_policy")
      echec dumpsys && { echo "Can't find service: device_policy"; exit 1; }
      echo "Current Device Policy Manager state:" ;;
  "shell settings get global package_verifier_user_consent")
      echec settings && panne
      if echec pp_refuse; then echo "-1"; else echo "1"; fi ;;
  "shell settings get global "*)
      echec settings && panne
      echo "1" ;;
  "shell which su magisk")
      echec which && { echo "/system/bin/sh: which: inaccessible or not found"; exit 127; }
      exit 1 ;;
  "shell find "*)
      echec fichiers && panne
      printf '/sdcard/Download/photo.jpg\n/sdcard/Download/espion.db\n' ;;
  "shell getprop ro.boot.verifiedbootstate")
      echec getprop && panne
      echo "green" ;;
  *)
      echo "commande inattendue : $commande"; exit 99 ;;
esac
)SH";
        ecrire(dossier / "bin" / "adb", script);
        chmod((dossier / "bin" / "adb").c_str(), 0700);
    }

    // Base minimale : un paquet, une empreinte d'APK, un processus et un nom de fichier (pas de certificat :
    // le faux adb ne sait pas servir un vrai APK)
    void installer_base()
    {
        ecrire(dossier / "data" / "lache_mon_android" / "indicateurs" / "test.stix2", R"({"type":"bundle","objects":[
            {"type":"malware","id":"malware--1","name":"EspionTest"},
            {"type":"indicator","id":"indicator--1","pattern":"[app:id = 'com.espion.connu']"},
            {"type":"indicator","id":"indicator--2","pattern":"[file:hashes.'SHA-256' = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff']"},
            {"type":"indicator","id":"indicator--3","pattern":"[process:name = 'espiond']"},
            {"type":"indicator","id":"indicator--4","pattern":"[file:name = 'espion.db']"}]})");
    }

    // Analyse avec les vérifications `echecs` en panne
    RapportSecurite analyser(std::initializer_list<const char*> echecs,
                             const std::set<std::string>& installes = {"android", "com.appli.tierce"})
    {
        std::string liste;
        for (const char* e : echecs)
            liste += std::string(e) + "\n";
        ecrire(dossier / "echecs", liste);
        securite::vider_cache();
        return securite::analyser(CIBLE, installes);
    }

    bool seulement(const RapportSecurite& r, std::initializer_list<std::string> attendus)
    {
        if (r.non_verifies.size() != attendus.size())
            return false;
        for (const std::string& a : attendus)
            if (!r.non_verifie(a))
                return false;
        return true;
    }

    void tests()
    {
        // Téléphone qui répond normalement
        const RapportSecurite normal = analyser({});
        verifier(normal.indicateurs_verifies >= 3, "base de test chargée");
        verifier(normal.non_verifies.empty(), "cas normal : tout est vérifié");
        verifier(normal.traces.size() == 1 && normal.traces[0].element == "/sdcard/Download/espion.db",
                 "cas normal : fichier suspect trouvé par find");
        egal(normal.alertes.size(), (size_t)0, "cas normal : aucune alerte");
        egal(normal.empreintes_apk.size(), (size_t)1, "cas normal : empreinte de l'APK calculée");
        verifier(normal.a_surveiller.size() == 1 && normal.a_surveiller[0].accessibilite &&
                 !normal.a_surveiller[0].hors_magasin, "cas normal : appli d'accessibilité installée par le Play Store");

        // « which » ne trouve ni su ni Magisk (code 1) : c'est un résultat, pas un échec
        verifier(!normal.non_verifie(ctl::ROOT), "which code 1 : root vérifié (non détecté)");

        // Liste des applis tierces illisible
        const RapportSecurite pm = analyser({"pm"});
        verifier(pm.non_verifie(ctl::APPLIS_TIERCES), "pm -3 -f en échec : applis tierces non vérifiées");

        // Réglages illisibles : aucun « Play Protect activé » ni « aucune appli d'accessibilité » inventé
        const RapportSecurite settings = analyser({"settings"});
        verifier(seulement(settings, {ctl::ACCESSIBILITE, ctl::NOTIFICATIONS, ctl::PLAY_PROTECT,
                                      ctl::APPLIS_INCONNUES, ctl::VERIF_ADB}), "settings en échec : 5 vérifications non faites");
        egal(settings.alertes.size(), (size_t)0, "settings en échec : pas de fausse alerte non plus");

        // Play Protect coupé dans le Play Store : seul package_verifier_user_consent le dit (-1)
        const RapportSecurite pp = analyser({"pp_refuse"});
        verifier(pp.non_verifies.empty() && pp.alertes.size() == 1 && pp.alertes[0] == "Google Play Protect est désactivé.",
                 "user_consent = -1 : Play Protect désactivé");

        // Installeurs illisibles : on n'affirme pas « installée hors magasin »
        const RapportSecurite installeurs = analyser({"installeurs"});
        verifier(seulement(installeurs, {ctl::INSTALLEURS}), "pm -3 -i en échec : origine non vérifiée");
        verifier(installeurs.a_surveiller.size() == 1 && !installeurs.a_surveiller[0].hors_magasin,
                 "pm -3 -i en échec : pas de « hors magasin » inventé");

        verifier(seulement(analyser({"sha256"}), {ctl::EMPREINTES}), "sha256sum en échec : empreintes non vérifiées");
        verifier(seulement(analyser({"ps"}), {ctl::PROCESSUS}), "ps en échec : processus non vérifiés");
        verifier(seulement(analyser({"dumpsys"}), {ctl::ADMINISTRATEURS}), "dumpsys en échec : administrateurs non vérifiés");
        verifier(seulement(analyser({"which"}), {ctl::ROOT}), "which introuvable (127) : root non vérifié");
        verifier(seulement(analyser({"getprop"}), {ctl::BOOTLOADER}), "getprop en échec : bootloader non vérifié");
        const RapportSecurite fichiers = analyser({"fichiers"});
        verifier(seulement(fichiers, {ctl::FICHIERS}) && fichiers.traces.empty(),
                 "find en échec : fichiers non vérifiés (et non « rien trouvé »)");

        // Liste des applis installées vide (pm list packages en échec côté analyse)
        verifier(seulement(analyser({}, {}), {ctl::PAQUETS}), "sans le paquet android : liste des applis non lue");

        // Détection par nom toujours faite quand la liste est lue
        const RapportSecurite espion = analyser({}, {"android", "com.espion.connu"});
        verifier(espion.detections.size() == 1 && espion.detections[0].menace == "EspionTest", "espion détecté par son nom");

        // Le rapport décrit la base qui a servi à l'analyse, même si elle est mise à jour ensuite
        verifier(normal.fichiers_indicateurs.size() == 1 && normal.fichiers_indicateurs[0].nom == "test.stix2" &&
                 normal.fichiers_indicateurs[0].sha256.size() == 64, "base utilisée décrite dans le rapport");
        ecrire(dossier / "data" / "lache_mon_android" / "indicateurs" / "zz_ajout.stix2", R"({"type":"bundle","objects":[]})");
        securite::charger_indicateurs();
        egal(normal.fichiers_indicateurs.size(), (size_t)1, "mise à jour après l'analyse : rapport inchangé");
        egal(analyser({}).fichiers_indicateurs.size(), (size_t)2, "analyse suivante : nouvelle base");
        verifier(!analyser({}).non_verifie(ctl::INDICATEURS), "base saine : indicateurs vérifiés");

        // Fichier d'indicateurs corrompu (tronqué) : signalé, l'analyse n'est plus complète
        const fs::path corrompu = dossier / "data" / "lache_mon_android" / "indicateurs" / "zz_corrompu.stix2";
        ecrire(corrompu, R"({"type":"bundle","objects":[{"type":"indicator","pattern":"[app:id = 'x)");
        securite::charger_indicateurs();
        const RapportSecurite abime = analyser({});
        verifier(seulement(abime, {ctl::INDICATEURS}), "fichier corrompu : base d'indicateurs non vérifiée");
        verifier(abime.fichiers_indicateurs.size() == 3 && !abime.fichiers_indicateurs[2].lisible &&
                 abime.fichiers_indicateurs[0].lisible, "fichier corrompu marqué illisible, les autres lisibles");
        ecrire(corrompu, R"({"type":"bundle"})");
        securite::charger_indicateurs();
        verifier(seulement(analyser({}), {ctl::INDICATEURS}), "fichier sans « objects » : illisible aussi");
        fs::remove(corrompu);
        securite::charger_indicateurs();
    }
}

int main()
{
    char modele[] = "/tmp/test_lma_securite_XXXXXX";
    const char* temp = mkdtemp(modele);
    verifier(temp != nullptr, "dossier temporaire");
    if (!temp)
        return test::bilan();
    dossier = temp;
    installer_faux_adb();
    installer_base();
    setenv("XDG_DATA_HOME", (dossier / "data").c_str(), 1);
    const char* path = std::getenv("PATH");
    setenv("PATH", ((dossier / "bin").string() + ":" + (path ? path : "")).c_str(), 1);
    securite::charger_indicateurs();

    tests();

    std::error_code ec;
    fs::remove_all(dossier, ec);
    return test::bilan();
}
