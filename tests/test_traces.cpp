// Lache mon Android ! - Tests de la lecture des traces d'Android (traces_android.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test
// Les sorties viennent d'un Ulefone Armor 22 (Android 14), raccourcies et anonymisées.

#include "../src/traces_android.h"
#include "outils_test.h"

namespace
{
    void tests_batterie()
    {
        const std::string sortie =
            "Daily stats:\n"
            "  Current start time: 2026-11-28-03-54-56\n"
            "  Next min deadline: 2026-11-29-01-00-00\n"
            "  Current daily discharge step durations:\n"
            "    #0: +9m28s928ms to 78 (screen-on, power-save-off, device-idle-off)\n"
            "    Package changes:\n"
            "      Update com.freevpnplanet vers=1260\n"
            "      Update com.freevpnplanet vers=0\n"
            "  Daily from 2026-11-25-06-52-10 to 2026-11-26-03-52-50:\n"
            "    Discharge step durations:\n"
            "      #0: +9m32s699ms to 29 (screen-on, power-save-off, device-idle-off)\n"
            "    Package changes:\n"
            "      Update video.downloader.videodownloader vers=179\n"
            "      Update video.downloader.videodownloader vers=179\n"
            "      Update video.downloader.videodownloader vers=0\n"
            "      Uninstall com.exemple.espion\n"
            "      Update com.ancien vc=0\n"
            "      Charabia sans sens\n"
            "  Daily from 2026-11-24-04-45-07 to 2026-11-25-06-52-10:\n";
        const traces::Batterie b = traces::lire_batterie(sortie);
        verifier(b.lecture.format_reconnu, "batterie : format reconnu");
        egal(b.lecture.lignes_ignorees, (size_t)1, "batterie : une ligne inconnue comptée, pas devinée");
        egal(b.changements.size(), (size_t)6, "batterie : doublons d'une période regroupés");
        egal(b.changements[0].debut, "2026-11-28 03:54:56", "période en cours : début");
        verifier(b.changements[0].fin.empty(), "période en cours : pas de fin");
        verifier(!b.changements[0].retrait && b.changements[1].retrait, "vers=0 : retrait");
        egal(b.changements[2].debut, "2026-11-25 06:52:10", "période : début");
        egal(b.changements[2].fin, "2026-11-26 03:52:50", "période : fin");
        egal(b.changements[2].version, 179LL, "version lue");
        verifier(b.changements[4].retrait && b.changements[4].action == "Uninstall", "Uninstall : retrait");
        verifier(b.changements[5].retrait, "ancien format vc=0 : retrait");
        verifier(!traces::lire_batterie("rien à voir\n").lecture.format_reconnu, "batterie : autre sortie non reconnue");
        egal(traces::date_batterie("2026-11-27-07-26-55"), "2026-11-27 07:26:55", "date de batterystats");
        egal(traces::date_batterie("2026-11-27"), "", "date de batterystats incomplète");
    }

    void tests_reglages()
    {
        const std::string sortie =
            "CONFIG SETTINGS (user 0)\n"
            "_id:397 name:connectivity/ipclient pkg:com.google.android.gms value:0\n"
            "\n"
            "GLOBAL SETTINGS (user 0)\n"
            "version: 220\n"
            "_id:258632 name:adb_wifi_enabled pkg:android value:1 default:1 defaultSystemSet:true\n"
            "_id:258228 name:mobile_data1 pkg:com.android.phone value:0 default:0 defaultSystemSet:true\n"
            "_id:44 name:package_verifier_enable pkg:com.exemple.espion value:0\n"
            "\n"
            "SECURE SETTINGS (user 0)\n"
            "version: 220\n"
            "_id:52602 name:enabled_accessibility_services pkg:android value:{null}\n"
            "_id:9 ligne cassée\n"
            "_id:10 name:enabled_notification_listeners pkg:android value:com.a/com.a.Svc:com.b/com.b.Svc default:x\n";
        const traces::Reglages r = traces::lire_reglages(sortie);
        verifier(r.lecture.format_reconnu, "réglages : format reconnu");
        egal(r.total, (size_t)5, "réglages lus (CONFIG ignoré)");
        egal(r.lecture.lignes_ignorees, (size_t)1, "réglages : ligne cassée comptée");
        egal(r.suivis.size(), (size_t)4, "réglages suivis");
        egal(r.suivis[1].nom, "package_verifier_enable", "Play Protect");
        egal(r.suivis[1].valeur, "0", "Play Protect : valeur");
        egal(r.suivis[1].paquet, "com.exemple.espion", "Play Protect : appli qui l'a modifié");
        egal(r.suivis[1].espace, "global", "espace global");
        egal(r.suivis[3].valeur, "com.a/com.a.Svc:com.b/com.b.Svc", "valeur sans « default: »");
        egal(r.suivis[3].espace, "secure", "espace secure");
        verifier(!r.historique_present, "pas d'historique");
    }

    void tests_appops()
    {
        const std::string sortie =
            "Current AppOps Service state:\n"
            "  Settings:\n"
            "    top_state_settle_time=+5s0ms\n"
            "  Uid 1000:\n"
            "    state=pers\n"
            "    Package com.pri.sidebar:\n"
            "      REQUEST_DELETE_PACKAGES (allow): \n"
            "        null=[\n"
            "          Access: [pers-s] 2026-11-22 09:55:57.867 (-6d2h2m33s321ms)\n"
            "        ]\n"
            "      MANAGE_EXTERNAL_STORAGE (default): \n"
            "        null=[\n"
            "          Reject: [pers-s]2026-11-01 05:12:38.745 (-27d6h45m52s443ms)\n"
            "        ]\n"
            "  Uid 10256:\n"
            "    Package com.exemple.espion:\n"
            "      RECORD_AUDIO (allow): \n"
            "        null=[\n"
            "          Access: [bg-s] 2026-11-20 11:00:00.000 (-8d)\n"
            "          Access: [top-s] 2026-11-27 18:02:00.123 (-1d) duration=+2s\n"
            "          Reject: [fg-s]2026-11-02 21:15:00.000 (-26d)\n"
            "          Access: [top-s] date-illisible\n"
            "        ]\n"
            "  Uid 2000:\n"
            "    Package com.android.shell:\n"
            "      GET_USAGE_STATS (allow): \n"
            "        null=[\n"
            "          Access: [top-s] 2026-11-28 10:00:00.000 (-1h)\n"
            "        ]\n";
        const traces::AppOps a = traces::lire_appops(sortie);
        verifier(a.lecture.format_reconnu, "appops : format reconnu");
        egal(a.acces.size(), (size_t)3, "opérations suivies et com.android.shell");
        egal(a.acces[0].op, "REQUEST_DELETE_PACKAGES", "opération suivie");
        egal(a.acces[0].uid, 1000LL, "uid");
        egal(a.acces[1].paquet, "com.exemple.espion", "paquet");
        egal(a.acces[1].mode, "allow", "mode");
        egal(a.acces[1].dernier_acces, "2026-11-27 18:02:00.123", "dernier accès = le plus récent");
        egal(a.acces[1].dernier_refus, "2026-11-02 21:15:00.000", "refus sans espace après le crochet");
        egal(a.acces[1].acces, (size_t)2, "accès comptés");
        egal(a.lecture.lignes_ignorees, (size_t)1, "date illisible comptée");
        egal(a.acces[2].paquet, "com.android.shell", "actions de com.android.shell gardées");
    }

    void tests_adb()
    {
        const std::string cle = "QAAAAJxM" + std::string(120, 'A') + "=";
        const traces::Adb a = traces::lire_adb(
            "ADB MANAGER STATE (dumpsys adb):\n{\n  debugging_manager={\n    connected_to_adb=true\n"
            "    user_keys=" + cle + " utilisateur@poste\n    \n"
            "    keystore=ABX \x02\x01 keyStore lastConnection \x05\x06\n  }\n}\n");
        verifier(a.lecture.format_reconnu && a.connecte, "adb : connecté");
        egal(a.cles.size(), (size_t)1, "une clé");
        egal(a.cles[0].commentaire, "utilisateur@poste", "nom dans la clé");
        egal(a.cles[0].cle, cle, "clé gardée pour comparaison");
        verifier(a.dernieres_connexions, "dates de connexion (binaire) signalées");
    }

    void tests_paquets()
    {
        const std::string sortie =
            "Database versions:\n  Internal:\n"
            "Packages:\n"
            "  Package [com.cbouvat.android.saracroche] (c925d30):\n"
            "    appId=10256\n"
            "    codePath=/data/app/~~xxx==/com.cbouvat.android.saracroche-yyy==\n"
            "    versionName=5.6.0\n"
            "    timeStamp=2026-11-17 16:20:22\n"
            "    lastUpdateTime=2026-11-17 16:20:22\n"
            "    installerPackageName=com.android.vending\n"
            "    initiatingPackageName=com.android.vending\n"
            "    User 0: ceDataInode=1122696 installed=true hidden=false\n"
            "      firstInstallTime=2026-10-14 17:15:27\n"
            "    User 10: installed=true\n"
            "      firstInstallTime=2026-01-01 00:00:00\n"
            "  Package [com.exemple.espion] (abc):\n"
            "    versionName=1.0\n"
            "    installerPackageName=null\n"
            "    User 0: installed=true\n"
            "      firstInstallTime=2026-11-02 21:16:00\n"
            "  Package [nom;invalide] (x):\n"
            "\n"
            "Hidden system packages:\n"
            "  Package [com.android.cache] (z):\n";
        const traces::Paquets p = traces::lire_paquets(sortie);
        verifier(p.lecture.format_reconnu, "paquets : format reconnu");
        egal(p.paquets.size(), (size_t)2, "paquets lus, section suivante ignorée");
        egal(p.lecture.lignes_ignorees, (size_t)1, "nom invalide compté");
        egal(p.paquets[0].version, "5.6.0", "version");
        egal(p.paquets[0].premiere_installation, "2026-10-14 17:15:27", "firstInstallTime de l'utilisateur 0");
        egal(p.paquets[0].derniere_maj, "2026-11-17 16:20:22", "lastUpdateTime");
        egal(p.paquets[0].installe_par, "com.android.vending", "installeur");
        verifier(p.paquets[1].installe_par.empty(), "installeur null : vide");
    }

    void tests_accessibilite_utilisateurs_montages()
    {
        traces::Accessibilite a = traces::lire_accessibilite(
            "ACCESSIBILITY MANAGER (dumpsys accessibility)\n"
            "User state[\n     attributes:{id=0, touchExplorationEnabled=false}\n"
            "     Bound services:{}\n     Enabled services:{}\n");
        verifier(a.lecture.format_reconnu && a.actifs.empty() && a.non_lu.empty(), "accessibilité vide (sortie réelle)");
        a = traces::lire_accessibilite("     Enabled services:{ComponentInfo{com.exemple.espion/com.exemple.espion.Svc}}\n");
        egal(a.actifs.size(), (size_t)1, "service actif");
        egal(a.actifs[0], "com.exemple.espion/com.exemple.espion.Svc", "composant");
        a = traces::lire_accessibilite("     Enabled services:{{com.a/.Svc, com.b/com.b.S}}\n");
        egal(a.actifs.size(), (size_t)2, "composants écrits tels quels");
        a = traces::lire_accessibilite("     Enabled services:{format inconnu}\n");
        egal(a.non_lu, "format inconnu", "contenu illisible signalé");

        const traces::Utilisateurs u = traces::lire_utilisateurs(
            "Users:\n\tUserInfo{0:Prénom:4c13} running\n\tUserInfo{10:Travail:1030}\n\tUserInfo{x}\n");
        egal(u.liste.size(), (size_t)2, "utilisateurs");
        egal(u.liste[0].drapeaux, "4c13", "drapeaux");
        verifier(u.liste[0].actif && !u.liste[1].actif, "actif");
        egal(u.liste[1].id, 10LL, "profil 10");
        egal(u.lecture.lignes_ignorees, (size_t)1, "ligne illisible comptée");

        const traces::Montages m = traces::lire_montages(
            "/dev/block/dm-6 / ext4 ro,seclabel,relatime 0 0\n"
            "/dev/block/dm-8 /vendor ext4 rw,seclabel 0 0\n"
            "tmpfs /dev tmpfs rw,seclabel 0 0\nincomplet\n");
        egal(m.lignes.size(), (size_t)3, "montages");
        egal(m.systeme_en_ecriture.size(), (size_t)1, "système en écriture");
        egal(m.systeme_en_ecriture[0], "/vendor", "/vendor en rw");
    }

    void tests_listes()
    {
        const traces::ListePaquets l = traces::lire_liste_paquets(
            "package:/data/app/~~ByEX==/com.google.android.apps.tachyon-UzvZ==/base.apk=com.google.android.apps.tachyon  installer=com.android.vending uid:10161\n"
            "package:/system/priv-app/ONS/ONS.apk=com.android.ons  installer=null uid:1001\n"
            "bizarre\n");
        egal(l.paquets.size(), (size_t)2, "liste de paquets");
        egal(l.paquets[0].chemin, "/data/app/~~ByEX==/com.google.android.apps.tachyon-UzvZ==/base.apk", "chemin avec « = »");
        egal(l.paquets[0].nom, "com.google.android.apps.tachyon", "nom après le dernier « = »");
        egal(l.paquets[0].installeur, "com.android.vending", "installeur");
        egal(l.paquets[1].uid, 1001LL, "uid");
        egal(l.lecture.lignes_ignorees, (size_t)1, "ligne inconnue comptée");

        const auto noms = traces::lire_noms_paquets("package:org.fdroid.fdroid\npackage:a;b\n");
        egal(noms.size(), (size_t)1, "noms valides seulement");

        const auto sha = traces::lire_sha256sum(
            "C9F2F1170C7BF3413521AC2CC813608490696285394E80E61E7608428F384E94  /data/app/x/base.apk\n"
            "sha256sum: /data/app/y/base.apk: No such file or directory\n");
        egal(sha.size(), (size_t)1, "empreintes lues");
        egal(sha[0].first, "c9f2f1170c7bf3413521ac2cc813608490696285394e80e61e7608428f384e94", "empreinte en minuscules");
        egal(sha[0].second, "/data/app/x/base.apk", "chemin");

        const auto w = traces::lire_which("/system/bin/su\nwhich: not found\n");
        egal(w.size(), (size_t)1, "which : chemins seuls");
        egal(traces::lignes_non_vides("a\n\n  \nb\n").size(), (size_t)2, "lignes non vides");
    }
}

int main()
{
    tests_batterie();
    tests_reglages();
    tests_appops();
    tests_adb();
    tests_paquets();
    tests_accessibilite_utilisateurs_montages();
    tests_listes();
    return bilan();
}
