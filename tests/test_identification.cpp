// Lache mon Android ! - Tests de l'identification du téléphone (identification.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test
// Sorties réelles d'un Ulefone Armor 22 (Android 14) ; IMEI et numéro de série remplacés
// par des valeurs d'exemple.

#include "../src/identification.h"
#include "outils_test.h"

namespace
{
    void tests_getprop()
    {
        const std::string sortie =
            "[persist.sys.boot.reason.history]: [cold,powerkey,1795760812\n"
            "reboot,longkey,1795702377\n"
            "cold,powerkey,1795585927]\n"
            "[persist.sys.timezone]: [Europe/Paris]\n"
            "[ro.boot.serialno]: [SERIE0000000001]\n"
            "[ro.build.fingerprint]: [Ulefone/Armor_22_EEA/Armor_22:14/UP1A.231005.007/1736425512:user/release-keys]\n"
            "[ro.build.id]: [UP1A.231005.007]\n"
            "[ro.build.version.release]: [14]\n"
            "[ro.build.version.sdk]: [34]\n"
            "[ro.build.version.security_patch]: [2024-12-05]\n"
            "[ro.product.manufacturer]: [Ulefone]\n"
            "[ro.product.model]: [Armor 22]\n"
            "[ro.vide]: []\n"
            "ligne sans crochets\n";
        size_t ignorees = 99;
        const auto p = identification::lire_getprop(sortie, &ignorees);
        egal(ignorees, (size_t)1, "getprop : une ligne illisible");
        egal(p.size(), (size_t)11, "getprop : propriétés lues");
        egal(p.at("persist.sys.boot.reason.history"), "cold,powerkey,1795760812\nreboot,longkey,1795702377\ncold,powerkey,1795585927",
             "valeur sur plusieurs lignes");
        egal(p.at("ro.vide"), "", "valeur vide");

        const identification::Identite i = identification::identite(p);
        egal(i.fabricant, "Ulefone", "fabricant");
        egal(i.modele, "Armor 22", "modèle");
        egal(i.numero_serie, "SERIE0000000001", "numéro de série (ro.boot.serialno en repli)");
        egal(i.correctif, "2024-12-05", "correctif de sécurité");
        egal(i.android, "14", "Android");
        egal(i.fuseau, "Europe/Paris", "fuseau");
        verifier(i.build_fingerprint.find("release-keys") != std::string::npos, "empreinte du build");

        identification::lire_getprop("[a]: [non fermée\n", &ignorees);
        egal(ignorees, (size_t)1, "valeur jamais fermée : comptée");
    }

    void tests_horloge()
    {
        // Sortie réelle de « date +%s » ; PC : 1795863513,800 avant, 1795863513,900 après
        identification::EcartHorloge e = identification::ecart_horloge("1795863514\n", 1795863513800LL, 1795863513900LL);
        verifier(e.mesure, "horloge mesurée");
        egal(e.telephone_s, 1795863514LL, "heure du téléphone");
        verifier(e.ecart_s > 0.64 && e.ecart_s < 0.66, "écart = (s + 0,5) - milieu = 0,65 s");
        verifier(e.incertitude_s > 0.549 && e.incertitude_s < 0.551, "incertitude = 0,05 + 0,5");
        verifier(!identification::ecart_horloge("date: bad\n", 0, 1).mesure, "sortie illisible");
        verifier(!identification::ecart_horloge("12", 10, 5).mesure, "heures du PC incohérentes");

        int m = 0;
        verifier(identification::lire_decalage("+0100\n", m) && m == 60, "fuseau +0100");
        verifier(identification::lire_decalage("-0530", m) && m == -330, "fuseau -0530");
        verifier(!identification::lire_decalage("CET", m), "fuseau illisible");
    }

    void tests_imei()
    {
        // Format réel de « service call iphonesubinfo 1 s16 com.android.shell » (Android 14),
        // avec l'IMEI d'exemple public 490154203237518
        const std::string sortie =
            "Result: Parcel(\t\n"
            "0x00000000: 00000000 0000000f 00390034 00310030 '........4.9.0.1.'\n"
            "0x00000010: 00340035 00300032 00320033 00370033 '5.4.2.0.3.2.3.7.'\n"
            "0x00000020: 00310035 00000038                   '5.1.8...        ')\n";
        egal(identification::lire_imei(sortie), "490154203237518", "IMEI lu");
        // Exception de sécurité (statut ≠ 0)
        egal(identification::lire_imei("Result: Parcel(\n0x00000000: ffffffb4 00000068 '....h...'\n"), "", "permission refusée");
        egal(identification::lire_imei("service: Service iphonesubinfo does not exist\n"), "", "service absent");
        // Clé de Luhn fausse : on n'invente pas un IMEI
        std::string faux = sortie;
        faux.replace(faux.find("00000038"), 8, "00000039");
        egal(identification::lire_imei(faux), "", "clé de Luhn fausse");
        verifier(identification::luhn_valide("490154203237518"), "Luhn juste");
        verifier(!identification::luhn_valide("490154203237519"), "Luhn faux");
    }

    void tests_version_adb()
    {
        const identification::VersionAdb v = identification::lire_version_adb(
            "Android Debug Bridge version 1.0.41\nVersion 34.0.5-debian\n"
            "Installed as /usr/lib/android-sdk/platform-tools/adb\nRunning on Linux 6.17.10+kali-amd64 (x86_64)\n");
        egal(v.version, "1.0.41", "version du protocole");
        egal(v.paquet, "34.0.5-debian", "version du paquet");
        egal(v.chemin, "/usr/lib/android-sdk/platform-tools/adb", "chemin");
    }
}

int main()
{
    tests_getprop();
    tests_horloge();
    tests_imei();
    tests_version_adb();
    return bilan();
}
