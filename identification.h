// Lache mon Android ! - Identification du téléphone et des outils (rapport complet)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Lecture des sorties de getprop, date, service call iphonesubinfo et adb version.
// Fonctions pures : elles ne lancent rien et sont testées avec des sorties réelles.

#include <map>
#include <string>

namespace identification
{
    struct Identite
    {
        std::string fabricant, marque, modele, appareil, nom_produit;
        std::string numero_serie;          // ro.serialno (ou ro.boot.serialno)
        std::string android, sdk;          // 14, 34
        std::string correctif;             // ro.build.version.security_patch (AAAA-MM-JJ)
        std::string build_id, build_fingerprint, build_affichage, build_type, build_tags;
        std::string fuseau;                // persist.sys.timezone (ex. Europe/Paris)
        std::string demarrage_verifie;     // ro.boot.verifiedbootstate (green, orange...)
    };

    // Écart entre l'horloge du téléphone et celle du PC, mesuré comme androidqf :
    // heure du PC avant et après « date +%s », heure du téléphone à la seconde près.
    struct EcartHorloge
    {
        bool   mesure = false;
        long long avant_ms = 0, apres_ms = 0; // heure du PC avant et après la commande
        long long telephone_s = 0;   // heure du téléphone (secondes depuis 1970, UTC)
        double ecart_s = 0;          // téléphone - PC (positif : le téléphone avance)
        double incertitude_s = 0;    // demi-aller-retour + demi-seconde (résolution de date +%s)
    };

    // « [cle]: [valeur] » ; une valeur peut tenir sur plusieurs lignes. Lignes illisibles ignorées
    // et comptées dans `ignorees` (si non nul).
    std::map<std::string, std::string> lire_getprop(const std::string& sortie, size_t* ignorees = nullptr);

    Identite identite(const std::map<std::string, std::string>& proprietes);

    // `sortie` : sortie de « date +%s ». `avant_ms` / `apres_ms` : heure du PC (ms depuis 1970).
    EcartHorloge ecart_horloge(const std::string& sortie, long long avant_ms, long long apres_ms);

    // IMEI dans la sortie de « service call iphonesubinfo 1 s16 com.android.shell » (Parcel :
    // statut, longueur, puis caractères UTF-16). "" si absent, refusé, ou si ce n'est pas un
    // numéro valide (14 à 16 chiffres, clé de Luhn juste pour 15 chiffres).
    std::string lire_imei(const std::string& sortie);

    bool luhn_valide(const std::string& chiffres);

    // « adb version » : version du protocole et du paquet, chemin de l'exécutable
    struct VersionAdb
    {
        std::string version;   // « 1.0.41 »
        std::string paquet;    // « 34.0.5-debian »
        std::string chemin;    // « /usr/lib/android-sdk/platform-tools/adb »
    };
    VersionAdb lire_version_adb(const std::string& sortie);

    // Fuseau « +0100 » / « -0530 » en minutes ; false si illisible
    bool lire_decalage(const std::string& sortie, int& minutes);
}
