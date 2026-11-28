// Lache mon Android ! - Chronologie des événements relevés sur le téléphone
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Fusionne les dates lues dans dumpsys (installations, retraits, accès sensibles) et celles
// de l'examen, triées. Toutes les dates sont en heure locale du téléphone, telles qu'Android
// les écrit : aucune conversion n'est faite (le fuseau a pu changer, heure d'été comprise).

#include "traces_android.h"

#include <set>
#include <string>
#include <vector>

namespace chronologie
{
    enum class Importance { INFO, A_VERIFIER, NOTABLE };

    struct Evenement
    {
        std::string date;        // « AAAA-MM-JJ HH:MM:SS[.mmm] » (début de la période si date_fin)
        std::string date_fin;    // fin de la période, si l'événement n'est daté qu'à une période près
        std::string description;
        std::string source;      // d'où vient la date (« dumpsys package, firstInstallTime »)
        std::string paquet;
        Importance  importance = Importance::INFO;
    };

    struct Entrees
    {
        const traces::Paquets*  paquets  = nullptr;
        const traces::Batterie* batterie = nullptr;
        const traces::AppOps*   appops   = nullptr;
        std::set<std::string> tiers;      // applis tierces installées
        std::set<std::string> installes;  // tous les paquets installés (pour les retraits)
        std::set<std::string> suspects;   // détectées ou à surveiller : on garde aussi leurs mises à jour
        std::string debut_examen, fin_examen; // heure locale du téléphone ("" si inconnue)
    };

    // Liste triée par date (puis par description). Les événements sans date sont écartés.
    std::vector<Evenement> construire(const Entrees& e);

    // Installé par un programme qui n'est pas un magasin d'applis connu : fichier APK, adb...
    bool installation_hors_magasin(const std::string& installe_par);
}
