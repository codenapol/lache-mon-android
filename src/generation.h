// Lache mon Android ! - Génération du rapport complet et de son dossier de preuve
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Enchaîne : vérification de la saisie, collecte (lecture seule), dossier de preuve, rapports
// HTML et PDF, hashes.csv, puis horodatage (RFC 3161 si demandé, sinon heure système).
// Bloquant (plusieurs minutes) : à lancer dans un thread, jamais dans celui de l'interface.

#include "collecte.h"
#include "rapport_complet.h"

#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace generation
{
    struct Demande
    {
        std::string cible;                     // IP:port ou numéro de série
        collecte::Options options;
        rapport_complet::Saisie saisie;
        std::filesystem::path destination;     // dossier où créer le dossier de preuve
        bool horodater = false;                // envoyer l'empreinte de hashes.csv au serveur ci-dessous
        std::string url_horodatage;
        std::vector<std::string> actions_session;
        std::string version_programme;
    };

    struct Bilan
    {
        bool reussi = false;
        std::string erreur;
        std::filesystem::path dossier;
        std::string sha256_hashes;             // empreinte de hashes.csv
        std::string horodatage;                // résumé : jeton RFC 3161 ou heure système
        bool horodatage_certifie = false;      // jeton RFC 3161 dont la signature a été vérifiée
        std::vector<std::string> avertissements;
    };

    // Vérifications faites avant de toucher au téléphone (saisie, dossier, adresse du serveur)
    bool verifier(const Demande& d, std::string& erreur);

    Bilan generer(const Demande& d, const std::function<void(const std::string&)>& progres);
}
