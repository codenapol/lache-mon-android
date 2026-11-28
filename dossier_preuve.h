// Lache mon Android ! - Dossier de preuve du rapport complet (format proche d'androidqf)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Un dossier neuf (0700) contient les sorties brutes (noms d'androidqf quand ils existent,
// pour « mvt-android check-androidqf <dossier> »), acquisition.json, packages.json,
// mounts.json, command.log, les rapports, puis hashes.csv (« chemin,sha256 » sans en-tête,
// comme androidqf). Chaque fichier est créé en 0600, sans jamais en écraser un (O_EXCL).
// Pas de chiffrement (décision du projet).

#include "collecte.h"

#include <filesystem>
#include <string>
#include <vector>

namespace dossier_preuve
{
    struct Fichier
    {
        std::string nom;          // chemin relatif au dossier (« getprop.txt », « commandes/41.txt »)
        std::string sha256;
        size_t      taille = 0;
        std::string description;
    };

    class Dossier
    {
    public:
        // Crée `parent/nom` (le dossier ne doit pas exister) et son sous-dossier « commandes »
        bool creer(const std::filesystem::path& parent, const std::string& nom, std::string& erreur);

        // Écrit un fichier (nom validé par nom_valide), le note dans la liste des empreintes
        bool ajouter(const std::string& nom, const std::string& contenu, const std::string& description,
                     std::string& erreur);

        // Écrit hashes.csv (toutes les entrées ajoutées, dans l'ordre). Plus d'ajout après.
        bool fermer(std::string& erreur);

        const std::filesystem::path& chemin() const { return chemin_; }
        const std::vector<Fichier>&  fichiers() const { return fichiers_; }
        const std::string&           sha256_hashes() const { return sha256_hashes_; }

    private:
        std::filesystem::path chemin_;
        std::vector<Fichier>  fichiers_;
        std::string           sha256_hashes_;
        bool                  ferme_ = false;
    };

    // ---------- Fonctions pures (testées) ----------

    // Nom relatif sûr : lettres, chiffres, « . _ - », au plus un niveau « commandes/ »,
    // ni « .. » ni chemin absolu
    bool nom_valide(const std::string& nom);

    // Nom du dossier : « LMA_<référence>_<AAAAMMJJTHHMMSSZ> » (référence nettoyée)
    std::string nom_dossier(const std::string& reference, const std::string& debut_utc);

    // Référence de dossier saisie : lettres, chiffres, « - _ . / », 1 à 40 caractères
    bool reference_valide(const std::string& reference);

    std::string echapper_json(const std::string& s);
    std::string hashes_csv(const std::vector<Fichier>& fichiers);
    // Liste de chaînes JSON (mounts.json, root_binaries.json d'androidqf)
    std::string liste_json(const std::vector<std::string>& lignes);
    // packages.json lisible par MVT (aqf_packages : name, installer, system, disabled, files[].sha256)
    std::string packages_json(const collecte::Resultat& r);
    // acquisition.json : champs d'androidqf (started, completed, device_clock, module_results...)
    // et le journal complet des commandes (« commands »)
    std::string acquisition_json(const collecte::Resultat& r, const std::string& uuid, const std::string& version);
    // command.log : journal lisible, une commande par bloc
    std::string command_log(const collecte::Resultat& r);

    // Identifiant aléatoire (UUID version 4)
    std::string nouvel_uuid();

    // Nom de l'annexe d'une entrée du journal (« commandes/<n>.txt » si la collecte n'en a pas donné)
    std::string fichier_entree(const acquisition::EntreeJournal& e);
}
