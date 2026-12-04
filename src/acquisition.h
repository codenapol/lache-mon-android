// Lache mon Android ! - Journal d'acquisition (commandes adb horodatées et empreintées)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Chaque commande de la collecte du rapport complet passe par un Journal : on garde la ligne
// lancée, l'heure UTC de début et de fin, le code de retour, la sortie brute et son SHA-256.
// Seules les commandes en lecture seule (liste fermée) sont lancées : la collecte ne doit
// jamais modifier le téléphone.

#include "outils.h" // ResultatCommande

#include <chrono>
#include <functional>
#include <string>
#include <vector>

namespace acquisition
{
    // Délai maximal d'une commande (au-delà, elle est arrêtée et notée « délai dépassé »)
    constexpr int DELAI_DEFAUT_S    = 300;
    constexpr int CODE_DELAI_DEPASSE = 124; // code de retour de timeout(1)

    struct EntreeJournal
    {
        size_t      numero = 0;          // 1, 2, 3... dans l'ordre d'exécution
        std::string ligne;               // commande lancée, cible masquée : "adb -s [appareil] shell getprop"
        std::string debut_utc, fin_utc;  // "2026-11-28T10:00:00.123Z" (vides si refusée)
        bool        binaire = false;     // sortie binaire (exec-out), stderr ignoré
        bool        externe = false;     // lancée par l'analyse des indicateurs (lecture seule, hors liste)
        bool        refusee = false;     // pas lancée : commande hors liste ou cible invalide
        bool        marqueur_recu = false;
        int         code_retour = -1;    // valable si marqueur_recu
        bool        coupure_adb = false;
        bool        delai_depasse = false;
        std::string sortie;              // octets bruts, stdout et stderr mêlés sauf en binaire
        std::string sha256;              // empreinte de `sortie` (vide si refusée)
        std::string fichier;             // nom de l'annexe qui contient la sortie (rempli à l'écriture)

        // Allée jusqu'au bout sans coupure d'adb ni délai dépassé. Le code de retour n'entre pas
        // en compte : un code ≠ 0 est une constatation (le rapport l'affiche), pas une collecte ratée.
        bool complete() const { return !refusee && marqueur_recu && !coupure_adb && !delai_depasse; }
    };

    // Lance une ligne de commande complète et renvoie son résultat
    using Executeur = std::function<ResultatCommande(const std::string&)>;

    // Un journal appartient au seul thread de collecte : il n'est pas protégé par un mutex.
    class Journal
    {
    public:
        // `cible` : « IP:port » ou numéro de série. Si elle est invalide, aucune commande n'est lancée.
        // Exécuteurs vides : executer_avec_marqueur et executer_binaire_avec_marqueur (remplacés
        // dans les tests).
        explicit Journal(const std::string& cible, Executeur texte = {}, Executeur binaire = {});

        bool valide() const { return valide_; }

        // Lance « timeout <délai> adb -s <cible> <arguments> < /dev/null » si la commande est en
        // lecture seule, et l'enregistre. La référence renvoyée reste valable jusqu'au prochain appel.
        // En binaire (seulement « exec-out ... »), une sortie d'adb ≠ 0 est une coupure.
        EntreeJournal& executer(const std::string& arguments, bool binaire = false,
                                int delai_s = DELAI_DEFAUT_S);

        // Enregistre une commande lancée ailleurs (analyse des indicateurs, via observer_commandes)
        EntreeJournal& enregistrer_externe(const std::string& commande, const ResultatCommande& r, bool binaire,
                                           std::chrono::system_clock::time_point debut,
                                           std::chrono::system_clock::time_point fin);

        const std::vector<EntreeJournal>& entrees() const { return entrees_; }
        std::vector<EntreeJournal>&       entrees()       { return entrees_; }

        // Commandes refusées, coupées, trop longues ou sans marqueur de fin
        size_t incompletes() const;

    private:
        std::string cible_;
        bool        valide_;
        Executeur   texte_, binaire_;
        std::vector<EntreeJournal> entrees_;
    };

    // ---------- Fonctions pures (testées sans téléphone) ----------

    // Cible utilisable telle quelle dans une commande : lettres, chiffres, « . - _ : »,
    // 1 à 128 caractères, pas de « - » en tête (adb le lirait comme une option)
    bool cible_valide(const std::string& cible);

    // La commande (arguments donnés à adb après « -s <cible> ») est-elle dans la liste fermée
    // des commandes qui ne modifient pas le téléphone ? `binaire` : seule la liste exec-out compte.
    bool lecture_seule(const std::string& arguments, bool binaire = false);

    // Ligne écrite dans le journal : cible remplacée par « [appareil] » partout (jamais d'IP),
    // caractères de contrôle remplacés par « ? »
    std::string ligne_journal(const std::string& arguments, const std::string& cible);

    // Heure UTC au format ISO 8601 avec millisecondes : « 2026-11-28T10:00:00.123Z »
    std::string heure_utc(std::chrono::system_clock::time_point t);
}
