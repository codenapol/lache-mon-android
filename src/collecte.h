// Lache mon Android ! - Collecte du rapport complet (lecture seule, entièrement journalisée)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// La collecte lance sa propre suite de commandes, toutes en lecture seule (liste fermée du
// journal), puis l'analyse des indicateurs, dont les commandes sont aussi enregistrées.
// Elle ne modifie jamais le téléphone. Elle ne doit porter que sur le téléphone de la personne
// qui demande l'examen, avec son consentement (vérifié avant, dans l'interface).

#include "acquisition.h"
#include "identification.h"
#include "securite.h"
#include "traces_android.h"

#include <functional>
#include <set>
#include <string>
#include <vector>

namespace collecte
{
    // Collectes qui exposent la vie privée : désactivées par défaut, une case chacune
    struct Options
    {
        bool usagestats   = false; // applis utilisées et quand
        bool localisation = false; // dumpsys location
        bool wifi         = false; // réseaux Wi-Fi connus
        bool comptes      = false; // comptes enregistrés
        bool bases        = false; // dumpsys dbinfo (bases de données des applis)
        bool logcat       = false; // journal système
        bool bugreport    = false; // rapport de bogue complet (zip, plusieurs minutes)

        bool aucune() const { return !(usagestats || localisation || wifi || comptes || bases || logcat || bugreport); }
    };

    struct Etape
    {
        std::string nom;        // nom court (module_results d'acquisition.json)
        std::string arguments;  // pour adb, après « -s <cible> »
        std::string fichier;    // nom de l'annexe (noms d'androidqf quand ils existent)
        std::string role;       // à quoi sert la commande (pour le rapport)
        bool binaire  = false;
        int  delai_s  = acquisition::DELAI_DEFAUT_S;
        bool sensible = false;
    };

    // Commandes fixes de la collecte (sans les sha256sum des APK, qui dépendent des paquets trouvés)
    std::vector<Etape> plan(const Options& options);

    // Libellés des collectes sensibles cochées ("" si aucune)
    std::vector<std::string> sensibles_cochees(const Options& options);

    struct Resultat
    {
        std::string erreur;                     // collecte impossible (cible invalide...)
        acquisition::Journal journal{""};
        Options options;
        std::string debut_utc, fin_utc;
        bool interrompue = false;               // téléphone perdu en cours de route
        bool present_a_la_fin = false;          // « adb get-state » final : device

        identification::Identite identite;
        identification::EcartHorloge horloge;
        bool decalage_lu = false;
        int  decalage_min = 0;                  // fuseau du téléphone au moment de l'examen
        std::string imei;                       // "" si non lisible
        identification::VersionAdb adb;
        std::string sha256_adb, sha256_programme;
        std::string cle_poste;                  // clé publique adb de ce PC (~/.android/adbkey.pub)

        traces::ListePaquets liste_paquets;
        std::set<std::string> installes, tiers, desactives, systeme;
        std::vector<std::pair<std::string, std::string>> sha256_apk; // (empreinte, chemin) des applis tierces
        traces::Batterie batterie;
        traces::Reglages reglages;
        traces::AppOps appops;
        traces::Adb etat_adb;
        traces::Paquets paquets;
        traces::Accessibilite accessibilite;
        traces::Utilisateurs utilisateurs;
        traces::Montages montages;
        std::vector<std::string> lignes_mount;  // sortie de « mount » (mounts.json d'androidqf)
        std::vector<std::string> binaires_root; // chemins trouvés par « which -a » (root_binaries.json)
        std::string selinux;

        bool recherche_faite = false;           // securite::analyser a été lancé (pas si la collecte a été coupée avant)
        RapportSecurite securite;

        // Résultat de chaque étape, pour acquisition.json : nom, statut, début, fin
        struct Module { std::string nom, statut, debut, fin; };
        std::vector<Module> modules;
    };

    // Bloquant (plusieurs minutes) : à lancer dans un thread. `progres` reçoit un texte court.
    Resultat collecter(const std::string& cible, const Options& options,
                       const std::function<void(const std::string&)>& progres);

    // Heure locale du téléphone (« AAAA-MM-JJ HH:MM:SS ») à partir d'une heure UTC ISO 8601
    // et du décalage en minutes ; "" si l'heure est illisible.
    // `ecart_s` (téléphone - PC, en secondes) recale une heure prise sur le PC sur l'horloge du
    // téléphone, celle de ses propres dates (appops, installations...).
    std::string heure_locale(const std::string& utc_iso, int decalage_min, double ecart_s = 0);
}
