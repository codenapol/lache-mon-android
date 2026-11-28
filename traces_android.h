// Lache mon Android ! - Lecture des traces laissées par Android (dumpsys, pm, /proc/mounts)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Fonctions pures, testées avec des sorties réelles. Les formats de dumpsys changent selon la
// version d'Android et le constructeur : une ligne inconnue est ignorée et comptée, jamais
// devinée. Si le format n'est pas reconnu du tout, `format_reconnu` reste à false.
// Les dates sont rendues telles qu'Android les écrit, en heure locale du téléphone,
// au format « AAAA-MM-JJ HH:MM:SS[.mmm] ».

#include <string>
#include <vector>

namespace traces
{
    struct Lecture
    {
        bool   format_reconnu = false;
        size_t lignes_ignorees = 0;   // lignes de la partie analysée qui n'ont pas pu être lues
    };

    // ---------- dumpsys batterystats --daily : changements de paquets jour par jour ----------
    struct ChangementPaquet
    {
        std::string debut, fin;   // période (fin vide : période en cours)
        std::string paquet;
        std::string action;       // « Update » ou « Uninstall » (tel qu'écrit par Android)
        long long   version = -1; // -1 si absente
        bool        retrait = false; // Uninstall, ou version 0 (paquet retiré)
    };
    struct Batterie
    {
        Lecture lecture;
        std::vector<ChangementPaquet> changements; // doublons d'une même période regroupés
    };
    Batterie lire_batterie(const std::string& sortie);

    // ---------- dumpsys settings : valeur et dernière appli qui a modifié chaque réglage ----------
    struct Reglage
    {
        std::string espace;   // global, secure, system
        std::string nom, valeur;
        std::string paquet;   // appli à l'origine de la dernière modification
    };
    struct Reglages
    {
        Lecture lecture;
        std::vector<Reglage> suivis;      // réglages utiles à la preuve (liste REGLAGES_SUIVIS)
        size_t total = 0;                 // nombre de réglages lus
        bool historique_present = false;  // historique horodaté (versions de débogage seulement)
    };
    Reglages lire_reglages(const std::string& sortie);
    bool reglage_suivi(const std::string& nom);

    // ---------- dumpsys appops : derniers accès aux opérations sensibles ----------
    struct AccesAppOp
    {
        std::string paquet;
        long long   uid = -1;
        std::string op, mode;          // CAMERA, allow
        std::string dernier_acces, dernier_refus; // vides si aucun
        size_t acces = 0, refus = 0;   // lignes « Access » / « Reject » lues
    };
    struct AppOps
    {
        Lecture lecture;
        std::vector<AccesAppOp> acces; // opérations suivies (OPS_SUIVIES) et tout ce qu'a fait com.android.shell
    };
    AppOps lire_appops(const std::string& sortie);
    bool op_suivie(const std::string& op);

    // ---------- dumpsys adb : ordinateurs autorisés ----------
    struct CleAdb
    {
        std::string commentaire;   // « utilisateur@machine » écrit par adb dans la clé
        std::string cle;           // clé publique (base64), pour comparer avec celle du PC
    };
    struct Adb
    {
        Lecture lecture;
        bool connecte = false;                 // connected_to_adb=true
        std::vector<CleAdb> cles;
        bool dernieres_connexions = false;     // keystore avec lastConnection (format binaire ABX, non décodé)
    };
    Adb lire_adb(const std::string& sortie);

    // ---------- dumpsys package : installation de chaque paquet ----------
    struct InfosPaquet
    {
        std::string nom, version;
        std::string installe_par, initie_par;    // installerPackageName, initiatingPackageName
        std::string premiere_installation;       // firstInstallTime (utilisateur 0)
        std::string derniere_maj;                // lastUpdateTime
        std::string chemin;                      // codePath
    };
    struct Paquets
    {
        Lecture lecture;
        std::vector<InfosPaquet> paquets;
    };
    Paquets lire_paquets(const std::string& sortie);

    // ---------- dumpsys accessibility : services actifs ----------
    struct Accessibilite
    {
        Lecture lecture;
        std::vector<std::string> actifs, lies;   // « paquet/classe »
        std::string non_lu;                      // contenu non vide mais illisible (extrait)
    };
    Accessibilite lire_accessibilite(const std::string& sortie);

    // ---------- pm list users : utilisateurs et profils (le nom n'est pas gardé) ----------
    struct Utilisateur
    {
        long long   id = -1;
        std::string drapeaux;    // hexadécimal, tel qu'écrit
        bool        actif = false;
    };
    struct Utilisateurs
    {
        Lecture lecture;
        std::vector<Utilisateur> liste;
    };
    Utilisateurs lire_utilisateurs(const std::string& sortie);

    // ---------- /proc/mounts : partitions système montées en écriture ----------
    struct Montages
    {
        Lecture lecture;
        std::vector<std::string> lignes;            // toutes les lignes (mounts.json d'androidqf)
        std::vector<std::string> systeme_en_ecriture; // /, /system, /vendor... montés « rw »
    };
    Montages lire_montages(const std::string& sortie);

    // ---------- pm list packages -f -i -U : chemin, installeur et uid de chaque paquet ----------
    struct PaquetListe
    {
        std::string nom, chemin, installeur; // installeur "null" tel qu'écrit par Android
        long long   uid = -1;
    };
    struct ListePaquets
    {
        Lecture lecture;
        std::vector<PaquetListe> paquets;
    };
    ListePaquets lire_liste_paquets(const std::string& sortie);

    // « pm list packages [-3|-d...] » : noms seuls (lignes « package:nom »)
    std::vector<std::string> lire_noms_paquets(const std::string& sortie);

    // « sha256sum » : paires (empreinte en minuscules, chemin)
    std::vector<std::pair<std::string, std::string>> lire_sha256sum(const std::string& sortie);

    // « which -a ... » : chemins trouvés (lignes commençant par « / »)
    std::vector<std::string> lire_which(const std::string& sortie);

    // Lignes non vides d'une sortie (mount : mounts.json d'androidqf)
    std::vector<std::string> lignes_non_vides(const std::string& sortie);

    // « 2026-11-27-07-26-55 » → « 2026-11-27 07:26:55 » ("" si le format est autre)
    std::string date_batterie(const std::string& brut);
}
