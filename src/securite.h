// Lache mon Android ! - Détection de logiciels espions
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Détection de logiciels espions :
//  - comparaison avec les indicateurs de compromission (IOC) utilisés par MVT
//    (Amnesty International, Echap stalkerware-indicators, Citizen Lab, Google...) :
//    noms de paquets, empreintes SHA-256 des APK, certificats de signature des APK,
//    processus en cours, propriétés système, fichiers présents ;
//  - applis tierces disposant d'accès permettant d'espionner
//    (accessibilité, administrateur de l'appareil, lecture des notifications) ;
//  - réglages de sécurité affaiblis (Play Protect, root, bootloader).

#include "langue.h"

#include <set>
#include <string>
#include <vector>

// Une appli installée correspond à un indicateur de compromission connu
struct Detection
{
    std::string paquet;
    std::string menace; // nom du logiciel espion (ex. "TheTruthSpy")
    std::string source; // collection d'indicateurs (ex. "Stalkerware Indicators of Compromise")
    std::string preuve; // ce qui a correspondu (nom du paquet, empreinte de l'APK, certificat)
    std::string valeur; // valeur exacte relevée sur le téléphone (nom, SHA-256 de l'APK, empreinte du certificat)
};

// Trace d'un logiciel espion qui n'est pas une appli (processus, fichier, propriété système)
struct Trace
{
    std::string element; // nom du processus, chemin du fichier, nom de la propriété
    std::string menace;
    std::string source;
    std::string preuve;  // "processus en cours", "fichier présent", "propriété système"
};

// Appli tierce disposant d'accès sensibles : pas forcément malveillante, mais à vérifier
struct AppSensible
{
    std::string paquet;
    bool accessibilite   = false; // peut lire l'écran et agir à la place de l'utilisateur
    bool administrateur  = false; // administrateur de l'appareil (difficile à désinstaller)
    bool notifications   = false; // lit toutes les notifications (messages, codes...)
    bool hors_magasin    = false; // installée depuis un fichier APK ou par ADB
};

// Empreinte SHA-256 d'un APK d'appli tierce, calculée sur le téléphone (sha256sum)
struct EmpreinteApk
{
    std::string paquet;
    std::string chemin;
    std::string sha256;
};

// Fichier de la base d'indicateurs chargé au moment de l'analyse
struct FichierIndicateurs
{
    std::string nom;        // nom du fichier (.stix2)
    std::string collection; // nom lisible de la collection
    std::string sha256;     // empreinte du fichier sur le disque
    size_t      indicateurs = 0;
    bool        lisible = true; // false : fichier corrompu (JSON illisible ou sans « objects »), ignoré
};

struct RapportSecurite
{
    std::vector<Detection>   detections;
    std::vector<Trace>       traces;
    std::vector<AppSensible> a_surveiller;
    std::vector<std::string> alertes;        // réglages affaiblis, root, bootloader...
    // Base d'indicateurs qui a servi à l'analyse (une mise à jour ultérieure ne la change pas)
    size_t indicateurs_verifies = 0;                     // nombre d'indicateurs
    std::vector<FichierIndicateurs> fichiers_indicateurs; // fichiers chargés, avec leur SHA-256
    std::string date_indicateurs;                        // dernière mise à jour ("" si inconnue)
    std::vector<EmpreinteApk> empreintes_apk; // APK des applis tierces (si la base a des empreintes)

    // Vérifications qui n'ont pas pu être faites (commande en échec sur le téléphone, sortie
    // illisible) : libellés de securite::controle. Leur résultat n'est ni « bon » ni « mauvais ».
    std::vector<std::string> non_verifies;

    bool non_verifie(const std::string& controle) const
    {
        for (const std::string& c : non_verifies)
            if (c == controle)
                return true;
        return false;
    }
};

namespace securite
{
    // Libellés des vérifications (affichés tels quels dans les rapports). Les cinq derniers sont
    // aussi les noms des points de la section « Réglages de sécurité » du rapport basique.
    namespace controle
    {
        inline const std::string PAQUETS          = a_traduire("liste des applis installées");
        inline const std::string APPLIS_TIERCES   = a_traduire("liste des applis installées par l'utilisateur");
        inline const std::string EMPREINTES       = a_traduire("empreintes SHA-256 des APK");
        inline const std::string CERTIFICATS      = a_traduire("certificats de signature des APK");
        inline const std::string PROCESSUS        = a_traduire("processus en cours");
        inline const std::string PROPRIETES       = a_traduire("propriétés système");
        inline const std::string INSTALLEURS      = a_traduire("origine des applis (magasin ou fichier APK)");
        inline const std::string ACCESSIBILITE    = a_traduire("services d'accessibilité");
        inline const std::string NOTIFICATIONS    = a_traduire("accès aux notifications");
        inline const std::string ADMINISTRATEURS  = a_traduire("administrateurs de l'appareil");
        inline const std::string FICHIERS         = a_traduire("fichiers suspects (stockage partagé, /data/local/tmp)");
        inline const std::string PLAY_PROTECT     = a_traduire("Google Play Protect");
        inline const std::string APPLIS_INCONNUES = a_traduire("Analyse des applis inconnues");
        inline const std::string VERIF_ADB        = a_traduire("Vérification des installations par ADB");
        inline const std::string ROOT             = a_traduire("Accès root");
        inline const std::string BOOTLOADER       = a_traduire("Bootloader");
        inline const std::string INDICATEURS      = a_traduire("base d'indicateurs (fichier illisible)");
    }

    // (Re)charge la base d'indicateurs depuis le disque. Appelé au démarrage et après une mise à jour.
    // Lit notre dossier et, s'il existe, celui de MVT (~/.local/share/mvt/indicators).
    void charger_indicateurs();

    // Télécharge les indicateurs listés par le projet MVT (bloquant : à lancer dans un thread).
    // Renvoie true si au moins une collection a été téléchargée ; `message` décrit le résultat.
    bool mettre_a_jour(std::string& message);

    // Nombre d'indicateurs utilisables actuellement chargés
    size_t nombre_indicateurs();

    // Date de la dernière mise à jour (vide si jamais téléchargée)
    std::string date_mise_a_jour();

    // Le nom de paquet est-il celui d'un logiciel espion connu ? (pour un paquet désinstallé)
    bool menace_connue(const std::string& paquet, Detection& detection);

    // L'empreinte SHA-256 (minuscules) est-elle celle d'un APK de logiciel espion connu ?
    bool empreinte_connue(const std::string& sha256, Detection& detection);

    // Oublie les empreintes déjà calculées : la prochaine analyse relance toutes les commandes
    // (le rapport complet doit pouvoir montrer chaque commande dans son journal)
    void vider_cache();

    // Analyse l'appareil. `adb` = "adb -s IP:PORT ", `installes` = paquets installés.
    RapportSecurite analyser(const std::string& adb, const std::set<std::string>& installes);
}
