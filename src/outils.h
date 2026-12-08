// Lache mon Android ! - Fonctions partagées (shell, fichiers, téléchargement)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Petites fonctions partagées entre les modules

#include <chrono>
#include <filesystem>
#include <functional>
#include <string>

// Exécute une commande shell et renvoie sa sortie (stdout + stderr)
std::string executer(const std::string& commande);

// Comme executer, mais garde les octets tels quels (fichiers binaires) et ignore stderr
std::string executer_binaire(const std::string& commande);

// Résultat détaillé d'une commande. Un marqueur de fin (avec le code de retour) est ajouté
// à chaque commande : s'il n'arrive pas, la commande n'est pas allée jusqu'au bout.
struct ResultatCommande
{
    std::string sortie;          // sortie de la commande, sans le marqueur
    bool marqueur_recu = false;  // le shell a atteint la fin de la commande
    int  code_retour   = -1;     // code de retour (valable si marqueur_recu)
    bool coupure_adb   = false;  // adb signale que l'appareil a disparu (offline, introuvable...)
    bool delai_depasse = false;  // commande adb arrêtée par le délai maximal (sortie peut-être tronquée)

    // Allée jusqu'au bout : le shell du PC a affiché le marqueur, adb n'a pas perdu l'appareil
    // et le délai maximal n'a pas été atteint.
    // Ne dit rien de la commande lancée sur le téléphone, qui a pu échouer (voir reussie).
    bool complete() const { return marqueur_recu && !coupure_adb && !delai_depasse; }

    // Allée jusqu'au bout ET réussie (code de retour 0). Un code ≠ 0 peut être normal pour certaines
    // commandes (« which » qui ne trouve rien, « ls » d'un chemin absent) : à chaque appelant de choisir.
    bool reussie() const { return complete() && code_retour == 0; }
};

// Délai maximal d'une commande adb lancée par executer(), executer_resultat() et executer_binaire() :
// un téléphone ou un Wi-Fi qui ne répond plus ne bloque pas le programme indéfiniment.
constexpr int DELAI_ADB_S = 120;

// « timeout -k 5 <delai_s> <commande> < /dev/null » si la commande commence par « adb »,
// sinon la commande inchangée (« timeout 30 adb pair … », « curl … » ont déjà leur délai).
// stdin fermé : adb ne lit pas ce qui est tapé dans le terminal d'où le programme est lancé.
std::string borner_adb(const std::string& commande, int delai_s);

// Change le délai maximal (DELAI_ADB_S par défaut) ; utilisé par les tests.
void definir_delai_adb(int secondes);

// Versions détaillées de executer et executer_binaire (utilisées par elles)
ResultatCommande executer_avec_marqueur(const std::string& commande);
ResultatCommande executer_binaire_avec_marqueur(const std::string& commande);

// Comme executer (observée et comptée de la même façon), mais renvoie aussi le code de retour :
// pour les vérifications qui doivent distinguer « rien trouvé » de « commande en échec »
ResultatCommande executer_resultat(const std::string& commande);

// Suivi des commandes incomplètes du thread courant (une analyse tourne dans un seul thread) :
// remise à zéro au début de l'analyse, lecture à la fin.
void   suivi_commandes_remettre_a_zero();
size_t suivi_commandes_incompletes();

// Observateur des commandes lancées par executer() et executer_binaire() dans le thread courant
// (pour le journal du rapport complet). Un observateur vide arrête l'observation.
using ObservateurCommandes = std::function<void(const std::string& commande, const ResultatCommande& r, bool binaire,
                                                std::chrono::system_clock::time_point debut,
                                                std::chrono::system_clock::time_point fin)>;
void observer_commandes(ObservateurCommandes observateur);

// Mode débogage (option --debug) : chaque commande lancée par executer(), executer_resultat() et
// executer_binaire() est tracée en clair sur std::clog : commande, code de retour, durée, taille
// et sortie complète (sauf pour executer_binaire, dont seule la taille est donnée).
// Rien n'est masqué : adresse IP, numéro de série et données du téléphone apparaissent tels quels.
void activer_debug(bool actif);
bool debug_actif();

// Retire les espaces / retours à la ligne au début et à la fin
std::string nettoyer(const std::string& s);

std::string minuscules(std::string s);

// Un nom de paquet Android ne contient que lettres, chiffres, '.' et '_' (protège les commandes shell)
bool paquet_valide(const std::string& paquet);

// Entoure de guillemets simples pour le shell (gère les ' dans le texte)
std::string entre_quotes(const std::string& s);

// Dossier des données utilisateur ($XDG_DATA_HOME ou ~/.local/share)
std::filesystem::path dossier_donnees();

// Dossier de configuration de l'utilisateur ($XDG_CONFIG_HOME ou ~/.config)
std::filesystem::path dossier_configuration();

// Dossier de nos données (~/.local/share/lache_mon_android)
std::filesystem::path dossier_programme();

// Contenu complet d'un fichier ("" s'il n'existe pas)
std::string lire_fichier(const std::filesystem::path& chemin);

// Crée `chemin` et y écrit `contenu`, lisible par son seul propriétaire (0600 dès la création).
// Échoue si le fichier existe déjà (jamais d'écrasement, O_EXCL) ou si c'est un lien.
bool ecrire_fichier_exclusif(const std::filesystem::path& chemin, const std::string& contenu, std::string& erreur);

// Crée le dossier `chemin` (0700). Échoue s'il existe déjà. Le dossier parent doit exister.
bool creer_dossier_exclusif(const std::filesystem::path& chemin, std::string& erreur);

// Télécharge `url` dans `destination` avec curl (fichier temporaire puis renommage)
bool telecharger(const std::string& url, const std::filesystem::path& destination);
