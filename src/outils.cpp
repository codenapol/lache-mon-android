// Lache mon Android ! - Fonctions partagées (shell, fichiers, téléchargement)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "outils.h"
#include "langue.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <atomic>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>

namespace fs = std::filesystem;

// ---------- Marqueur de fin ----------
// Le shell affiche « \n<MARQUEUR><code de retour>\n » une fois la commande terminée.
namespace
{
    const std::string MARQUEUR_FIN = "@@LACHE_MON_ANDROID_FIN@@";
    // Codes de retour de timeout(1) quand le délai est atteint : 124 si la commande s'arrête au
    // SIGTERM, 128 + 9 = 137 si elle l'ignore et que « -k 5 » doit la tuer par SIGKILL.
    constexpr int CODE_DELAI_ADB      = 124;
    constexpr int CODE_DELAI_ADB_KILL = 137;

    thread_local size_t commandes_incompletes = 0;
    thread_local ObservateurCommandes observateur_courant;

    // Ajoute l'affichage du marqueur après la commande (sous-shell : un « exit » ne l'empêche pas).
    // `redirection` reste juste après la commande, comme avant, pour ne rien changer à son comportement.
    std::string avec_marqueur(const std::string& commande, const char* redirection)
    {
        return "( " + commande + " " + redirection + " ) ; printf '\\n" + MARQUEUR_FIN + "%d\\n' \"$?\"";
    }

    // Retire le marqueur de la fin de `brut` et remplit `r` (sortie, marqueur_recu, code_retour)
    void extraire_marqueur(std::string& brut, ResultatCommande& r)
    {
        const size_t pos = brut.rfind("\n" + MARQUEUR_FIN);
        if (pos != std::string::npos)
        {
            const std::string code = nettoyer(brut.substr(pos + 1 + MARQUEUR_FIN.size()));
            if (!code.empty() && code.find_first_not_of("0123456789") == std::string::npos)
            {
                r.marqueur_recu = true;
                r.code_retour   = std::atoi(code.c_str());
                brut.erase(pos);
            }
        }
        r.sortie = std::move(brut);
    }

    // Messages d'adb quand l'appareil n'est plus joignable (sur stderr, avec un code ≠ 0).
    // Seules les lignes écrites par adb lui-même comptent (« adb: ... » ou « error: ... ») :
    // un « sh: unzip: not found » venant du téléphone n'est pas une coupure.
    bool message_coupure_adb(const std::string& sortie)
    {
        std::istringstream lignes(sortie);
        std::string ligne;
        while (std::getline(lignes, ligne))
        {
            if (ligne.rfind("adb: ", 0) != 0 && ligne.rfind("error: ", 0) != 0)
                continue;
            for (const char* motif : {"device offline", "not found", "no devices/emulators found",
                                      "closed", "protocol fault", "unauthorized"})
                if (ligne.find(motif) != std::string::npos)
                    return true;
        }
        return false;
    }

    std::atomic<int> delai_adb_s{DELAI_ADB_S};

    // Lance `commande` bornée par le délai maximal (si c'est une commande adb) et note le dépassement
    ResultatCommande executer_borne(const std::string& commande, ResultatCommande (*executeur)(const std::string&))
    {
        const int delai_s = delai_adb_s;
        const std::string bornee = borner_adb(commande, delai_s);
        const auto debut = std::chrono::steady_clock::now();
        ResultatCommande r = executeur(bornee);
        // 137 est aussi le code d'un programme tué sur le téléphone (« adb shell » rend son code) :
        // seule la durée dit si c'est le délai qui a arrêté la commande.
        const bool delai_atteint = std::chrono::steady_clock::now() - debut >= std::chrono::seconds(delai_s);
        if (bornee != commande && r.marqueur_recu && delai_atteint &&
            (r.code_retour == CODE_DELAI_ADB || r.code_retour == CODE_DELAI_ADB_KILL))
        {
            r.delai_depasse = true;
            r.coupure_adb   = false; // arrêtée par le délai : ce n'est pas adb qui a signalé une coupure
        }
        return r;
    }

    std::atomic<bool> debug{false};
    std::mutex verrou_debug; // une trace = un bloc, jamais mêlé à celle d'un autre thread

    // Trace d'une commande en mode débogage (rien sinon)
    void tracer_debug(const std::string& commande, const ResultatCommande& r, bool binaire,
                      std::chrono::system_clock::time_point debut, std::chrono::system_clock::time_point fin)
    {
        if (!debug)
            return;
        const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(fin - debut).count();
        std::ostringstream trace;
        trace << "[DEBUG] commande" << (binaire ? " (binaire)" : "") << " : " << commande << "\n"
              << "[DEBUG]   -> ";
        if (r.marqueur_recu)
            trace << "code " << r.code_retour;
        else
            trace << "interrompue (marqueur absent)";
        if (r.coupure_adb)
            trace << ", appareil injoignable";
        if (r.delai_depasse)
            trace << ", délai dépassé";
        trace << " en " << ms << " ms (" << r.sortie.size() << " octets)";
        // Sortie complète, chaque ligne préfixée (sauf binaire : APK, images... illisibles au terminal)
        if (!binaire && !r.sortie.empty())
        {
            std::istringstream lignes(r.sortie);
            for (std::string ligne; std::getline(lignes, ligne); )
                trace << "\n[DEBUG]   | " << ligne;
        }
        std::lock_guard<std::mutex> garde(verrou_debug);
        std::clog << trace.str() << std::endl;
    }

    // Une commande incomplète est comptée pour l'analyse en cours et notée dans le journal
    void noter_si_incomplete(const std::string& commande, const ResultatCommande& r)
    {
        if (r.complete())
            return;
        ++commandes_incompletes;
        const char* raison = !r.marqueur_recu ? "marqueur absent"
                           : r.delai_depasse  ? "délai dépassé"
                                              : "appareil injoignable";
        std::clog << "[COMMANDE] incomplète (" << raison
                  << ") : " << commande << std::endl;
    }
}

ResultatCommande executer_avec_marqueur(const std::string& commande)
{
    ResultatCommande r;
    std::string brut;
    FILE* flux = popen(avec_marqueur(commande, "2>&1").c_str(), "r");
    if (flux)
    {
        // fread et non fgets : un octet nul ne doit pas couper la sortie (empreinte exacte)
        char tampon[65536];
        size_t lus;
        while ((lus = fread(tampon, 1, sizeof(tampon), flux)) > 0)
            brut.append(tampon, lus);
        pclose(flux);
    }
    extraire_marqueur(brut, r);
    r.coupure_adb = r.marqueur_recu && r.code_retour != 0 && message_coupure_adb(r.sortie);
    return r;
}

ResultatCommande executer_binaire_avec_marqueur(const std::string& commande)
{
    ResultatCommande r;
    std::string brut;
    FILE* flux = popen(avec_marqueur(commande, "2>/dev/null").c_str(), "r");
    if (flux)
    {
        char tampon[65536];
        size_t lus;
        while ((lus = fread(tampon, 1, sizeof(tampon), flux)) > 0)
            brut.append(tampon, lus);
        pclose(flux);
    }
    extraire_marqueur(brut, r);
    // stderr est ignoré ici : « adb exec-out » ne renvoie un code ≠ 0 que si adb lui-même échoue
    r.coupure_adb = r.marqueur_recu && r.code_retour != 0 && commande.find("exec-out") != std::string::npos;
    return r;
}

std::string borner_adb(const std::string& commande, int delai_s)
{
    if (commande.rfind("adb ", 0) != 0)
        return commande;
    return "timeout -k 5 " + std::to_string(delai_s) + " " + commande + " < /dev/null";
}

void definir_delai_adb(int secondes)
{
    delai_adb_s = secondes;
}

void suivi_commandes_remettre_a_zero()
{
    commandes_incompletes = 0;
}

size_t suivi_commandes_incompletes()
{
    return commandes_incompletes;
}

void observer_commandes(ObservateurCommandes observateur)
{
    observateur_courant = std::move(observateur);
}

ResultatCommande executer_resultat(const std::string& commande)
{
    const auto debut = std::chrono::system_clock::now();
    // La commande d'origine (sans « timeout ») est transmise à l'observateur et à la trace :
    // le journal du rapport complet la reconnaît à son préfixe « adb -s <cible> ».
    ResultatCommande r = executer_borne(commande, executer_avec_marqueur);
    if (observateur_courant)
        observateur_courant(commande, r, false, debut, std::chrono::system_clock::now());
    tracer_debug(commande, r, false, debut, std::chrono::system_clock::now());
    noter_si_incomplete(commande, r);
    return r;
}

std::string executer(const std::string& commande)
{
    return executer_resultat(commande).sortie;
}

std::string executer_binaire(const std::string& commande)
{
    const auto debut = std::chrono::system_clock::now();
    const ResultatCommande r = executer_borne(commande, executer_binaire_avec_marqueur);
    if (observateur_courant)
        observateur_courant(commande, r, true, debut, std::chrono::system_clock::now());
    tracer_debug(commande, r, true, debut, std::chrono::system_clock::now());
    noter_si_incomplete(commande, r);
    return r.sortie;
}

void activer_debug(bool actif)
{
    debug = actif;
}

bool debug_actif()
{
    return debug;
}

std::string nettoyer(const std::string& s)
{
    const char* blancs = " \t\r\n";
    size_t debut = s.find_first_not_of(blancs);
    if (debut == std::string::npos)
        return "";
    size_t fin = s.find_last_not_of(blancs);
    return s.substr(debut, fin - debut + 1);
}

std::string minuscules(std::string s)
{
    for (char& ch : s) ch = (char)std::tolower((unsigned char)ch);
    return s;
}

bool paquet_valide(const std::string& paquet)
{
    if (paquet.empty())
        return false;
    for (char ch : paquet)
        if (!(std::isalnum((unsigned char)ch) || ch == '.' || ch == '_'))
            return false;
    return true;
}

std::string entre_quotes(const std::string& s)
{
    std::string r = "'";
    for (char ch : s)
        r += (ch == '\'') ? std::string("'\\''") : std::string(1, ch);
    return r + "'";
}

fs::path dossier_donnees()
{
    if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg && *xdg)
        return fs::path(xdg);
    const char* home = std::getenv("HOME");
    return fs::path(home ? home : ".") / ".local" / "share";
}

fs::path dossier_configuration()
{
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg)
        return fs::path(xdg);
    const char* home = std::getenv("HOME");
    return fs::path(home ? home : ".") / ".config";
}

fs::path dossier_programme()
{
    return dossier_donnees() / "lache_mon_android";
}

std::string lire_fichier(const fs::path& chemin)
{
    std::ifstream f(chemin, std::ios::binary);
    std::ostringstream contenu;
    contenu << f.rdbuf();
    return contenu.str();
}

bool telecharger(const std::string& url, const fs::path& destination)
{
    const fs::path temporaire = destination.string() + ".tmp";
    const std::string commande = "curl -sSfL --connect-timeout 10 --max-time 120 -o " +
                                 entre_quotes(temporaire.string()) + " " + entre_quotes(url) +
                                 " > /dev/null 2>&1";
    std::error_code ec;
    if (std::system(commande.c_str()) != 0)
    {
        fs::remove(temporaire, ec);
        return false;
    }
    fs::rename(temporaire, destination, ec);
    return !ec;
}

bool ecrire_fichier_exclusif(const fs::path& chemin, const std::string& contenu, std::string& erreur)
{
    const int fd = ::open(chemin.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
    {
        erreur = tr("Impossible de créer {} : {}", {chemin.string(), std::strerror(errno)});
        return false;
    }
    size_t ecrits = 0;
    while (ecrits < contenu.size())
    {
        const ssize_t n = ::write(fd, contenu.data() + ecrits, contenu.size() - ecrits);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
        {
            erreur = tr("Impossible d'écrire {} : {}", {chemin.string(), std::strerror(errno)});
            ::close(fd);
            ::unlink(chemin.c_str());
            return false;
        }
        ecrits += (size_t)n;
    }
    const bool synchronise = ::fsync(fd) == 0;
    const bool ferme       = ::close(fd) == 0;
    if (!synchronise || !ferme)
    {
        erreur = tr("Impossible d'enregistrer {} : {}", {chemin.string(), std::strerror(errno)});
        ::unlink(chemin.c_str());
        return false;
    }
    return true;
}

bool creer_dossier_exclusif(const fs::path& chemin, std::string& erreur)
{
    if (::mkdir(chemin.c_str(), 0700) != 0)
    {
        erreur = tr("Impossible de créer le dossier {} : {}", {chemin.string(), std::strerror(errno)});
        return false;
    }
    return true;
}
