// Lache mon Android ! - Collecte du rapport complet (lecture seule, entièrement journalisée)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "collecte.h"

#include "empreinte.h"
#include "langue.h"
#include "outils.h"

#include <algorithm>
#include <cmath>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <map>

namespace
{
    long long maintenant_ms()
    {
        using namespace std::chrono;
        return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
    }

    std::string statut(const acquisition::EntreeJournal& e)
    {
        if (e.refusee)
            return "skipped";
        if (!e.complete())
            return "failed";
        return e.code_retour == 0 ? "completed" : "partial";
    }

    // SHA-256 d'un fichier du PC, ou "" s'il est illisible ou vide (cette empreinte ne prouverait rien)
    std::string sha256_fichier(const std::string& chemin)
    {
        const std::string contenu = lire_fichier(chemin);
        return contenu.empty() ? "" : empreinte::sha256(contenu);
    }
}

namespace collecte
{
    std::vector<Etape> plan(const Options& o)
    {
        std::vector<Etape> p = {
            {"etat", "get-state", "", a_traduire("le téléphone répond à adb")},
            {"adb_version", "version", "adb_version.txt", a_traduire("version d'adb sur le PC")},
            {"getprop", "shell getprop", "getprop.txt", a_traduire("identité du téléphone et du système")},
            {"date", "shell date +%s", "date.txt", a_traduire("heure du téléphone (écart d'horloge)")},
            {"fuseau", "shell date +%z", "fuseau.txt", a_traduire("décalage horaire du téléphone")},
            {"imei", "shell service call iphonesubinfo 1 s16 com.android.shell", "imei.txt", a_traduire("IMEI, s'il est lisible sans root")},
            {"utilisateurs", "shell pm list users", "users.txt", a_traduire("utilisateurs et profils")},
            {"paquets", "shell pm list packages -f -i -U", "packages.txt", a_traduire("applis installées, installeur, uid")},
            {"paquets_tiers", "shell pm list packages -3", "packages_third_party.txt", a_traduire("applis tierces")},
            {"paquets_systeme", "shell pm list packages -s", "packages_system.txt", a_traduire("applis du système")},
            {"paquets_desactives", "shell pm list packages -d", "packages_disabled.txt", a_traduire("applis désactivées")},
            {"settings_global", "shell settings list global", "settings_global.txt", a_traduire("réglages globaux")},
            {"settings_secure", "shell settings list secure", "settings_secure.txt", a_traduire("réglages de sécurité")},
            {"settings_system", "shell settings list system", "settings_system.txt", a_traduire("réglages du système")},
            {"processus", "shell ps -A", "ps.txt", a_traduire("processus en cours (nom lu par MVT)")},
            {"montages", "shell cat /proc/mounts", "proc_mounts.txt", a_traduire("partitions montées (système modifié ?)")},
            {"mount", "shell mount", "mount.txt", a_traduire("partitions montées (format lu par MVT)")},
            {"root", "shell which -a su busybox supersu Superuser.apk KingoUser.apk SuperSu.apk magisk magiskhide magiskinit magiskpolicy",
             "root_binaries.txt", a_traduire("programmes de root (su, magisk...)")},
            {"selinux", "shell getenforce", "selinux.txt", a_traduire("mode SELinux")},
            {"batterie", "shell dumpsys batterystats --daily", "dumpsys_batterystats_daily.txt",
             a_traduire("changements de paquets jour par jour (désinstallations)")},
            {"reglages", "shell dumpsys settings", "dumpsys_settings.txt", a_traduire("dernière appli ayant modifié chaque réglage")},
            {"appops", "shell dumpsys appops", "dumpsys_appops.txt", a_traduire("derniers accès au micro, à la caméra, à la position")},
            {"adb", "shell dumpsys adb", "dumpsys_adb.txt", a_traduire("ordinateurs autorisés en adb")},
            {"package", "shell dumpsys package", "dumpsys_package.txt", a_traduire("dates d'installation et installeur de chaque appli")},
            {"accessibilite", "shell dumpsys accessibility", "dumpsys_accessibility.txt", a_traduire("services d'accessibilité actifs")},
            {"netstats", "shell dumpsys netstats detail", "dumpsys_netstats_detail.txt", a_traduire("trafic réseau par appli")},
            {"administration", "shell dumpsys device_policy", "dumpsys_device_policy.txt", a_traduire("administrateurs de l'appareil")},
        };
        auto sensible = [&](bool coche, Etape e)
        {
            if (!coche)
                return;
            e.sensible = true;
            p.push_back(e);
        };
        sensible(o.usagestats, {"usagestats", "shell dumpsys usagestats", "dumpsys_usagestats.txt", a_traduire("utilisation des applis")});
        sensible(o.localisation, {"location", "shell dumpsys location", "dumpsys_location.txt", a_traduire("localisation")});
        sensible(o.wifi, {"wifi", "shell dumpsys wifi", "dumpsys_wifi.txt", a_traduire("réseaux Wi-Fi")});
        sensible(o.comptes, {"account", "shell dumpsys account", "dumpsys_account.txt", a_traduire("comptes enregistrés")});
        sensible(o.bases, {"dbinfo", "shell dumpsys dbinfo", "dumpsys_dbinfo.txt", a_traduire("bases de données des applis")});
        sensible(o.logcat, {"logcat", "shell logcat -d -b all", "logcat.txt", a_traduire("journal système")});
        sensible(o.bugreport, {"bugreport", "exec-out bugreportz -s", "bugreport.zip", a_traduire("rapport de bogue complet"), true, 1200});
        return p;
    }

    std::vector<std::string> sensibles_cochees(const Options& o)
    {
        std::vector<std::string> l;
        if (o.usagestats)   l.push_back(a_traduire("utilisation des applis (usagestats)"));
        if (o.localisation) l.push_back(a_traduire("localisation (location)"));
        if (o.wifi)         l.push_back(a_traduire("réseaux Wi-Fi (wifi)"));
        if (o.comptes)      l.push_back(a_traduire("comptes (account)"));
        if (o.bases)        l.push_back(a_traduire("bases de données (dbinfo)"));
        if (o.logcat)       l.push_back(a_traduire("journal système (logcat)"));
        if (o.bugreport)    l.push_back(a_traduire("rapport de bogue (bugreport)"));
        return l;
    }

    std::string heure_locale(const std::string& utc_iso, int decalage_min, double ecart_s)
    {
        // « 2026-11-28T10:00:00.123Z »
        if (utc_iso.size() < 20 || utc_iso[10] != 'T')
            return "";
        std::tm tm{};
        tm.tm_year = std::atoi(utc_iso.substr(0, 4).c_str()) - 1900;
        tm.tm_mon  = std::atoi(utc_iso.substr(5, 2).c_str()) - 1;
        tm.tm_mday = std::atoi(utc_iso.substr(8, 2).c_str());
        tm.tm_hour = std::atoi(utc_iso.substr(11, 2).c_str());
        tm.tm_min  = std::atoi(utc_iso.substr(14, 2).c_str());
        tm.tm_sec  = std::atoi(utc_iso.substr(17, 2).c_str());
        const std::time_t t = timegm(&tm) + (std::time_t)decalage_min * 60 + (std::time_t)std::llround(ecart_s);
        std::tm local{};
        if (!gmtime_r(&t, &local))
            return "";
        char tampon[24];
        std::strftime(tampon, sizeof(tampon), "%Y-%m-%d %H:%M:%S", &local);
        return tampon;
    }

    Resultat collecter(const std::string& cible, const Options& options,
                       const std::function<void(const std::string&)>& progres)
    {
        Resultat r;
        r.options = options;
        r.journal = acquisition::Journal(cible);
        if (!r.journal.valide())
        {
            r.erreur = tr("Appareil invalide.");
            return r;
        }
        auto dire = [&](const std::string& texte)
        {
            if (progres)
                progres(texte);
            std::clog << "[COLLECTE] " << texte << std::endl;
        };

        r.debut_utc = acquisition::heure_utc(std::chrono::system_clock::now());
        std::map<std::string, std::string> sorties; // nom d'étape → sortie
        const std::vector<Etape> etapes = plan(options);
        for (size_t k = 0; k < etapes.size(); ++k)
        {
            const Etape& e = etapes[k];
            dire("(" + std::to_string(k + 1) + "/" + std::to_string(etapes.size()) + ") " + tr(e.role));
            const long long avant = maintenant_ms();
            acquisition::EntreeJournal& entree = r.journal.executer(e.arguments, e.binaire, e.delai_s);
            const long long apres = maintenant_ms();
            entree.fichier = e.fichier;
            r.modules.push_back({e.nom, statut(entree), entree.debut_utc, entree.fin_utc});
            sorties[e.nom] = entree.sortie;
            if (e.nom == "date")
                r.horloge = identification::ecart_horloge(entree.sortie, avant, apres);
            if (entree.coupure_adb)
            {
                r.interrompue = true;
                dire(tr("Le téléphone ne répond plus : collecte arrêtée."));
                break;
            }
        }

        // Lecture de ce qui a été collecté
        size_t ignorees = 0;
        r.identite   = identification::identite(identification::lire_getprop(sorties["getprop"], &ignorees));
        r.decalage_lu = identification::lire_decalage(sorties["fuseau"], r.decalage_min);
        r.imei       = identification::lire_imei(sorties["imei"]);
        r.adb        = identification::lire_version_adb(sorties["adb_version"]);
        if (!r.adb.chemin.empty())
            r.sha256_adb = sha256_fichier(r.adb.chemin);
        r.sha256_programme = sha256_fichier("/proc/self/exe");
        if (const char* home = std::getenv("HOME"))
        {
            const std::string cle = nettoyer(lire_fichier(std::string(home) + "/.android/adbkey.pub"));
            r.cle_poste = cle.substr(0, cle.find(' '));
        }
        r.liste_paquets = traces::lire_liste_paquets(sorties["paquets"]);
        for (const auto& p : r.liste_paquets.paquets)
            r.installes.insert(p.nom);
        for (const std::string& n : traces::lire_noms_paquets(sorties["paquets_tiers"]))
            r.tiers.insert(n);
        for (const std::string& n : traces::lire_noms_paquets(sorties["paquets_systeme"]))
            r.systeme.insert(n);
        for (const std::string& n : traces::lire_noms_paquets(sorties["paquets_desactives"]))
            r.desactives.insert(n);
        r.batterie      = traces::lire_batterie(sorties["batterie"]);
        r.reglages      = traces::lire_reglages(sorties["reglages"]);
        r.appops        = traces::lire_appops(sorties["appops"]);
        r.etat_adb      = traces::lire_adb(sorties["adb"]);
        r.paquets       = traces::lire_paquets(sorties["package"]);
        r.accessibilite = traces::lire_accessibilite(sorties["accessibilite"]);
        r.utilisateurs  = traces::lire_utilisateurs(sorties["utilisateurs"]);
        r.montages      = traces::lire_montages(sorties["montages"]);
        r.selinux       = nettoyer(sorties["selinux"]);
        r.lignes_mount  = traces::lignes_non_vides(sorties["mount"]);
        r.binaires_root = traces::lire_which(sorties["root"]);

        if (!r.interrompue)
        {
            // Empreintes des APK des applis tierces, calculées sur le téléphone, par lots de 30
            std::vector<std::string> chemins;
            for (const auto& p : r.liste_paquets.paquets)
                if (r.tiers.count(p.nom) && acquisition::lecture_seule("shell sha256sum " + p.chemin))
                    chemins.push_back(p.chemin);
            for (size_t debut = 0; debut < chemins.size() && !r.interrompue; debut += 30)
            {
                dire(tr("Empreintes des applis tierces ({} à {})",
                        {std::to_string(debut + 1), std::to_string(std::min(debut + 30, chemins.size()))}));
                std::string args = "shell sha256sum";
                for (size_t k = debut; k < chemins.size() && k < debut + 30; ++k)
                    args += " " + chemins[k];
                acquisition::EntreeJournal& e = r.journal.executer(args);
                e.fichier = "apk_sha256_" + std::to_string(debut / 30 + 1) + ".txt";
                r.modules.push_back({"apk_sha256", statut(e), e.debut_utc, e.fin_utc});
                for (const auto& paire : traces::lire_sha256sum(e.sortie))
                    r.sha256_apk.push_back(paire);
                r.interrompue = e.coupure_adb;
            }
        }

        if (!r.interrompue)
        {
            // Analyse des indicateurs : ses commandes (lecture seule) sont ajoutées au journal.
            // Le cache est vidé pour que chaque commande soit vraiment relancée et enregistrée.
            dire(tr("Recherche des logiciels espions connus"));
            securite::vider_cache();
            acquisition::Journal& journal = r.journal;
            observer_commandes([&journal](const std::string& commande, const ResultatCommande& res, bool binaire,
                                          std::chrono::system_clock::time_point debut,
                                          std::chrono::system_clock::time_point fin)
            {
                acquisition::EntreeJournal& e = journal.enregistrer_externe(commande, res, binaire, debut, fin);
                e.fichier = "commandes/" + std::to_string(e.numero) + (binaire ? ".bin" : ".txt");
            });
            const std::string debut = acquisition::heure_utc(std::chrono::system_clock::now());
            r.securite = securite::analyser("adb -s " + cible + " ", r.installes);
            r.recherche_faite = true;
            observer_commandes({});
            r.modules.push_back({"indicateurs", r.securite.non_verifies.empty() ? "completed" : "partial", debut,
                                 acquisition::heure_utc(std::chrono::system_clock::now())});
        }

        // Le téléphone répond-il encore à la fin ?
        acquisition::EntreeJournal& fin = r.journal.executer("get-state");
        r.present_a_la_fin = fin.complete() && nettoyer(fin.sortie) == "device";
        r.modules.push_back({"etat_final", statut(fin), fin.debut_utc, fin.fin_utc});
        r.fin_utc = acquisition::heure_utc(std::chrono::system_clock::now());
        dire(tr("Collecte terminée"));
        return r;
    }
}
