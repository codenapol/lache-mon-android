// Lache mon Android ! - Lecture des traces laissées par Android (dumpsys, pm, /proc/mounts)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "traces_android.h"

#include "outils.h" // nettoyer, paquet_valide

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <map>
#include <set>
#include <sstream>

namespace
{
    // Réglages qui servent à prouver ou dater une infection (Play Protect, sources inconnues,
    // accessibilité, notifications, débogage)
    const char* const REGLAGES_SUIVIS[] = {
        "package_verifier_enable", "package_verifier_user_consent", "upload_apk_enable",
        "verifier_verify_adb_installs", "install_non_market_apps", "enabled_accessibility_services",
        "accessibility_enabled", "enabled_notification_listeners", "adb_enabled", "adb_wifi_enabled",
        "development_settings_enabled", "device_provisioned", "lock_screen_lock_after_timeout",
    };

    // Opérations qui permettent d'espionner ou d'installer
    const char* const OPS_SUIVIES[] = {
        "CAMERA", "RECORD_AUDIO", "COARSE_LOCATION", "FINE_LOCATION", "MONITOR_LOCATION",
        "MONITOR_HIGH_POWER_LOCATION", "REQUEST_INSTALL_PACKAGES", "REQUEST_DELETE_PACKAGES",
        "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "READ_CONTACTS", "PROJECT_MEDIA",
        "SYSTEM_ALERT_WINDOW", "GET_USAGE_STATS", "READ_CLIPBOARD", "BIND_ACCESSIBILITY_SERVICE",
    };

    size_t indentation(const std::string& ligne)
    {
        size_t n = 0;
        while (n < ligne.size() && ligne[n] == ' ')
            ++n;
        return n;
    }

    std::vector<std::string> lignes_de(const std::string& sortie)
    {
        std::vector<std::string> lignes;
        std::istringstream flux(sortie);
        std::string ligne;
        while (std::getline(flux, ligne))
        {
            if (!ligne.empty() && ligne.back() == '\r')
                ligne.pop_back();
            lignes.push_back(ligne);
        }
        return lignes;
    }

    bool chiffres(const std::string& s, size_t debut, size_t n)
    {
        if (debut + n > s.size())
            return false;
        for (size_t k = debut; k < debut + n; ++k)
            if (!std::isdigit((unsigned char)s[k]))
                return false;
        return true;
    }

    // « AAAA-MM-JJ HH:MM:SS » au début de `s` (avec « .mmm » si présent) ; "" sinon
    std::string date_android(const std::string& s)
    {
        if (s.size() < 19 || !chiffres(s, 0, 4) || s[4] != '-' || !chiffres(s, 5, 2) || s[7] != '-' ||
            !chiffres(s, 8, 2) || s[10] != ' ' || !chiffres(s, 11, 2) || s[13] != ':' || !chiffres(s, 14, 2) ||
            s[16] != ':' || !chiffres(s, 17, 2))
            return "";
        if (s.size() >= 23 && s[19] == '.' && chiffres(s, 20, 3))
            return s.substr(0, 23);
        return s.substr(0, 19);
    }

    // Texte entre `debut` et `fin` (exclus) dans `ligne`, à partir de `pos`
    std::string entre(const std::string& ligne, const std::string& debut, const std::string& fin)
    {
        const size_t a = ligne.find(debut);
        if (a == std::string::npos)
            return "";
        const size_t b = fin.empty() ? std::string::npos : ligne.find(fin, a + debut.size());
        return ligne.substr(a + debut.size(), b == std::string::npos ? std::string::npos : b - a - debut.size());
    }

    bool champ(const std::string& ligne_nette, const std::string& cle, std::string& valeur)
    {
        if (ligne_nette.rfind(cle, 0) != 0)
            return false;
        valeur = ligne_nette.substr(cle.size());
        return true;
    }
}

namespace traces
{
    std::string date_batterie(const std::string& brut)
    {
        const std::string s = nettoyer(brut);
        if (s.size() != 19 || !chiffres(s, 0, 4) || s[4] != '-' || !chiffres(s, 5, 2) || s[7] != '-' ||
            !chiffres(s, 8, 2) || s[10] != '-' || !chiffres(s, 11, 2) || s[13] != '-' || !chiffres(s, 14, 2) ||
            s[16] != '-' || !chiffres(s, 17, 2))
            return "";
        return s.substr(0, 10) + " " + s.substr(11, 2) + ":" + s.substr(14, 2) + ":" + s.substr(17, 2);
    }

    Batterie lire_batterie(const std::string& sortie)
    {
        Batterie r;
        std::string debut, fin;
        bool dans_changements = false;
        size_t indent_changements = 0;
        std::set<std::string> vus;
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            if (t == "Daily stats:")
            {
                r.lecture.format_reconnu = true;
                continue;
            }
            std::string v;
            if (champ(t, "Current start time: ", v))
            {
                debut = date_batterie(v);
                fin.clear();
                dans_changements = false;
                continue;
            }
            if (t.rfind("Daily from ", 0) == 0)
            {
                // « Daily from 2026-11-27-07-26-55 to 2026-11-28-03-54-56: »
                const size_t to = t.find(" to ");
                debut = to == std::string::npos ? "" : date_batterie(t.substr(11, to - 11));
                fin   = to == std::string::npos ? "" : date_batterie(t.substr(to + 4, t.size() - to - 4 - 1));
                if (debut.empty() || fin.empty())
                    ++r.lecture.lignes_ignorees;
                dans_changements = false;
                continue;
            }
            if (t == "Package changes:")
            {
                dans_changements = true;
                indent_changements = indentation(ligne);
                continue;
            }
            if (!dans_changements)
                continue;
            if (t.empty() || indentation(ligne) <= indent_changements)
            {
                dans_changements = false;
                continue;
            }
            // « Update com.x vers=179 », « Uninstall com.x », anciennes versions : « vc=0 »
            std::istringstream mots(t);
            ChangementPaquet c;
            std::string reste;
            mots >> c.action >> c.paquet >> reste;
            if ((c.action != "Update" && c.action != "Uninstall" && c.action != "Install") || !paquet_valide(c.paquet))
            {
                ++r.lecture.lignes_ignorees;
                continue;
            }
            for (const char* cle : {"vers=", "vc="})
                if (reste.rfind(cle, 0) == 0 && chiffres(reste, std::string(cle).size(), 1))
                    c.version = std::atoll(reste.c_str() + std::string(cle).size());
            c.debut   = debut;
            c.fin     = fin;
            c.retrait = c.action == "Uninstall" || c.version == 0;
            const std::string cle = c.debut + "|" + c.paquet + "|" + c.action + "|" + std::to_string(c.version);
            if (vus.insert(cle).second)
                r.changements.push_back(c);
        }
        return r;
    }

    bool reglage_suivi(const std::string& nom)
    {
        for (const char* n : REGLAGES_SUIVIS)
            if (nom == n)
                return true;
        return false;
    }

    Reglages lire_reglages(const std::string& sortie)
    {
        Reglages r;
        std::string espace; // vide : section non suivie (CONFIG...)
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            if (t.empty())
                continue;
            if (t.find(" SETTINGS (user ") != std::string::npos)
            {
                r.lecture.format_reconnu = true;
                const std::string s = t.substr(0, t.find(' '));
                espace = s == "GLOBAL" ? "global" : s == "SECURE" ? "secure" : s == "SYSTEM" ? "system" : "";
                continue;
            }
            if (t.find("istorical operations") != std::string::npos)
                r.historique_present = true;
            if (espace.empty() || t.rfind("_id:", 0) != 0)
                continue;
            // « _id:52602 name:enabled_accessibility_services pkg:android value:{null} [default:...] »
            const size_t pn = t.find(" name:"), pp = t.find(" pkg:"), pv = t.find(" value:");
            if (pn == std::string::npos || pp == std::string::npos || pv == std::string::npos || !(pn < pp && pp < pv))
            {
                ++r.lecture.lignes_ignorees;
                continue;
            }
            ++r.total;
            Reglage g;
            g.espace = espace;
            g.nom    = t.substr(pn + 6, pp - pn - 6);
            g.paquet = t.substr(pp + 5, pv - pp - 5);
            g.valeur = t.substr(pv + 7);
            if (size_t d = g.valeur.find(" default:"); d != std::string::npos)
                g.valeur.erase(d);
            if (reglage_suivi(g.nom))
                r.suivis.push_back(g);
        }
        return r;
    }

    bool op_suivie(const std::string& op)
    {
        for (const char* o : OPS_SUIVIES)
            if (op == o)
                return true;
        return false;
    }

    AppOps lire_appops(const std::string& sortie)
    {
        AppOps r;
        long long uid = -1;
        std::string paquet;
        AccesAppOp* courant = nullptr; // opération en cours de lecture
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            const size_t ind = indentation(ligne);
            if (t == "Current AppOps Service state:")
            {
                r.lecture.format_reconnu = true;
                continue;
            }
            if (ind == 2 && t.rfind("Uid ", 0) == 0 && t.back() == ':')
            {
                uid = std::atoll(t.c_str() + 4);
                paquet.clear();
                courant = nullptr;
                continue;
            }
            if (ind == 4 && t.rfind("Package ", 0) == 0 && t.back() == ':')
            {
                paquet = t.substr(8, t.size() - 9);
                courant = nullptr;
                continue;
            }
            if (ind <= 4)
            {
                courant = nullptr;
                continue;
            }
            if (paquet.empty())
                continue;
            // « CAMERA (allow): » à 6 espaces (sous un paquet)
            if (ind == 6 && t.find(" (") != std::string::npos && t.back() == ':')
            {
                const std::string op = t.substr(0, t.find(" ("));
                courant = nullptr;
                if (op_suivie(op) || paquet == "com.android.shell")
                {
                    AccesAppOp a;
                    a.paquet = paquet;
                    a.uid    = uid;
                    a.op     = op;
                    a.mode   = entre(t, " (", ")");
                    r.acces.push_back(a);
                    courant = &r.acces.back();
                }
                continue;
            }
            if (!courant)
                continue;
            // « Access: [top-s] 2026-11-22 06:02:05.203 (-6d...) », « Reject: [top-s]2026-... »
            const bool acces = t.rfind("Access:", 0) == 0, refus = t.rfind("Reject:", 0) == 0;
            if (!acces && !refus)
                continue;
            const size_t crochet = t.find(']');
            std::string date = crochet == std::string::npos ? "" : date_android(nettoyer(t.substr(crochet + 1)));
            if (date.empty())
            {
                ++r.lecture.lignes_ignorees;
                continue;
            }
            std::string& dernier = acces ? courant->dernier_acces : courant->dernier_refus;
            if (date > dernier)
                dernier = date;
            ++(acces ? courant->acces : courant->refus);
        }
        return r;
    }

    Adb lire_adb(const std::string& sortie)
    {
        Adb r;
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            if (t.rfind("ADB MANAGER STATE", 0) == 0 || t == "debugging_manager={")
                r.lecture.format_reconnu = true;
            std::string v;
            if (champ(t, "connected_to_adb=", v))
                r.connecte = v == "true";
            else if (champ(t, "user_keys=", v))
            {
                // Une ou plusieurs clés « base64= commentaire » séparées par des espaces
                std::istringstream mots(v);
                std::string mot;
                while (mots >> mot)
                {
                    if (mot.size() > 100 && mot.back() == '=')
                        r.cles.push_back({"", mot});
                    else if (!r.cles.empty() && r.cles.back().commentaire.empty())
                        r.cles.back().commentaire = mot;
                    else
                        ++r.lecture.lignes_ignorees;
                }
            }
            else if (t.rfind("keystore=", 0) == 0 && t.find("lastConnection") != std::string::npos)
                r.dernieres_connexions = true;
        }
        return r;
    }

    Paquets lire_paquets(const std::string& sortie)
    {
        Paquets r;
        bool dans_section = false, utilisateur0 = false;
        InfosPaquet* courant = nullptr;
        for (const std::string& ligne : lignes_de(sortie))
        {
            if (!dans_section)
            {
                if (ligne == "Packages:")
                {
                    dans_section = true;
                    r.lecture.format_reconnu = true;
                }
                continue;
            }
            if (!ligne.empty() && ligne[0] != ' ') // section suivante (« Hidden system packages: »...)
                break;
            const std::string t = nettoyer(ligne);
            const size_t ind = indentation(ligne);
            if (ind == 2 && t.rfind("Package [", 0) == 0)
            {
                const std::string nom = entre(t, "Package [", "]");
                if (!paquet_valide(nom))
                {
                    ++r.lecture.lignes_ignorees;
                    courant = nullptr;
                    continue;
                }
                r.paquets.push_back({});
                courant = &r.paquets.back();
                courant->nom = nom;
                utilisateur0 = false;
                continue;
            }
            if (!courant)
                continue;
            std::string v;
            if (ind == 4 && t.rfind("User ", 0) == 0)
                utilisateur0 = t.rfind("User 0:", 0) == 0;
            else if (champ(t, "versionName=", v)) courant->version = v;
            else if (champ(t, "lastUpdateTime=", v)) courant->derniere_maj = date_android(v);
            else if (champ(t, "installerPackageName=", v)) courant->installe_par = v == "null" ? "" : v;
            else if (champ(t, "initiatingPackageName=", v)) courant->initie_par = v == "null" ? "" : v;
            else if (champ(t, "codePath=", v)) courant->chemin = v;
            else if (utilisateur0 && courant->premiere_installation.empty() && champ(t, "firstInstallTime=", v))
                courant->premiere_installation = date_android(v);
        }
        return r;
    }

    Accessibilite lire_accessibilite(const std::string& sortie)
    {
        Accessibilite r;
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            if (t.rfind("ACCESSIBILITY MANAGER", 0) == 0 || t.find("User state[") != std::string::npos)
                r.lecture.format_reconnu = true;
            const bool actifs = t.rfind("Enabled services:{", 0) == 0, lies = t.rfind("Bound services:{", 0) == 0;
            if (!actifs && !lies)
                continue;
            r.lecture.format_reconnu = true;
            const std::string contenu = t.substr(t.find('{') + 1, t.size() - t.find('{') - 2);
            if (contenu.empty() || contenu == "}")
                continue;
            // Composants « paquet/classe » : dans « ComponentInfo{pkg/cls} » ou écrits tels quels
            std::vector<std::string>& liste = actifs ? r.actifs : r.lies;
            const size_t avant = liste.size();
            for (size_t pos = contenu.find("ComponentInfo{"); pos != std::string::npos;
                 pos = contenu.find("ComponentInfo{", pos + 1))
            {
                const size_t fin = contenu.find('}', pos);
                const std::string composant = contenu.substr(pos + 14, fin == std::string::npos ? 0 : fin - pos - 14);
                const size_t barre = composant.find('/');
                if (barre != std::string::npos && paquet_valide(composant.substr(0, barre)))
                    liste.push_back(composant);
            }
            if (liste.size() == avant)
            {
                std::istringstream mots(contenu);
                std::string mot;
                while (std::getline(mots, mot, ','))
                {
                    mot = nettoyer(mot);
                    while (!mot.empty() && (mot.front() == '{' || mot.front() == '['))
                        mot.erase(0, 1);
                    while (!mot.empty() && (mot.back() == '}' || mot.back() == ']'))
                        mot.pop_back();
                    const size_t barre = mot.find('/');
                    if (barre != std::string::npos && paquet_valide(mot.substr(0, barre)))
                        liste.push_back(mot);
                }
            }
            if (liste.size() == avant)
                r.non_lu = contenu.substr(0, 300);
        }
        return r;
    }

    Utilisateurs lire_utilisateurs(const std::string& sortie)
    {
        Utilisateurs r;
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            if (t == "Users:")
            {
                r.lecture.format_reconnu = true;
                continue;
            }
            if (t.rfind("UserInfo{", 0) != 0)
            {
                if (!t.empty())
                    ++r.lecture.lignes_ignorees;
                continue;
            }
            // « UserInfo{0:Prénom:4c13} running » : le nom (au milieu) n'est pas gardé
            const size_t fin = t.find('}');
            const std::string dedans = t.substr(9, fin == std::string::npos ? 0 : fin - 9);
            const size_t premier = dedans.find(':'), dernier = dedans.rfind(':');
            if (fin == std::string::npos || premier == std::string::npos || premier == dernier ||
                !chiffres(dedans, 0, premier) || premier == 0)
            {
                ++r.lecture.lignes_ignorees;
                continue;
            }
            Utilisateur u;
            u.id       = std::atoll(dedans.c_str());
            u.drapeaux = dedans.substr(dernier + 1);
            u.actif    = t.find("running", fin) != std::string::npos;
            r.liste.push_back(u);
        }
        return r;
    }

    Montages lire_montages(const std::string& sortie)
    {
        Montages r;
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            if (t.empty())
                continue;
            std::istringstream mots(t);
            std::string source, point, type, options;
            if (!(mots >> source >> point >> type >> options))
            {
                ++r.lecture.lignes_ignorees;
                continue;
            }
            r.lecture.format_reconnu = true;
            r.lignes.push_back(t);
            const std::string premiere = options.substr(0, options.find(','));
            for (const char* p : {"/", "/system", "/vendor", "/product", "/system_ext", "/odm"})
                if (point == p && premiere == "rw")
                    r.systeme_en_ecriture.push_back(point);
        }
        return r;
    }

    ListePaquets lire_liste_paquets(const std::string& sortie)
    {
        ListePaquets r;
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            if (t.empty())
                continue;
            if (t.rfind("package:", 0) != 0)
            {
                ++r.lecture.lignes_ignorees;
                continue;
            }
            // « package:/data/app/~~x==/com.x-y==/base.apk=com.x  installer=com.android.vending uid:10161 »
            std::istringstream mots(t.substr(8));
            std::string premier, mot;
            mots >> premier;
            const size_t egal = premier.rfind('=');
            PaquetListe p;
            if (egal != std::string::npos)
            {
                p.chemin = premier.substr(0, egal);
                p.nom    = premier.substr(egal + 1);
            }
            else
                p.nom = premier;
            while (mots >> mot)
            {
                if (mot.rfind("installer=", 0) == 0)
                    p.installeur = mot.substr(10);
                else if (mot.rfind("uid:", 0) == 0 && chiffres(mot, 4, 1))
                    p.uid = std::atoll(mot.c_str() + 4);
            }
            if (!paquet_valide(p.nom))
            {
                ++r.lecture.lignes_ignorees;
                continue;
            }
            r.lecture.format_reconnu = true;
            r.paquets.push_back(p);
        }
        return r;
    }

    std::vector<std::string> lire_noms_paquets(const std::string& sortie)
    {
        std::vector<std::string> noms;
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            if (t.rfind("package:", 0) == 0 && paquet_valide(t.substr(8)))
                noms.push_back(t.substr(8));
        }
        return noms;
    }

    std::vector<std::pair<std::string, std::string>> lire_sha256sum(const std::string& sortie)
    {
        std::vector<std::pair<std::string, std::string>> r;
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            const size_t espace = t.find(' ');
            if (espace != 64 || t.find_first_not_of("0123456789abcdefABCDEF") < 64)
                continue;
            const std::string chemin = nettoyer(t.substr(espace));
            if (!chemin.empty() && chemin[0] == '/')
                r.push_back({minuscules(t.substr(0, 64)), chemin});
        }
        return r;
    }

    std::vector<std::string> lire_which(const std::string& sortie)
    {
        std::vector<std::string> r;
        for (const std::string& ligne : lignes_de(sortie))
        {
            const std::string t = nettoyer(ligne);
            if (!t.empty() && t[0] == '/' && t.find(' ') == std::string::npos)
                r.push_back(t);
        }
        return r;
    }

    std::vector<std::string> lignes_non_vides(const std::string& sortie)
    {
        std::vector<std::string> r;
        for (const std::string& ligne : lignes_de(sortie))
            if (!nettoyer(ligne).empty())
                r.push_back(ligne);
        return r;
    }
}
