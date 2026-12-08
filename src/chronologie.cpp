// Lache mon Android ! - Chronologie des événements relevés sur le téléphone
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "chronologie.h"

#include "langue.h"

#include <algorithm>
#include <map>

namespace
{
    // Phrase complète par opération ({} : nom du paquet), traduite à l'affichage
    std::string dernier_acces(const std::string& paquet, const std::string& op)
    {
        static const std::map<std::string, const char*> phrases = {
            {"CAMERA", a_traduire("Dernier accès de {} à la caméra")},
            {"RECORD_AUDIO", a_traduire("Dernier accès de {} au micro")},
            {"COARSE_LOCATION", a_traduire("Dernier accès de {} à la position approximative")},
            {"FINE_LOCATION", a_traduire("Dernier accès de {} à la position précise")},
            {"MONITOR_LOCATION", a_traduire("Dernier accès de {} au suivi de la position")},
            {"MONITOR_HIGH_POWER_LOCATION", a_traduire("Dernier accès de {} au suivi précis de la position")},
            {"READ_SMS", a_traduire("Dernier accès de {} aux SMS")},
            {"RECEIVE_SMS", a_traduire("Dernier accès de {} aux SMS reçus")},
            {"READ_CALL_LOG", a_traduire("Dernier accès de {} au journal d'appels")},
            {"READ_CONTACTS", a_traduire("Dernier accès de {} aux contacts")},
            {"PROJECT_MEDIA", a_traduire("Dernier accès de {} à la capture de l'écran")},
            {"GET_USAGE_STATS", a_traduire("Dernier accès de {} aux statistiques d'utilisation")},
            {"READ_CLIPBOARD", a_traduire("Dernier accès de {} au presse-papiers")},
            {"SYSTEM_ALERT_WINDOW", a_traduire("Dernier accès de {} à l'affichage par-dessus les autres applis")},
        };
        auto it = phrases.find(op);
        return it != phrases.end() ? tr(it->second, {paquet})
                                   : tr("Dernier accès de {} à l'opération {}", {paquet, op});
    }
}

namespace chronologie
{
    bool installation_hors_magasin(const std::string& installe_par)
    {
        static const char* const MAGASINS[] = {
            "com.android.vending", "org.fdroid.fdroid", "com.aurora.store", "com.huawei.appmarket",
            "com.sec.android.app.samsungapps", "com.xiaomi.market", "com.amazon.venezia", "dev.imranr.obtainium",
            "com.looker.droidify", "com.machiav3lli.fdroid", "app.accrescent.client", "org.fdroid.basic",
        };
        for (const char* m : MAGASINS)
            if (installe_par == m)
                return false;
        return true;
    }

    std::vector<Evenement> construire(const Entrees& e)
    {
        std::vector<Evenement> liste;
        auto ajouter = [&](Evenement ev)
        {
            if (!ev.date.empty())
                liste.push_back(std::move(ev));
        };

        if (e.paquets)
            for (const traces::InfosPaquet& p : e.paquets->paquets)
            {
                if (!e.tiers.count(p.nom))
                    continue;
                const bool hors_magasin = installation_hors_magasin(p.installe_par);
                const std::string par = p.installe_par.empty() ? tr("un programme inconnu (fichier APK ou adb)")
                                                               : p.installe_par;
                Evenement ev;
                ev.date        = p.premiere_installation;
                ev.paquet      = p.nom;
                ev.source      = "dumpsys package, firstInstallTime";
                ev.description = p.version.empty() ? tr("Première installation de {}, installée par {}", {p.nom, par})
                                                   : tr("Première installation de {} (version {}), installée par {}",
                                                        {p.nom, p.version, par});
                ev.importance  = e.suspects.count(p.nom) ? Importance::NOTABLE
                                                         : hors_magasin ? Importance::A_VERIFIER : Importance::INFO;
                ajouter(ev);
                if (e.suspects.count(p.nom) && !p.derniere_maj.empty() && p.derniere_maj != p.premiere_installation.substr(0, 19))
                    ajouter({p.derniere_maj, "", tr("Dernière mise à jour de {}", {p.nom}), "dumpsys package, lastUpdateTime",
                             p.nom, Importance::NOTABLE});
            }

        // Un paquet retiré (version 0 ou Uninstall) et absent aujourd'hui : désinstallé dans la période.
        // S'il est encore installé, ce retrait n'était qu'une étape d'une mise à jour.
        if (e.batterie)
        {
            std::set<std::string> deja;
            for (const traces::ChangementPaquet& c : e.batterie->changements)
            {
                if (!c.retrait || e.installes.count(c.paquet) || !deja.insert(c.paquet + "|" + c.debut).second)
                    continue;
                ajouter({c.debut, c.fin,
                         c.fin.empty() ? tr("Retrait de {}, qui n'est plus installé aujourd'hui (désinstallation probable depuis cette date)", {c.paquet})
                                      : tr("Retrait de {}, qui n'est plus installé aujourd'hui (désinstallation probable pendant cette période)", {c.paquet}),
                         tr("dumpsys batterystats --daily, « Package changes »"), c.paquet,
                         e.suspects.count(c.paquet) ? Importance::NOTABLE : Importance::A_VERIFIER});
            }
        }

        if (e.appops)
            for (const traces::AccesAppOp& a : e.appops->acces)
            {
                if (a.dernier_acces.empty())
                    continue;
                if (a.paquet == "com.android.shell")
                    ajouter({a.dernier_acces, "", tr("Dernière opération {} faite par com.android.shell (commande adb)", {a.op}),
                             "dumpsys appops", a.paquet, Importance::A_VERIFIER});
                else if (e.tiers.count(a.paquet) && a.op == "REQUEST_INSTALL_PACKAGES")
                    ajouter({a.dernier_acces, "", tr("{} a utilisé l'autorisation d'installer des applis", {a.paquet}),
                             "dumpsys appops", a.paquet, Importance::A_VERIFIER});
                else if (e.tiers.count(a.paquet) && a.op != "REQUEST_DELETE_PACKAGES")
                    ajouter({a.dernier_acces, "", dernier_acces(a.paquet, a.op),
                             "dumpsys appops", a.paquet,
                             e.suspects.count(a.paquet) ? Importance::NOTABLE : Importance::INFO});
            }

        ajouter({e.debut_examen, "", tr("Début de l'examen (première commande de la collecte)"), tr("journal d'acquisition"), "",
                 Importance::INFO});
        ajouter({e.fin_examen, "", tr("Fin de la collecte"), tr("journal d'acquisition"), "", Importance::INFO});

        std::stable_sort(liste.begin(), liste.end(), [](const Evenement& a, const Evenement& b)
        {
            return a.date != b.date ? a.date < b.date : a.description < b.description;
        });
        return liste;
    }
}
