// Lache mon Android ! - Tests de la chronologie (chronologie.cpp) et du plan de collecte (collecte.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test

#include "../src/acquisition.h"
#include "../src/chronologie.h"
#include "../src/collecte.h"
#include "outils_test.h"

#include <algorithm>

namespace
{
    void tests_chronologie()
    {
        traces::Paquets p;
        p.paquets.push_back({"com.exemple.espion", "1.0", "", "", "2026-11-02 21:16:00", "2026-11-03 10:00:00", ""});
        p.paquets.push_back({"org.fdroid.fdroid", "1.20", "com.android.vending", "", "2026-01-10 09:00:00", "", ""});
        p.paquets.push_back({"com.android.systeme", "1", "", "", "2020-01-01 00:00:00", "", ""}); // pas tierce
        traces::Batterie b;
        b.changements.push_back({"2026-11-25 06:52:10", "2026-11-26 03:52:50", "com.parti", "Update", 0, true});
        b.changements.push_back({"2026-11-25 06:52:10", "2026-11-26 03:52:50", "org.fdroid.fdroid", "Update", 0, true}); // mise à jour
        traces::AppOps a;
        a.acces.push_back({"com.exemple.espion", 10256, "RECORD_AUDIO", "allow", "2026-11-27 18:02:00.123", "", 2, 0});
        a.acces.push_back({"com.android.shell", 2000, "GET_USAGE_STATS", "allow", "2026-11-28 10:00:00.000", "", 1, 0});
        a.acces.push_back({"com.exemple.espion", 10256, "CAMERA", "allow", "", "", 0, 0}); // jamais utilisé

        chronologie::Entrees e;
        e.paquets = &p;
        e.batterie = &b;
        e.appops = &a;
        e.tiers = {"com.exemple.espion", "org.fdroid.fdroid"};
        e.installes = {"com.exemple.espion", "org.fdroid.fdroid", "com.android.systeme"};
        e.suspects = {"com.exemple.espion"};
        e.debut_examen = "2026-11-28 12:20:55";
        e.fin_examen = "2026-11-28 12:21:06";
        const auto ev = chronologie::construire(e);

        egal(ev.size(), (size_t)8, "événements (systeme, mise à jour et accès sans date écartés)");
        verifier(std::is_sorted(ev.begin(), ev.end(), [](const auto& x, const auto& y) { return x.date < y.date; }),
                 "triés par date");
        egal(ev[0].paquet, "org.fdroid.fdroid", "le plus ancien d'abord");
        verifier(ev[0].importance == chronologie::Importance::INFO, "installé par le Play Store : information");
        egal(ev[1].date, "2026-11-02 21:16:00", "installation de l'espion");
        verifier(ev[1].importance == chronologie::Importance::NOTABLE, "suspect : notable");
        verifier(contient(ev[1].description, "programme inconnu"), "installeur inconnu dit");
        egal(ev[2].description, "Dernière mise à jour de com.exemple.espion", "mise à jour d'un suspect");
        egal(ev[3].paquet, "com.parti", "retrait d'un paquet absent");
        egal(ev[3].date_fin, "2026-11-26 03:52:50", "retrait : période");
        verifier(ev[3].importance == chronologie::Importance::A_VERIFIER, "retrait : à vérifier");
        verifier(contient(ev[4].description, "au micro"), "accès au micro");
        verifier(contient(ev[5].description, "com.android.shell"), "action par adb");
        verifier(contient(ev[6].description, "Début de l'examen"), "début de l'examen");

        verifier(!chronologie::installation_hors_magasin("com.android.vending"), "Play Store");
        verifier(!chronologie::installation_hors_magasin("org.fdroid.fdroid"), "F-Droid");
        verifier(chronologie::installation_hors_magasin(""), "inconnu");
        verifier(chronologie::installation_hors_magasin("com.google.android.packageinstaller"), "fichier APK");
    }

    void tests_plan()
    {
        collecte::Options o;
        verifier(o.aucune(), "collectes sensibles décochées par défaut");
        const auto p = collecte::plan(o);
        for (const auto& e : p)
        {
            verifier(acquisition::lecture_seule(e.arguments, e.binaire), "dans la liste blanche : " + e.arguments);
            verifier(!e.sensible, "rien de sensible par défaut : " + e.arguments);
            verifier(e.fichier.empty() || e.fichier.find('/') == std::string::npos, "nom d'annexe simple : " + e.fichier);
        }
        for (const char* interdit : {"usagestats", "location", "wifi", "account", "dbinfo", "logcat", "bugreport"})
            for (const auto& e : p)
                verifier(!contient(e.arguments, interdit), std::string("pas de ") + interdit + " par défaut");

        o.usagestats = o.localisation = o.wifi = o.comptes = o.bases = o.logcat = o.bugreport = true;
        const auto tout = collecte::plan(o);
        egal(tout.size(), p.size() + 7, "sept collectes sensibles");
        for (const auto& e : tout)
            verifier(acquisition::lecture_seule(e.arguments, e.binaire), "sensible dans la liste blanche : " + e.arguments);
        egal(collecte::sensibles_cochees(o).size(), (size_t)7, "libellés des collectes cochées");
        verifier(tout.back().binaire && tout.back().fichier == "bugreport.zip", "bugreport binaire, nom d'androidqf");

        egal(collecte::heure_locale("2026-11-28T11:20:55.123Z", 60), "2026-11-28 12:20:55", "UTC+1");
        egal(collecte::heure_locale("2026-11-28T23:30:00.000Z", 90), "2026-11-29 01:00:00", "changement de jour");
        egal(collecte::heure_locale("n'importe quoi", 0), "", "heure illisible");
        egal(collecte::heure_locale("2026-11-28T11:20:55.123Z", 60, 600.4), "2026-11-28 12:30:55", "téléphone en avance de 10 min");
        egal(collecte::heure_locale("2026-11-28T11:20:55.123Z", 60, -90), "2026-11-28 12:19:25", "téléphone en retard de 90 s");
    }
}

int main()
{
    tests_chronologie();
    tests_plan();
    return bilan();
}
