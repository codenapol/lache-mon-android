// Lache mon Android ! - Tests du délai maximal des commandes adb (outils.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test
// Un faux « adb » (script shell dans un dossier temporaire, placé en tête du PATH) remplace le vrai :
// aucun téléphone n'est nécessaire.

#include "../src/outils.h"
#include "outils_test.h"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

using test::egal;

namespace
{
    namespace fs = std::filesystem;

    double secondes_depuis(std::chrono::steady_clock::time_point debut)
    {
        return std::chrono::duration<double>(std::chrono::steady_clock::now() - debut).count();
    }

    void tests_borner_adb()
    {
        egal(borner_adb("adb -s 1.2.3.4:5555 shell ls", 120),
             std::string("timeout -k 5 120 adb -s 1.2.3.4:5555 shell ls < /dev/null"), "commande adb bornée");
        egal(borner_adb("adb devices -l", 7), std::string("timeout -k 5 7 adb devices -l < /dev/null"), "délai choisi");
        egal(borner_adb("timeout 30 adb pair 1.2.3.4:5555 123456", 120),
             std::string("timeout 30 adb pair 1.2.3.4:5555 123456"), "déjà bornée : inchangée");
        egal(borner_adb("curl -sSfL https://exemple.org", 120), std::string("curl -sSfL https://exemple.org"),
             "autre programme : inchangée");
        egal(borner_adb("adbx shell", 120), std::string("adbx shell"), "« adbx » n'est pas adb");
        egal(borner_adb("adb", 120), std::string("adb"), "« adb » seul (sans argument) : inchangée");
    }

    // Faux adb : « dormir » ne se termine pas seul, « lire » lit l'entrée standard, sinon affiche ses arguments
    fs::path creer_faux_adb()
    {
        const fs::path dossier = fs::temp_directory_path() /
                                 ("test_outils_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        fs::create_directories(dossier);
        std::ofstream(dossier / "adb") << "#!/bin/sh\n"
                                          "case \"$1\" in\n"
                                          "  dormir) exec sleep 30 ;;\n"
                                          "  sourd) trap '' TERM; exec sleep 30 ;;\n"
                                          "  tue) exit 137 ;;\n"
                                          "  lire) cat; echo fin-lecture ;;\n"
                                          "  *) echo \"arguments: $*\" ;;\n"
                                          "esac\n";
        fs::permissions(dossier / "adb", fs::perms::owner_all);
        const char* chemin = std::getenv("PATH");
        setenv("PATH", (dossier.string() + ":" + (chemin ? chemin : "")).c_str(), 1);
        return dossier;
    }

    void tests_execution(const fs::path& dossier)
    {
        definir_delai_adb(1);

        // Commande normale : rien ne change
        const ResultatCommande normal = executer_resultat("adb echo bonjour");
        egal(nettoyer(normal.sortie), std::string("arguments: echo bonjour"), "sortie du faux adb");
        verifier(normal.complete() && normal.reussie(), "commande normale complète et réussie");
        verifier(!normal.delai_depasse, "pas de délai dépassé");

        // Commande bloquée : arrêtée par le délai, jamais considérée comme complète
        auto debut = std::chrono::steady_clock::now();
        const ResultatCommande bloquee = executer_resultat("adb dormir");
        const double duree = secondes_depuis(debut);
        verifier(duree < 10, "commande bloquée arrêtée par le délai (" + std::to_string(duree) + " s)");
        verifier(bloquee.delai_depasse, "délai dépassé signalé");
        verifier(!bloquee.complete(), "commande arrêtée : incomplète");
        verifier(!bloquee.coupure_adb, "délai dépassé : pas une coupure signalée par adb");

        // Commande qui ignore SIGTERM : tuée par SIGKILL (code 137), c'est bien un délai dépassé
        debut = std::chrono::steady_clock::now();
        const ResultatCommande sourde = executer_resultat("adb sourd");
        verifier(secondes_depuis(debut) < 15, "commande sourde à SIGTERM arrêtée par SIGKILL");
        egal(sourde.code_retour, 137, "SIGKILL : code 137");
        verifier(sourde.delai_depasse, "SIGKILL après le délai : délai dépassé signalé");
        verifier(!sourde.complete() && !sourde.reussie(), "SIGKILL après le délai : jamais complète");

        // Code 137 rendu tout de suite (programme tué sur le téléphone) : pas un délai dépassé
        const ResultatCommande tuee = executer_resultat("adb tue");
        egal(tuee.code_retour, 137, "code 137 transmis");
        verifier(!tuee.delai_depasse && tuee.complete() && !tuee.reussie(), "137 immédiat : complète, en échec, pas de délai");

        // Entrée standard fermée : une commande qui lit stdin ne reste pas bloquée
        debut = std::chrono::steady_clock::now();
        const ResultatCommande lecture = executer_resultat("adb lire");
        verifier(secondes_depuis(debut) < 10 && contient(lecture.sortie, "fin-lecture"), "stdin fermé (< /dev/null)");
        verifier(!lecture.delai_depasse, "lecture de stdin : pas de délai dépassé");

        // L'observateur (journal du rapport complet) reçoit la commande d'origine, sans « timeout »
        std::string vue;
        ResultatCommande vu_binaire;
        observer_commandes([&](const std::string& commande, const ResultatCommande& r, bool binaire,
                               std::chrono::system_clock::time_point, std::chrono::system_clock::time_point)
        {
            vue = commande;
            if (binaire)
                vu_binaire = r;
        });
        executer("adb -s serie shell getprop");
        egal(vue, std::string("adb -s serie shell getprop"), "observateur : commande d'origine");

        // Mode binaire (exec-out) : borné de la même façon
        debut = std::chrono::steady_clock::now();
        executer_binaire("adb dormir exec-out");
        verifier(secondes_depuis(debut) < 10, "commande binaire bloquée arrêtée par le délai");
        verifier(vu_binaire.delai_depasse && !vu_binaire.complete(), "binaire : délai dépassé et incomplète");
        verifier(!vu_binaire.coupure_adb, "binaire : délai dépassé, pas une coupure adb");
        observer_commandes({});

        // Une commande non adb n'est pas bornée
        const ResultatCommande autre = executer_resultat("echo pas-adb");
        verifier(autre.reussie() && contient(autre.sortie, "pas-adb"), "commande non adb inchangée");

        definir_delai_adb(DELAI_ADB_S);
        fs::remove_all(dossier);
    }
}

int main()
{
    tests_borner_adb();
    tests_execution(creer_faux_adb());
    return test::bilan();
}
