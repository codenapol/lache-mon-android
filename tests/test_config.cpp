// Lache mon Android ! - Tests du fichier de configuration (config.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test
// XDG_CONFIG_HOME pointe vers un dossier temporaire : la vraie config n'est jamais touchée.

#include "../src/config.h"
#include "../src/outils.h"
#include "outils_test.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>

namespace fs = std::filesystem;
using test::egal;

namespace
{
    bool est(const std::optional<Langue>& l, Langue attendue) { return l && *l == attendue; }

    void tests_lecture()
    {
        verifier(!config::langue_dans(""), "contenu vide : pas de langue");
        verifier(est(config::langue_dans("langue=fr\n"), Langue::FR), "langue=fr");
        verifier(est(config::langue_dans("langue=en"), Langue::EN), "langue=en sans fin de ligne");
        verifier(est(config::langue_dans("# commentaire\n  langue = EN \r\n"), Langue::EN), "espaces, majuscules, CRLF, commentaire");
        verifier(!config::langue_dans("langue=de\n"), "langue inconnue : redemandée");
        verifier(!config::langue_dans("langue=\n"), "langue vide : redemandée");
        verifier(!config::langue_dans("# langue=fr\n"), "ligne commentée ignorée");
        verifier(est(config::langue_dans("autre=1\nlangue=fr\n"), Langue::FR), "autre clé ignorée");
        verifier(!config::langue_dans("langue=fr\nlangue=xx\n"), "la dernière valeur compte");
        verifier(!config::langue_dans(std::string("lang\0ue=fr", 10)), "octet nul : pas de langue");
    }

    void tests_fichier(const fs::path& dossier)
    {
        setenv("XDG_CONFIG_HOME", dossier.c_str(), 1);
        egal(config::fichier(), dossier / "lache_mon_android" / "config", "chemin dans XDG_CONFIG_HOME");
        verifier(!config::lire_langue(), "premier démarrage : pas de fichier, pas de langue");

        std::string erreur;
        verifier(config::enregistrer_langue(Langue::EN, erreur), "enregistrement : " + erreur);
        verifier(est(config::lire_langue(), Langue::EN), "langue relue après enregistrement");
        struct stat st{};
        verifier(::stat(config::fichier().c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "fichier lisible par son seul propriétaire");
        verifier(::stat(config::fichier().parent_path().c_str(), &st) == 0 && (st.st_mode & 0777) == 0700, "dossier 0700");

        verifier(config::enregistrer_langue(Langue::FR, erreur), "réécriture : " + erreur);
        verifier(est(config::lire_langue(), Langue::FR), "langue remplacée");
        verifier(!fs::exists(config::fichier().string() + ".tmp"), "pas de fichier temporaire laissé");

        std::ofstream(config::fichier(), std::ios::trunc) << "langue=klingon\n";
        verifier(!config::lire_langue(), "fichier invalide : redemandée");

        fs::remove(config::fichier());
        fs::create_directory(config::fichier());
        verifier(!config::lire_langue(), "un dossier à la place du fichier : pas de langue");
        verifier(!config::enregistrer_langue(Langue::FR, erreur) && !erreur.empty(), "écriture impossible : erreur décrite");
        fs::remove(config::fichier());

        unsetenv("XDG_CONFIG_HOME");
        setenv("HOME", dossier.c_str(), 1);
        egal(config::fichier(), dossier / ".config" / "lache_mon_android" / "config", "sans XDG_CONFIG_HOME : ~/.config");
    }
}

int main()
{
    tests_lecture();
    char modele[] = "/tmp/test_lma_config_XXXXXX";
    if (const char* temp = mkdtemp(modele))
    {
        tests_fichier(temp);
        std::error_code ec;
        fs::remove_all(temp, ec);
    }
    else
        verifier(false, "dossier temporaire");
    return test::bilan();
}
