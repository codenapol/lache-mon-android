// Lache mon Android ! - Tests du dossier de preuve (dossier_preuve.cpp) et de l'écriture exclusive (outils.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test
// Les fichiers sont écrits dans un dossier temporaire neuf, supprimé à la fin.

#include "../src/dossier_preuve.h"
#include "../src/empreinte.h"
#include "../src/outils.h"
#include "outils_test.h"

#include <cstdlib>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace
{
    unsigned droits(const fs::path& p)
    {
        struct stat s{};
        lstat(p.c_str(), &s);
        return s.st_mode & 0777;
    }

    void tests_noms()
    {
        verifier(dossier_preuve::nom_valide("getprop.txt"), "nom simple");
        verifier(dossier_preuve::nom_valide("commandes/41.txt"), "sous-dossier commandes");
        verifier(!dossier_preuve::nom_valide("../x"), "remontée refusée");
        verifier(!dossier_preuve::nom_valide("/etc/passwd"), "chemin absolu refusé");
        verifier(!dossier_preuve::nom_valide("autre/x.txt"), "autre sous-dossier refusé");
        verifier(!dossier_preuve::nom_valide(".cache"), "fichier caché refusé");
        verifier(!dossier_preuve::nom_valide("commandes/"), "nom vide refusé");
        verifier(!dossier_preuve::nom_valide("a b.txt"), "espace refusé");

        verifier(dossier_preuve::reference_valide("LMA-2026/0042"), "référence valide");
        verifier(!dossier_preuve::reference_valide(""), "référence vide");
        verifier(!dossier_preuve::reference_valide("a;b"), "référence avec ;");
        verifier(!dossier_preuve::reference_valide(std::string(41, 'a')), "référence trop longue");
        egal(dossier_preuve::nom_dossier("LMA-2026/0042", "2026-11-28T11:20:55.123Z"), "LMA_LMA-2026-0042_20261128T112055Z",
             "nom du dossier");
    }

    void tests_formats()
    {
        egal(dossier_preuve::echapper_json(std::string("a\"b\\c\nd\x01\0e", 10)), "a\\\"b\\\\c\\nd\\u0001\\u0000e", "JSON échappé");
        std::vector<dossier_preuve::Fichier> f = {{"getprop.txt", "aa", 1, ""}, {"un,nom.txt", "bb", 2, ""}};
        egal(dossier_preuve::hashes_csv(f), "getprop.txt,aa\n\"un,nom.txt\",bb\n", "hashes.csv comme androidqf (sans en-tête)");
        egal(dossier_preuve::liste_json({"a \"b\"", "c"}), "[\n \"a \\\"b\\\"\",\n \"c\"\n]\n", "liste JSON");
        egal(dossier_preuve::liste_json({}), "[]\n", "liste JSON vide");
        const std::string uuid = dossier_preuve::nouvel_uuid();
        verifier(uuid.size() == 36 && uuid[14] == '4', "UUID version 4");

        collecte::Resultat r;
        r.liste_paquets.paquets.push_back({"com.x", "/data/app/x/base.apk", "null", 10100});
        r.sha256_apk.push_back({"abcd", "/data/app/x/base.apk"});
        r.tiers = {"com.x"};
        const std::string p = dossier_preuve::packages_json(r);
        verifier(contient(p, "\"name\": \"com.x\"") && contient(p, "\"sha256\": \"abcd\"") &&
                 contient(p, "\"installer\": \"null\"") && contient(p, "\"third_party\": true") &&
                 contient(p, "\"system\": false"), "packages.json lisible par MVT");

        r.journal = acquisition::Journal("1.2.3.4:5555", [](const std::string&)
        {
            ResultatCommande c;
            c.sortie = "14\n";
            c.marqueur_recu = true;
            c.code_retour = 0;
            return c;
        });
        r.journal.executer("shell getprop ro.build.version.release").fichier = "version.txt";
        r.journal.executer("shell pm uninstall com.x");
        r.debut_utc = "2026-11-28T11:20:55.123Z";
        const std::string a = dossier_preuve::acquisition_json(r, uuid, "0.1.6");
        verifier(contient(a, "\"started\": \"2026-11-28T11:20:55.123Z\""), "acquisition.json : started");
        verifier(contient(a, "\"file\": \"version.txt\"") && contient(a, "\"file\": null"), "fichier de chaque commande");
        verifier(contient(a, "\"refused\": true"), "commande refusée notée");
        verifier(!contient(a, "1.2.3.4"), "pas d'IP dans acquisition.json");
        const std::string l = dossier_preuve::command_log(r);
        verifier(contient(l, "REFUSEE") && !contient(l, "1.2.3.4"), "command.log sans IP");
        egal(dossier_preuve::fichier_entree(r.journal.entrees()[1]), "commandes/2.txt", "annexe par défaut");
    }

    void tests_disque()
    {
        char modele[] = "/tmp/test_lma_XXXXXX";
        const char* temp = mkdtemp(modele);
        verifier(temp != nullptr, "dossier temporaire");
        if (!temp)
            return;
        const fs::path base = temp;
        std::string erreur;

        verifier(ecrire_fichier_exclusif(base / "a.txt", std::string("x\0y", 3), erreur), "écriture exclusive");
        egal(droits(base / "a.txt"), 0600u, "0600 dès la création");
        egal(lire_fichier(base / "a.txt").size(), (size_t)3, "octets exacts");
        verifier(!ecrire_fichier_exclusif(base / "a.txt", "autre", erreur), "jamais d'écrasement");
        egal(lire_fichier(base / "a.txt").size(), (size_t)3, "contenu intact");
        fs::create_symlink(base / "a.txt", base / "lien.txt");
        verifier(!ecrire_fichier_exclusif(base / "lien.txt", "x", erreur), "lien refusé");

        verifier(creer_dossier_exclusif(base / "d", erreur), "dossier créé");
        egal(droits(base / "d"), 0700u, "dossier en 0700");
        verifier(!creer_dossier_exclusif(base / "d", erreur), "dossier existant refusé");

        dossier_preuve::Dossier d;
        verifier(!d.creer(base / "absent", "LMA_x", erreur), "parent absent refusé");
        verifier(d.creer(base, "LMA_x", erreur), "dossier de preuve créé");
        egal(droits(base / "LMA_x"), 0700u, "dossier de preuve en 0700");
        verifier(d.ajouter("getprop.txt", "abc", "essai", erreur), "ajout");
        verifier(d.ajouter("commandes/3.txt", "", "vide", erreur), "ajout dans commandes/");
        verifier(!d.ajouter("../evasion.txt", "x", "", erreur), "nom dangereux refusé");
        verifier(!d.ajouter("hashes.csv", "x", "", erreur), "hashes.csv réservé");
        verifier(!d.ajouter("getprop.txt", "autre", "", erreur), "pas de doublon");
        verifier(d.fermer(erreur), "fermeture");
        const std::string csv = lire_fichier(base / "LMA_x" / "hashes.csv");
        egal(csv, "getprop.txt," + empreinte::sha256("abc") + "\ncommandes/3.txt," + empreinte::sha256("") + "\n", "hashes.csv");
        egal(d.sha256_hashes(), empreinte::sha256(csv), "empreinte de hashes.csv");
        egal(droits(base / "LMA_x" / "hashes.csv"), 0600u, "hashes.csv en 0600");
        verifier(!d.ajouter("tard.txt", "x", "", erreur), "plus d'ajout après fermeture");
        verifier(!d.creer(base, "LMA_x", erreur), "dossier existant jamais réutilisé");

        std::error_code ec;
        fs::remove_all(base, ec);
    }
}

int main()
{
    tests_noms();
    tests_formats();
    tests_disque();
    return bilan();
}
