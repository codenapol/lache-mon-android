// Lache mon Android ! - Tests de la reconnaissance des modèles (modeles_telephone.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test

#include "../src/modeles_telephone.h"
#include "outils_test.h"

#include <filesystem>
#include <string>

using test::egal;

namespace
{
    int index_de(const std::string& nom)
    {
        for (size_t i = 0; i < CATALOGUE.size(); ++i)
            if (nom == CATALOGUE[i].nom)
                return (int)i;
        return -1;
    }

    void tests_catalogue()
    {
        egal(std::string(CATALOGUE[0].nom), "Ulefone Armor 22", "modèle par défaut en premier");
        verifier(index_de("Fairphone 5") > 0, "Fairphone 5 dans le catalogue");
        // Chaque photo du catalogue existe dans le dossier (lancé depuis la racine par make test)
        for (const ModeleTel& m : CATALOGUE)
            verifier(std::filesystem::exists(std::string("photo de telephone/") + m.fichier),
                     std::string("photo présente : ") + m.fichier);
    }

    void tests_reconnaissance()
    {
        const int fp5 = index_de("Fairphone 5");
        // Propriétés d'un Fairphone 5 : ro.product.manufacturer = Fairphone, ro.product.model = FP5
        egal(trouver_modele("Fairphone", "FP5", ""), fp5, "Fairphone FP5");
        egal(trouver_modele("Fairphone", "FP5", "Fairphone 5"), fp5, "avec nom commercial");
        egal(trouver_modele("", "", "Fairphone 5"), fp5, "nom commercial seul");
        egal(trouver_modele("FAIRPHONE", "fp5", ""), fp5, "majuscules ignorées");
        egal(trouver_modele("Fairphone", "FP5", "\r"), fp5, "retour chariot venant d'adb");

        // Pas de confusion
        egal(trouver_modele("Fairphone", "FP4", ""), 0, "Fairphone 4 : défaut");
        egal(trouver_modele("Fairphone", "FP3", "Fairphone 3"), 0, "Fairphone 3 : défaut");
        egal(trouver_modele("Fairphone", "FP50", ""), 0, "FP50 n'est pas un FP5");
        egal(trouver_modele("", "", "Fairphone 55"), 0, "Fairphone 55 n'est pas un Fairphone 5");

        // Modèles existants inchangés
        egal(trouver_modele("Google", "Pixel 6", ""), index_de("Google Pixel 6"), "Pixel 6");
        egal(trouver_modele("Google", "Pixel 6a", ""), index_de("Google Pixel 6"), "Pixel 6a");
        egal(trouver_modele("Google", "Pixel 60", ""), 0, "Pixel 60 : défaut");
        egal(trouver_modele("samsung", "SM-S931B", "Galaxy S26"), index_de("Samsung Galaxy S26"), "Galaxy S26");
        egal(trouver_modele("Ulefone", "Armor 22", ""), 0, "Armor 22");
        egal(trouver_modele("", "", ""), 0, "téléphone inconnu : défaut");

        verifier(contient_cle("fairphone fp5", "fp5"), "clé en fin de texte");
        verifier(!contient_cle("fp50 fp51", "fp5"), "clé toujours suivie d'un chiffre");
        verifier(contient_cle("fp50 fp5", "fp5"), "seconde occurrence valable");
    }
}

int main()
{
    tests_catalogue();
    tests_reconnaissance();
    return test::bilan();
}
