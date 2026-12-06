// Lache mon Android ! - Tests de la reconnaissance des modèles (modeles_telephone.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test

#include "../src/modeles_telephone.h"
#include "outils_test.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>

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

    // Largeur et hauteur lues dans l'en-tête de l'image (PNG ou BMP) ; {0, 0} si illisible
    std::pair<long, long> dimensions(const std::string& chemin)
    {
        std::ifstream f(chemin, std::ios::binary);
        unsigned char e[26] = {};
        if (!f.read(reinterpret_cast<char*>(e), sizeof(e)))
            return {0, 0};
        auto gros_boutiste = [&](int i) { return (long)e[i] << 24 | (long)e[i + 1] << 16 | (long)e[i + 2] << 8 | (long)e[i + 3]; };
        auto petit_boutiste = [&](int i) { return (long)(int32_t)((uint32_t)e[i] | (uint32_t)e[i + 1] << 8 |
                                                                  (uint32_t)e[i + 2] << 16 | (uint32_t)e[i + 3] << 24); };
        if (e[0] == 0x89 && e[1] == 'P' && e[2] == 'N' && e[3] == 'G')
            return {gros_boutiste(16), gros_boutiste(20)};
        if (e[0] == 'B' && e[1] == 'M')
        {
            const long h = petit_boutiste(22); // négative : image enregistrée de haut en bas
            return {petit_boutiste(18), h < 0 ? -h : h};
        }
        return {0, 0};
    }

    void tests_catalogue()
    {
        egal(std::string(CATALOGUE[0].nom), "Téléphone non reconnu", "silhouette générique en premier");
        verifier(CATALOGUE[0].cles.empty(), "silhouette générique : aucune clé");
        verifier(index_de("Fairphone 5") > 0, "Fairphone 5 dans le catalogue");
        // Chaque photo du catalogue existe dans le dossier (lancé depuis la racine par make test)
        for (const ModeleTel& m : CATALOGUE)
        {
            const std::string chemin = std::string("photo de telephone/") + m.fichier;
            verifier(std::filesystem::exists(chemin), std::string("photo présente : ") + m.fichier);
            // Photo affichée réduite à la taille de la zone : inutile (et coûteux en mémoire) d'aller au-delà
            const auto [l, h] = dimensions(chemin);
            verifier(l > 0 && h > 0 && l <= 1000 && h <= 1000,
                     std::string("dimensions raisonnables : ") + m.fichier + " (" + std::to_string(l) + "x" +
                     std::to_string(h) + ")");
        }

        // Chaque modèle est reconnu par son propre nom : aucune clé n'en capture une autre
        for (size_t i = 1; i < CATALOGUE.size(); ++i)
            egal(trouver_modele("", "", CATALOGUE[i].nom), (int)i, std::string("reconnu par son nom : ") + CATALOGUE[i].nom);
    }

    // Propriétés telles qu'un vrai téléphone les renvoie : ro.product.manufacturer, ro.product.model,
    // puis le nom commercial (ro.product.marketname, sinon « settings get global device_name »)
    void tests_nouveaux_modeles()
    {
        egal(trouver_modele("Fairphone", "FP6", ""), index_de("Fairphone 6"), "Fairphone FP6");
        egal(trouver_modele("Fairphone", "FP6", "Fairphone 6"), index_de("Fairphone 6"), "Fairphone 6 avec nom");

        egal(trouver_modele("samsung", "SM-G973F", "Galaxy S10"), index_de("Samsung Galaxy S10"), "Galaxy S10");
        egal(trouver_modele("samsung", "SM-G973F", "Téléphone de Léa"), index_de("Samsung Galaxy S10"),
             "Galaxy S10 renommé : reconnu par son code");
        egal(trouver_modele("samsung", "SM-S911B", "Galaxy S23"), index_de("Samsung Galaxy S23"), "Galaxy S23");
        egal(trouver_modele("samsung", "SM-S918B", ""), index_de("Samsung Galaxy S23"), "Galaxy S23 Ultra (code)");
        egal(trouver_modele("samsung", "SM-S921B", "Galaxy S24"), index_de("Samsung Galaxy S24"), "Galaxy S24");
        egal(trouver_modele("samsung", "SM-A125F", "Galaxy A12"), index_de("Samsung Galaxy A12"), "Galaxy A12");
        egal(trouver_modele("samsung", "SM-A135F", "Galaxy A13"), index_de("Samsung Galaxy A13"), "Galaxy A13");
        egal(trouver_modele("samsung", "SM-A136B", ""), index_de("Samsung Galaxy A13"), "Galaxy A13 5G (code)");
        egal(trouver_modele("samsung", "SM-A145R", "Galaxy A14"), index_de("Samsung Galaxy A14"), "Galaxy A14");
        egal(trouver_modele("samsung", "SM-A146P", ""), index_de("Samsung Galaxy A14"), "Galaxy A14 5G (code)");

        egal(trouver_modele("Google", "Pixel 9", ""), index_de("Google Pixel 9"), "Pixel 9");
        egal(trouver_modele("Google", "Pixel 9 Pro XL", ""), index_de("Google Pixel 9"), "Pixel 9 Pro XL");
        egal(trouver_modele("HONOR", "ELI-NX9", "HONOR 200"), index_de("Honor 200"), "Honor 200");
        egal(trouver_modele("OnePlus", "GM1903", "OnePlus 7"), index_de("OnePlus 7"), "OnePlus 7");
        egal(trouver_modele("Xiaomi", "POCOPHONE F1", ""), index_de("Xiaomi Poco F1"), "Pocophone F1");
        egal(trouver_modele("Xiaomi", "23129RAA4G", "Redmi Note 13"), index_de("Xiaomi Redmi Note 13"), "Redmi Note 13");
        egal(trouver_modele("Xiaomi", "24117RN76G", "Redmi Note 14"), index_de("Xiaomi Redmi Note 14"), "Redmi Note 14");
        egal(trouver_modele("realme", "RMX5000", "realme 14"), index_de("realme 14"), "realme 14");
        egal(trouver_modele("realme", "RMX3941", "realme C75"), index_de("realme C75"), "realme C75");

        // Pas de confusion entre modèles voisins
        egal(trouver_modele("Fairphone", "FP60", ""), 0, "FP60 n'est pas un FP6");
        egal(trouver_modele("samsung", "SM-G9730", "Galaxy S100"), 0, "Galaxy S100 : défaut");
        egal(trouver_modele("samsung", "SM-S931B", "Galaxy S25"), 0, "Galaxy S25 : défaut");
        egal(trouver_modele("Google", "Pixel 90", ""), 0, "Pixel 90 : défaut");
        egal(trouver_modele("Xiaomi", "", "Redmi Note 130"), 0, "Redmi Note 130 : défaut");
        egal(trouver_modele("Xiaomi", "", "Redmi Note 12"), 0, "Redmi Note 12 : défaut");
        egal(trouver_modele("OnePlus", "", "OnePlus 70"), 0, "OnePlus 70 : défaut");
        egal(trouver_modele("realme", "", "realme C7"), 0, "realme C7 : défaut");
        egal(trouver_modele("Fairphone", "FP5", ""), index_de("Fairphone 5"), "Fairphone 5 toujours reconnu");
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
        egal(trouver_modele("Ulefone", "Armor 22", ""), index_de("Ulefone Armor 22"), "Armor 22 reconnu");
        egal(trouver_modele("samsung", "SM-A155F", "Galaxy A15"), 0, "Galaxy A15 : non reconnu");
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
    tests_nouveaux_modeles();
    return test::bilan();
}
