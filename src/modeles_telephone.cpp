// Lache mon Android ! - Modèles de téléphone reconnus (photo affichée dans l'interface)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "modeles_telephone.h"

#include <cctype>

#include "langue.h"
#include "outils.h" // minuscules

const std::vector<ModeleTel> CATALOGUE = {
    // Silhouette générique : accueil (aucun téléphone connecté) et modèle non reconnu
    {a_traduire("Téléphone non reconnu"), "telephone_non_reconnu.png", {}}, // traduit à l'affichage
    {"Ulefone Armor 22",   "telephone.bmp",   {"armor 22"}},
    {"Google Pixel 6",     "pixel_6.bmp",     {"pixel 6"}},
    {"Google Pixel 11",    "pixel_11.bmp",    {"pixel 11"}},
    {"Samsung Galaxy S26", "galaxy_s26.bmp",  {"galaxy s26"}},
    // ro.product.model = « FP5 » (empreinte du build : Fairphone/FP5/FP5:...)
    {"Fairphone 5",        "fairphone_5.png", {"fairphone 5", "fp5"}},
    {"Fairphone 6",        "fairphone_6.png", {"fairphone 6", "fp6"}},
    // Samsung : ro.product.model est un code (SM-…) ; le nom « Galaxy … » vient de device_name,
    // que l'utilisateur peut renommer : le code reste reconnu (variantes 4G / 5G / Plus / Ultra)
    {"Samsung Galaxy S10", "galaxy_s10.png",  {"galaxy s10", "sm-g973"}},
    {"Samsung Galaxy S23", "galaxy_s23.png",  {"galaxy s23", "sm-s911", "sm-s916", "sm-s918"}},
    {"Samsung Galaxy S24", "galaxy_s24.png",  {"galaxy s24", "sm-s921", "sm-s926", "sm-s928"}},
    {"Samsung Galaxy A12", "galaxy_a12.png",  {"galaxy a12", "sm-a125", "sm-a127"}},
    {"Samsung Galaxy A13", "galaxy_a13.png",  {"galaxy a13", "sm-a135", "sm-a136", "sm-a137"}},
    {"Samsung Galaxy A14", "galaxy_a14.png",  {"galaxy a14", "sm-a145", "sm-a146"}},
    {"Google Pixel 9",     "pixel_9.png",     {"pixel 9"}},
    {"Honor 200",          "honor_200.png",   {"honor 200"}},
    {"OnePlus 7",          "oneplus_7.png",   {"oneplus 7"}},
    // ro.product.model = « POCOPHONE F1 »
    {"Xiaomi Poco F1",     "poco_f1.png",     {"poco f1", "pocophone f1"}},
    {"Xiaomi Redmi Note 13", "redmi_note_13.png", {"redmi note 13"}},
    {"Xiaomi Redmi Note 14", "redmi_note_14.png", {"redmi note 14"}},
    {"realme 14",          "realme_14.png",   {"realme 14"}},
    {"realme C75",         "realme_c75.png",  {"realme c75"}},
};

bool contient_cle(const std::string& texte, const std::string& cle)
{
    size_t pos = texte.find(cle);
    while (pos != std::string::npos)
    {
        const size_t fin = pos + cle.size();
        if (fin >= texte.size() || !std::isdigit((unsigned char)texte[fin]))
            return true;
        pos = texte.find(cle, pos + 1);
    }
    return false;
}

int trouver_modele(const std::string& fabricant, const std::string& modele, const std::string& nom_commercial)
{
    const std::string texte = minuscules(fabricant + " " + modele + " " + nom_commercial);
    for (size_t i = 0; i < CATALOGUE.size(); ++i)
        for (const char* cle : CATALOGUE[i].cles)
            if (contient_cle(texte, cle))
                return (int)i;
    return 0;
}
