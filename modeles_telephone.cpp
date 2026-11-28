// Lache mon Android ! - Modèles de téléphone reconnus (photo affichée dans l'interface)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "modeles_telephone.h"

#include <cctype>

#include "outils.h" // minuscules

const std::vector<ModeleTel> CATALOGUE = {
    {"Ulefone Armor 22",   "telephone.bmp",   {"armor 22"}},
    {"Google Pixel 6",     "pixel_6.bmp",     {"pixel 6"}},
    {"Google Pixel 11",    "pixel_11.bmp",    {"pixel 11"}},
    {"Samsung Galaxy S26", "galaxy_s26.bmp",  {"galaxy s26"}},
    // ro.product.model = « FP5 » (empreinte du build : Fairphone/FP5/FP5:...)
    {"Fairphone 5",        "fairphone_5.png", {"fairphone 5", "fp5"}},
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
