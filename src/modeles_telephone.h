// Lache mon Android ! - Modèles de téléphone reconnus (photo affichée dans l'interface)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Un modèle = une photo dans "photo de telephone/" + des mots-clés pour le reconnaître.
// Fonctions pures (aucune commande, aucun affichage) : testables sans téléphone.

#include <string>
#include <vector>

struct ModeleTel
{
    const char* nom;     // affiché dans le menu déroulant
    const char* fichier; // image dans "photo de telephone/" (BMP ou PNG, avec transparence)
    std::vector<const char*> cles; // comparés au fabricant / modèle / nom commercial (en minuscules)
};

// Le premier (« Téléphone non reconnu », silhouette générique, sans clé) est utilisé
// tant qu'aucun téléphone n'est connecté et si aucun autre modèle ne correspond
extern const std::vector<ModeleTel> CATALOGUE;

// `cle` apparaît dans `texte` sans être suivie d'un chiffre :
// "pixel 6" reconnaît "pixel 6" et "pixel 6a", mais pas "pixel 60"
bool contient_cle(const std::string& texte, const std::string& cle);

// Index dans CATALOGUE du modèle reconnu d'après les propriétés du téléphone, ou 0 par défaut
int trouver_modele(const std::string& fabricant, const std::string& modele, const std::string& nom_commercial);
