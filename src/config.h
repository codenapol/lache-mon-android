// Lache mon Android ! - Fichier de configuration (langue choisie au premier démarrage)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Fichier texte $XDG_CONFIG_HOME/lache_mon_android/config (sinon ~/.config/...), une clé par ligne :
//     langue=fr      (ou langue=en)
// Pas de fichier, ou pas de langue valide dedans : c'est le premier démarrage, le programme
// demande la langue. Pour changer de langue, modifier ou supprimer ce fichier.

#include "langue.h"

#include <filesystem>
#include <optional>
#include <string>

namespace config
{
    std::filesystem::path fichier();

    // Langue lue dans le contenu d'un fichier de config ; vide si absente ou inconnue
    std::optional<Langue> langue_dans(const std::string& contenu);

    // Langue enregistrée ; vide au premier démarrage (fichier absent, illisible ou invalide)
    std::optional<Langue> lire_langue();

    // Écrit le fichier (0600, dossier 0700) en remplaçant l'ancien d'un coup (fichier temporaire
    // puis renommage). Renvoie false et décrit le problème dans `erreur` en cas d'échec.
    bool enregistrer_langue(Langue langue, std::string& erreur);
}
