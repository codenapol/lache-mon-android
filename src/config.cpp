// Lache mon Android ! - Fichier de configuration (langue choisie au premier démarrage)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "config.h"
#include "outils.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace config
{

fs::path fichier()
{
    return dossier_configuration() / "lache_mon_android" / "config";
}

std::optional<Langue> langue_dans(const std::string& contenu)
{
    std::optional<Langue> trouvee;
    std::istringstream lignes(contenu);
    std::string ligne;
    while (std::getline(lignes, ligne))
    {
        ligne = nettoyer(ligne);
        const size_t egal = ligne.find('=');
        if (ligne.empty() || ligne[0] == '#' || egal == std::string::npos)
            continue;
        if (nettoyer(ligne.substr(0, egal)) != "langue")
            continue; // autre clé : ignorée (versions futures)
        const std::string valeur = minuscules(nettoyer(ligne.substr(egal + 1)));
        if (valeur == "fr")
            trouvee = Langue::FR;
        else if (valeur == "en")
            trouvee = Langue::EN;
        else
            trouvee.reset(); // valeur inconnue : on redemandera
    }
    return trouvee;
}

std::optional<Langue> lire_langue()
{
    std::error_code ec;
    if (!fs::is_regular_file(fichier(), ec))
        return std::nullopt;
    return langue_dans(lire_fichier(fichier()));
}

bool enregistrer_langue(Langue langue, std::string& erreur)
{
    const fs::path chemin = fichier();
    std::error_code ec;
    fs::create_directories(chemin.parent_path(), ec);
    if (ec)
    {
        erreur = "Impossible de créer " + chemin.parent_path().string() + " : " + ec.message();
        return false;
    }
    ::chmod(chemin.parent_path().c_str(), 0700);

    const fs::path temporaire = chemin.string() + ".tmp";
    ::unlink(temporaire.c_str()); // reste d'un enregistrement interrompu
    const std::string contenu = "# Lache mon Android ! (supprime ce fichier pour choisir à nouveau la langue)\n"
                                "langue=" + std::string(code_langue(langue)) + "\n";
    if (!ecrire_fichier_exclusif(temporaire, contenu, erreur))
        return false;
    if (std::rename(temporaire.c_str(), chemin.c_str()) != 0)
    {
        erreur = "Impossible d'enregistrer " + chemin.string() + " : " + std::strerror(errno);
        ::unlink(temporaire.c_str());
        return false;
    }
    return true;
}

}
