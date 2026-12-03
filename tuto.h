// Lache mon Android ! - Tutoriel de connexion (contenu des étapes)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Tutoriel en carrousel : une étape par page, chacune illustrée par un extrait de la vidéo
// d'un téléphone (déjà en mode développeur) qui active le débogage sans fil.
//
// La vidéo est livrée sous forme d'images JPEG dans le dossier tuto/ (à côté de l'exécutable),
// lues par SDL_image : aucune bibliothèque de décodage vidéo n'est nécessaire. Images obtenues par :
//   ffmpeg -i video.mp4 -vf "fps=10,scale=288:-2" -q:v 5 -map_metadata -1
//          -flags +bitexact -fflags +bitexact tuto/image_%03d.jpg   (sur une seule ligne)
//
// Fonctions pures (aucun fichier, aucun affichage) : testables sans interface.

#include <string>
#include <vector>

namespace tuto
{
    constexpr int IMAGES_PAR_SECONDE = 10; // cadence des images du dossier tuto/
    constexpr int IMAGES_PAUSE       = 15; // dernière image d'un extrait tenue 1,5 s avant de reboucler

    enum Mode { SANS_FIL, USB };

    struct Etape
    {
        const char* titre;
        const char* texte;
        // Extrait de la vidéo, en secondes : debut == fin pour une image fixe, debut < 0 pour aucune image
        float debut;
        float fin;
    };

    // Étapes du tutoriel, dans l'ordre (jamais vide)
    const std::vector<Etape>& etapes(Mode mode);

    // Index (à partir de 0) de l'image à afficher `temps` secondes après l'arrivée sur l'étape :
    // l'extrait est joué en boucle. -1 si l'étape n'a pas d'image ou si aucune image n'est chargée.
    int image_a(const Etape& e, double temps, int nb_images);

    // Nom du fichier de l'image d'index `index` (0 -> « image_001.jpg »)
    std::string nom_image(int index);
}
