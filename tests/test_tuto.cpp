// Lache mon Android ! - Tests du tutoriel de connexion (tuto.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test

#include "../src/tuto.h"
#include "outils_test.h"

#include <cmath>
#include <limits>

int main()
{
    using namespace tuto;
    const int NB = 199; // images livrées dans tuto/

    // --- Contenu des étapes ---
    for (Mode mode : {SANS_FIL, USB})
    {
        const std::vector<Etape>& liste = etapes(mode);
        const std::string nom = mode == USB ? "USB" : "sans fil";
        verifier(liste.size() >= 4, nom + " : au moins 4 étapes");
        for (size_t i = 0; i < liste.size(); ++i)
        {
            const Etape& e = liste[i];
            verifier(e.titre && *e.titre && e.texte && *e.texte, nom + " : titre et texte non vides");
            verifier(e.debut < 0.0f || e.fin >= e.debut, nom + " : extrait dans l'ordre");
            verifier(e.debut < 0.0f || image_a(e, 0.0, NB) >= 0, nom + " : image existante");
        }
        // Première étape : options pour les développeurs + rappel du consentement
        verifier(contient(liste[0].texte, "Numéro de build"), nom + " : activation du mode développeur");
        verifier(contient(liste[0].texte, "accord"), nom + " : rappel du consentement");
    }
    bool parle_usb = false, parle_sans_fil = false;
    for (const Etape& e : etapes(USB))
        parle_usb = parle_usb || contient(e.texte, "Débogage USB");
    for (const Etape& e : etapes(SANS_FIL))
        parle_sans_fil = parle_sans_fil || contient(e.texte, "Associer ce PC");
    verifier(parle_usb, "USB : étape « Débogage USB »");
    verifier(parle_sans_fil, "sans fil : étape d'association");

    // --- image_a ---
    const Etape extrait = {"t", "t", 1.0f, 2.0f}; // images 10 à 19
    egal(image_a(extrait, 0.0, NB), 10, "début de l'extrait");
    egal(image_a(extrait, 0.55, NB), 15, "milieu de l'extrait");
    egal(image_a(extrait, 0.99, NB), 19, "dernière image");
    egal(image_a(extrait, 1.5, NB), 19, "dernière image tenue pendant la pause");
    egal(image_a(extrait, (10 + IMAGES_PAUSE) / 10.0, NB), 10, "reboucle après la pause");
    egal(image_a(extrait, -3.0, NB), 10, "temps négatif : début");
    egal(image_a(extrait, std::nan(""), NB), 10, "temps NaN : début");
    egal(image_a(extrait, std::numeric_limits<double>::infinity(), NB), 10, "temps infini : début");
    egal(image_a(extrait, 0.0, 0), -1, "aucune image chargée");

    const Etape fixe = {"t", "t", 6.0f, 6.0f};
    egal(image_a(fixe, 0.0, NB), 60, "image fixe");
    egal(image_a(fixe, 123.4, NB), 60, "image fixe : ne bouge pas");

    const Etape sans_image = {"t", "t", -1.0f, -1.0f};
    egal(image_a(sans_image, 1.0, NB), -1, "étape sans image");

    const Etape trop_loin = {"t", "t", 25.0f, 30.0f};
    egal(image_a(trop_loin, 0.0, NB), NB - 1, "extrait au-delà de la vidéo : dernière image");
    const Etape a_cheval = {"t", "t", 19.0f, 30.0f};
    for (double t = 0.0; t < 5.0; t += 0.05)
    {
        const int i = image_a(a_cheval, t, NB);
        verifier(i >= 190 && i < NB, "extrait coupé par la fin de la vidéo : index valide");
    }

    // --- nom_image ---
    egal(nom_image(0), "image_001.jpg", "première image");
    egal(nom_image(198), "image_199.jpg", "dernière image");

    return bilan();
}
