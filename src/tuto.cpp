// Lache mon Android ! - Tutoriel de connexion (contenu des étapes)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "tuto.h"

#include "langue.h"

#include <algorithm>
#include <cmath>
#include <cstdio>

// Guillemets « » collés à leur texte par des espaces insécables : jamais coupés en fin de ligne

namespace tuto
{
    namespace
    {
        // Moments de la vidéo (secondes)
        constexpr float A_PROPOS    = 6.0f;  // « À propos du téléphone » visible en bas de Paramètres
        constexpr float SYSTEME     = 7.5f;  // ouverture de Système
        constexpr float OPTIONS     = 10.0f; // ouverture des options pour les développeurs
        constexpr float DEBOGAGE    = 15.0f; // rubrique Débogage atteinte, ouverture de Débogage sans fil
        constexpr float USB_VISIBLE = 14.0f; // interrupteur « Débogage USB » à l'écran
        constexpr float FIN         = 19.9f; // débogage sans fil activé

        const Etape ETAPE_SYSTEME = {
            a_traduire("Ouvre « Système »"),
            a_traduire("Dans les Paramètres du téléphone, descends jusqu'à « Système » et touche-le."),
            0.0f, SYSTEME };

        const Etape ETAPE_OPTIONS = {
            a_traduire("Ouvre les options pour les développeurs"),
            a_traduire("Dans « Système », touche « Options pour les développeurs ». Si cette entrée n'apparaît "
            "pas, les options ne sont pas encore activées : reviens à la première étape."),
            SYSTEME, OPTIONS };

        const std::vector<Etape> SANS_FIL_ETAPES = {
            { a_traduire("Avant de commencer"),
              a_traduire("Le téléphone et ce PC doivent être connectés au même réseau Wi-Fi. Le débogage sans "
              "fil demande Android 11 ou plus récent ; sinon, suis le tutoriel USB.\n\n"
              "Active d'abord les options pour les développeurs : Paramètres > À propos du téléphone, "
              "puis touche 7 fois « Numéro de build » (ton code de déverrouillage est demandé). "
              "L'emplacement exact varie selon la marque.\n\n"
              "N'examine que ton propre téléphone, ou celui d'une personne qui t'a donné son accord."),
              A_PROPOS, A_PROPOS },
            ETAPE_SYSTEME,
            ETAPE_OPTIONS,
            { a_traduire("Descends jusqu'à « Débogage »"),
              a_traduire("Fais défiler la liste jusqu'à la rubrique « Débogage »."),
              OPTIONS, DEBOGAGE },
            { a_traduire("Active le débogage sans fil"),
              a_traduire("Touche le texte « Débogage sans fil » (pas seulement l'interrupteur) pour ouvrir sa "
              "page, puis active « Utiliser le débogage sans fil ». Si le téléphone demande "
              "d'autoriser le débogage sur ce réseau, touche « Autoriser »."),
              DEBOGAGE, FIN },
            { a_traduire("Recopie l'adresse IP"),
              a_traduire("Sur cette même page, l'adresse s'affiche sous « Adresse IP et port », par exemple "
              "192.168.1.42:37123.\n\nDans le champ « Adresse IP » du programme, écris seulement "
              "la partie avant les deux points (192.168.1.42)."),
              FIN, FIN },
            { a_traduire("Associe ce PC (la première fois)"),
              a_traduire("Sur le téléphone, touche « Associer l'appareil avec un code d'association ».\n\n"
              "Dans le programme, clique sur « Associer ce PC » et recopie le code à 6 chiffres. "
              "Le port d'association est trouvé tout seul. Une fois associé, la connexion se fait "
              "automatiquement."),
              FIN, FIN },
            { a_traduire("Connecte-toi"),
              a_traduire("Les fois suivantes, l'association n'est plus nécessaire : écris l'adresse IP, "
              "clique sur « Découverte automatique » pour trouver le port (ou recopie celui affiché "
              "après les deux points), puis sur « Se connecter »."),
              FIN, FIN },
        };

        const std::vector<Etape> USB_ETAPES = {
            { a_traduire("Avant de commencer"),
              a_traduire("Il faut un câble USB qui transfère les données : certains câbles ne font que "
              "charger.\n\n"
              "Active d'abord les options pour les développeurs : Paramètres > À propos du téléphone, "
              "puis touche 7 fois « Numéro de build » (ton code de déverrouillage est demandé). "
              "L'emplacement exact varie selon la marque.\n\n"
              "N'examine que ton propre téléphone, ou celui d'une personne qui t'a donné son accord."),
              A_PROPOS, A_PROPOS },
            ETAPE_SYSTEME,
            ETAPE_OPTIONS,
            { a_traduire("Active « Débogage USB »"),
              a_traduire("Fais défiler la liste jusqu'à la rubrique « Débogage » et active l'interrupteur "
              "« Débogage USB ». Confirme avec « OK » si le téléphone le demande."),
              OPTIONS, DEBOGAGE },
            { a_traduire("Branche le téléphone et autorise ce PC"),
              a_traduire("Branche le câble, téléphone déverrouillé. Le téléphone demande « Autoriser le "
              "débogage USB ? » : coche « Toujours autoriser sur cet ordinateur » s'il s'agit de "
              "ton PC, puis touche « Autoriser ».\n\nSi rien n'apparaît, débranche puis rebranche "
              "le câble."),
              USB_VISIBLE, USB_VISIBLE },
            { a_traduire("Connecte-toi"),
              a_traduire("Dans le programme, clique sur « Connexion USB » en haut à droite, choisis ton "
              "téléphone dans la liste, puis « Se connecter »."),
              USB_VISIBLE, USB_VISIBLE },
        };
    }

    const std::vector<Etape>& etapes(Mode mode)
    {
        return mode == USB ? USB_ETAPES : SANS_FIL_ETAPES;
    }

    int image_a(const Etape& e, double temps, int nb_images)
    {
        if (nb_images <= 0 || e.debut < 0.0f)
            return -1;
        const int premiere = std::min((int)std::floor(e.debut * IMAGES_PAR_SECONDE), nb_images - 1);
        const int derniere = std::clamp((int)std::ceil(e.fin * IMAGES_PAR_SECONDE) - 1, premiere, nb_images - 1);
        const int longueur = derniere - premiere + 1;
        if (longueur == 1 || !(temps > 0.0) || !std::isfinite(temps)) // image fixe, ou temps invalide
            return premiere;
        const long long n = (long long)(temps * IMAGES_PAR_SECONDE) % (longueur + IMAGES_PAUSE);
        return premiere + (int)std::min<long long>(n, longueur - 1);
    }

    std::string nom_image(int index)
    {
        char nom[32];
        std::snprintf(nom, sizeof(nom), "image_%03d.jpg", index + 1);
        return nom;
    }
}
