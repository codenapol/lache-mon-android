// Lache mon Android ! - Contenu du rapport complet (rapport d'examen pour un expert ou une plainte)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Structure inspirée des bonnes pratiques (ACPO, NIST SP 800-101, SWGDE, ISO/IEC 27037) :
// identification, cadre, appareil, chaîne de possession, méthode, constatations séparées de
// l'interprétation, limites, actions ayant modifié l'appareil, intégrité, signatures.
// Rien d'affichage ici : on produit un Rapport (rapport.h), écrit ensuite en HTML et en PDF.

#include "collecte.h"
#include "dossier_preuve.h"
#include "rapport.h"

#include <string>
#include <vector>

namespace rapport_complet
{
    // Base légale de la liberté de la preuve, en un seul endroit : l'article 427 du code de
    // procédure pénale sera abrogé le 1er janvier 2029 (refonte du code), à mettre à jour ici.
    extern const char* const REFERENCE_LIBERTE_PREUVE;

    struct Possession
    {
        std::string date;   // saisie libre (« 28/11/2026 08:55 »)
        std::string de, a, motif;
    };

    // Ce que l'examinateur saisit dans l'interface
    struct Saisie
    {
        std::string examinateur;      // nom, prénom
        std::string qualite;          // fonction, organisme
        std::string demandeur;        // « la/le titulaire », avocat, association...
        std::string reference;        // numéro de dossier (validé par dossier_preuve::reference_valide)
        std::string objet;            // objet de l'examen
        std::string lieu;             // lieu de l'examen
        bool        consentement = false;      // consentement écrit de la/du titulaire
        std::string date_consentement;
        bool        telephone_du_demandeur = false; // le téléphone est celui de la personne qui demande l'examen
        bool        independance = false;      // l'examinateur déclare n'avoir aucun lien avec les parties
        std::string etat_reception;            // état du téléphone à la réception
        std::string imei_manuel;               // relevé par *#06# si non lisible
        std::vector<Possession> possession;
        bool        debogage_active_pour_examen = false; // débogage activé par la/le titulaire pour l'examen
        std::string version = "1.0";
        std::string remplace;                  // référence et version remplacées (procédure de correction)
    };

    struct Contexte
    {
        const collecte::Resultat* collecte = nullptr;
        Saisie saisie;
        std::vector<dossier_preuve::Fichier> annexes; // fichiers déjà écrits dans le dossier de preuve
        std::string nom_dossier;
        std::string horodatage;          // ce qui est prévu : « RFC 3161 (serveur ...) » ou « heure système »
        std::vector<std::string> actions_session; // actions faites sur le téléphone pendant la session
        std::string version_programme;
        std::string date_redaction_utc;  // « 2026-11-28T10:00:00.000Z »
    };

    // Saisie suffisante pour produire le rapport ? `erreur` explique ce qui manque.
    bool saisie_valide(const Saisie& s, std::string& erreur);

    Rapport construire(const Contexte& c);

    // « 2026-11-28T10:00:00.123Z » → « 28/11/2026 10:00:00 UTC » ; « 2026-11-27 09:27:21 » → « 27/11/2026 09:27:21 »
    std::string date_lisible(const std::string& iso);
}
