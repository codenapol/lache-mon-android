// Lache mon Android ! - Génération du rapport complet et de son dossier de preuve
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "generation.h"

#include "dossier_preuve.h"
#include "horodatage.h"
#include "outils.h"
#include "rapport.h"

#include <chrono>
#include <iostream>
#include <unistd.h> // access

namespace fs = std::filesystem;

namespace generation
{
    bool verifier(const Demande& d, std::string& erreur)
    {
        if (!rapport_complet::saisie_valide(d.saisie, erreur))
            return false;
        if (!acquisition::cible_valide(d.cible))
        {
            erreur = "Aucun téléphone connecté.";
            return false;
        }
        std::error_code ec;
        if (d.destination.empty() || !fs::is_directory(d.destination, ec) || ::access(d.destination.c_str(), W_OK) != 0)
        {
            erreur = "Le dossier de destination n'existe pas ou n'est pas accessible en écriture.";
            return false;
        }
        if (d.horodater && !horodatage::url_valide(d.url_horodatage))
        {
            erreur = "Adresse du serveur d'horodatage invalide (http:// ou https://).";
            return false;
        }
        return true;
    }

    Bilan generer(const Demande& d, const std::function<void(const std::string&)>& progres)
    {
        Bilan b;
        auto dire = [&](const std::string& t) { if (progres) progres(t); };
        if (!verifier(d, b.erreur))
            return b;

        // 1. Collecte (lecture seule, journalisée)
        collecte::Resultat r = collecte::collecter(d.cible, d.options, progres);
        if (!r.erreur.empty())
        {
            b.erreur = r.erreur;
            return b;
        }

        // 2. Dossier de preuve : sorties brutes et fichiers au format d'androidqf
        dire("Écriture du dossier de preuve");
        dossier_preuve::Dossier dossier;
        const std::string nom = dossier_preuve::nom_dossier(d.saisie.reference, r.debut_utc);
        if (!dossier.creer(d.destination, nom, b.erreur))
            return b;
        b.dossier = dossier.chemin();
        for (const acquisition::EntreeJournal& e : r.journal.entrees())
        {
            if (e.refusee)
                continue;
            const std::string fichier = dossier_preuve::fichier_entree(e);
            if (!dossier.ajouter(fichier, e.sortie, "sortie brute : " + e.ligne, b.erreur))
                return b;
        }
        const std::string uuid = dossier_preuve::nouvel_uuid();
        if (!dossier.ajouter("mounts.json", dossier_preuve::liste_json(r.lignes_mount), "partitions montées (format androidqf)", b.erreur) ||
            !dossier.ajouter("root_binaries.json", dossier_preuve::liste_json(r.binaires_root), "programmes de root trouvés (format androidqf)", b.erreur) ||
            !dossier.ajouter("packages.json", dossier_preuve::packages_json(r), "applis installées (format androidqf, lisible par MVT)", b.erreur) ||
            !dossier.ajouter("acquisition.json", dossier_preuve::acquisition_json(r, uuid, d.version_programme),
                             "journal d'acquisition complet (heures UTC, codes, SHA-256)", b.erreur) ||
            !dossier.ajouter("command.log", dossier_preuve::command_log(r), "journal d'acquisition lisible", b.erreur))
            return b;

        // 3. Rapports (ils listent les annexes déjà écrites et leurs empreintes)
        dire("Rédaction du rapport");
        rapport_complet::Contexte c;
        c.collecte = &r;
        c.saisie = d.saisie;
        c.annexes = dossier.fichiers();
        c.nom_dossier = nom;
        c.horodatage = d.horodater
            ? "demandé au serveur " + d.url_horodatage + " après la rédaction de ce rapport (jeton RFC 3161 : hashes.csv.tsr ; "
              "en cas d'échec, l'heure système du PC est notée dans horodatage.txt, sans valeur certifiée)"
            : "aucun serveur d'horodatage choisi : l'heure système du PC est notée dans horodatage.txt, sans valeur certifiée";
        c.actions_session = d.actions_session;
        c.version_programme = d.version_programme;
        c.date_redaction_utc = acquisition::heure_utc(std::chrono::system_clock::now());
        const Rapport rp = rapport_complet::construire(c);
        if (!dossier.ajouter("rapport_complet.html", rapport::en_html(rp), "rapport complet (HTML)", b.erreur) ||
            !dossier.ajouter("rapport_complet.pdf", rapport::en_pdf(rp), "rapport complet (PDF)", b.erreur) ||
            !dossier.fermer(b.erreur))
            return b;
        b.sha256_hashes = dossier.sha256_hashes();

        // 4. Horodatage de hashes.csv (seule son empreinte part sur Internet, et seulement si demandé)
        std::string note = "Horodatage du dossier de preuve " + nom + "\n"
                           "Fichier horodaté : hashes.csv\nSHA-256 de hashes.csv : " + b.sha256_hashes + "\n";
        std::string jeton; // jeton reçu dont la signature n'a pas pu être vérifiée ("" sinon)
        if (d.horodater)
        {
            dire("Horodatage auprès de " + d.url_horodatage);
            std::string nonce, erreur;
            const std::string tsq = horodatage::requete(b.sha256_hashes, nonce);
            std::string reponse;
            if (tsq.empty())
                erreur = "requête d'horodatage impossible à préparer";
            else if (ecrire_fichier_exclusif(b.dossier / "hashes.csv.tsq", tsq, erreur) &&
                     horodatage::envoyer(d.url_horodatage, b.dossier / "hashes.csv.tsq", b.dossier / "hashes.csv.tsr",
                                         reponse, erreur))
            {
                const horodatage::Jeton j = horodatage::lire_reponse(reponse, b.sha256_hashes, nonce);
                if (j.valide())
                {
                    // Certifié seulement si la signature est vérifiée par une autorité reconnue du système
                    std::string erreur_signature;
                    b.horodatage_certifie = horodatage::verifier_signature(reponse, tsq, "", erreur_signature);
                    const std::string description = "jeton RFC 3161 du " + j.heure + " (serveur " + d.url_horodatage + ")";
                    note += "Méthode : RFC 3161\nServeur : " + d.url_horodatage + "\nHeure du jeton (genTime) : " + j.heure +
                            "\nNuméro du jeton : " + j.numero_serie + "\nPolitique : " + j.politique +
                            (j.autorite.empty() ? "" : "\nAutorité : " + j.autorite) +
                            "\nSignature : " + (b.horodatage_certifie
                                                    ? "vérifiée (autorité reconnue par les certificats du système)"
                                                    : "NON VÉRIFIÉE par le programme (" + erreur_signature + ")") +
                            "\nFichiers : hashes.csv.tsq (requête), hashes.csv.tsr (jeton)\n"
                            "Vérification : openssl ts -verify -data hashes.csv -in hashes.csv.tsr -CAfile <certificats de l'autorité>\n";
                    if (b.horodatage_certifie)
                        b.horodatage = description;
                    else
                    {
                        jeton = description + ", signature non vérifiée";
                        b.avertissements.push_back("Jeton d'horodatage reçu, mais " + erreur_signature +
                                                   ". Il est gardé sans être présenté comme certifié ; l'heure système du PC est notée en plus.");
                    }
                }
                else
                    erreur = j.erreur;
            }
            if (!b.horodatage_certifie && jeton.empty())
                b.avertissements.push_back("Horodatage RFC 3161 échoué : " + erreur + ". L'heure système du PC a été notée à la place.");
        }
        if (!b.horodatage_certifie)
        {
            const std::string maintenant = acquisition::heure_utc(std::chrono::system_clock::now());
            b.horodatage = (jeton.empty() ? "" : jeton + " ; ") + "heure système du PC, " + maintenant + " (non certifiée)";
            note += std::string(jeton.empty() ? "Méthode" : "Méthode complémentaire") + " : heure système du PC (NON CERTIFIÉE : elle dépend du réglage de l'horloge du PC)\n"
                    "Heure : " + maintenant + "\n";
        }
        std::string erreur;
        if (!ecrire_fichier_exclusif(b.dossier / "horodatage.txt", note, erreur))
            b.avertissements.push_back(erreur);

        if (r.interrompue || !r.present_a_la_fin || r.journal.incompletes())
            b.avertissements.push_back("Collecte incomplète : le rapport le signale.");
        std::clog << "[RAPPORT] Rapport complet : " << b.dossier.string() << std::endl;
        dire("Terminé");
        b.reussi = true;
        return b;
    }
}
