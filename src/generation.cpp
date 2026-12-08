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
#include "langue.h"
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
            erreur = tr("Aucun téléphone connecté.");
            return false;
        }
        std::error_code ec;
        if (d.destination.empty() || !fs::is_directory(d.destination, ec) || ::access(d.destination.c_str(), W_OK) != 0)
        {
            erreur = tr("Le dossier de destination n'existe pas ou n'est pas accessible en écriture.");
            return false;
        }
        if (d.horodater && !horodatage::url_valide(d.url_horodatage))
        {
            erreur = tr("Adresse du serveur d'horodatage invalide (http:// ou https://).");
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
        dire(tr("Écriture du dossier de preuve"));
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
            if (!dossier.ajouter(fichier, e.sortie, tr("sortie brute : {}", {e.ligne}), b.erreur))
                return b;
        }
        const std::string uuid = dossier_preuve::nouvel_uuid();
        if (!dossier.ajouter("mounts.json", dossier_preuve::liste_json(r.lignes_mount), tr("partitions montées (format androidqf)"), b.erreur) ||
            !dossier.ajouter("root_binaries.json", dossier_preuve::liste_json(r.binaires_root), tr("programmes de root trouvés (format androidqf)"), b.erreur) ||
            !dossier.ajouter("packages.json", dossier_preuve::packages_json(r), tr("applis installées (format androidqf, lisible par MVT)"), b.erreur) ||
            !dossier.ajouter("acquisition.json", dossier_preuve::acquisition_json(r, uuid, d.version_programme),
                             tr("journal d'acquisition complet (heures UTC, codes, SHA-256)"), b.erreur) ||
            !dossier.ajouter("command.log", dossier_preuve::command_log(r), tr("journal d'acquisition lisible"), b.erreur))
            return b;

        // 3. Rapports (ils listent les annexes déjà écrites et leurs empreintes)
        dire(tr("Rédaction du rapport"));
        rapport_complet::Contexte c;
        c.collecte = &r;
        c.saisie = d.saisie;
        c.annexes = dossier.fichiers();
        c.nom_dossier = nom;
        c.horodatage = d.horodater
            ? tr("demandé au serveur {} après la rédaction de ce rapport (jeton RFC 3161 : hashes.csv.tsr ; "
                 "en cas d'échec, l'heure système du PC est notée dans horodatage.txt, sans valeur certifiée)", {d.url_horodatage})
            : std::string(tr("aucun serveur d'horodatage choisi : l'heure système du PC est notée dans horodatage.txt, sans valeur certifiée"));
        c.actions_session = d.actions_session;
        c.version_programme = d.version_programme;
        c.date_redaction_utc = acquisition::heure_utc(std::chrono::system_clock::now());
        const Rapport rp = rapport_complet::construire(c);
        if (!dossier.ajouter("rapport_complet.html", rapport::en_html(rp), tr("rapport complet (HTML)"), b.erreur) ||
            !dossier.ajouter("rapport_complet.pdf", rapport::en_pdf(rp), tr("rapport complet (PDF)"), b.erreur) ||
            !dossier.fermer(b.erreur))
            return b;
        b.sha256_hashes = dossier.sha256_hashes();

        // 4. Horodatage de hashes.csv (seule son empreinte part sur Internet, et seulement si demandé)
        std::string note = tr("Horodatage du dossier de preuve {}\n"
                              "Fichier horodaté : hashes.csv\nSHA-256 de hashes.csv : {}\n", {nom, b.sha256_hashes});
        std::string jeton; // jeton reçu dont la signature n'a pas pu être vérifiée ("" sinon)
        if (d.horodater)
        {
            dire(tr("Horodatage auprès de {}", {d.url_horodatage}));
            std::string nonce, erreur;
            const std::string tsq = horodatage::requete(b.sha256_hashes, nonce);
            std::string reponse;
            if (tsq.empty())
                erreur = tr("requête d'horodatage impossible à préparer");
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
                    const std::string description = tr("jeton RFC 3161 du {} (serveur {})", {j.heure, d.url_horodatage});
                    note += tr("Méthode : RFC 3161\nServeur : {}\nHeure du jeton (genTime) : {}\nNuméro du jeton : {}\nPolitique : {}",
                               {d.url_horodatage, j.heure, j.numero_serie, j.politique}) +
                            (j.autorite.empty() ? "" : tr("\nAutorité : {}", {j.autorite})) +
                            tr("\nSignature : {}", {b.horodatage_certifie
                                                       ? std::string(tr("vérifiée (autorité reconnue par les certificats du système)"))
                                                       : tr("NON VÉRIFIÉE par le programme ({})", {erreur_signature})}) +
                            tr("\nFichiers : hashes.csv.tsq (requête), hashes.csv.tsr (jeton)\n"
                               "Vérification : openssl ts -verify -data hashes.csv -in hashes.csv.tsr -CAfile <certificats de l'autorité>\n");
                    if (b.horodatage_certifie)
                        b.horodatage = description;
                    else
                    {
                        jeton = tr("{}, signature non vérifiée", {description});
                        b.avertissements.push_back(tr("Jeton d'horodatage reçu, mais {}. Il est gardé sans être présenté comme certifié ; "
                                                      "l'heure système du PC est notée en plus.", {erreur_signature}));
                    }
                }
                else
                    erreur = j.erreur;
            }
            if (!b.horodatage_certifie && jeton.empty())
                b.avertissements.push_back(tr("Horodatage RFC 3161 échoué : {}. L'heure système du PC a été notée à la place.", {erreur}));
        }
        if (!b.horodatage_certifie)
        {
            const std::string maintenant = acquisition::heure_utc(std::chrono::system_clock::now());
            b.horodatage = (jeton.empty() ? "" : jeton + " ; ") + tr("heure système du PC, {} (non certifiée)", {maintenant});
            note += jeton.empty()
                ? tr("Méthode : heure système du PC (NON CERTIFIÉE : elle dépend du réglage de l'horloge du PC)\nHeure : {}\n", {maintenant})
                : tr("Méthode complémentaire : heure système du PC (NON CERTIFIÉE : elle dépend du réglage de l'horloge du PC)\nHeure : {}\n",
                     {maintenant});
        }
        std::string erreur;
        if (!ecrire_fichier_exclusif(b.dossier / "horodatage.txt", note, erreur))
            b.avertissements.push_back(erreur);

        if (r.interrompue || !r.present_a_la_fin || r.journal.incompletes())
            b.avertissements.push_back(tr("Collecte incomplète : le rapport le signale."));
        std::clog << "[RAPPORT] Rapport complet : " << b.dossier.string() << std::endl;
        dire(tr("Terminé"));
        b.reussi = true;
        return b;
    }
}
