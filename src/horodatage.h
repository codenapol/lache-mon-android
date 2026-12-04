// Lache mon Android ! - Horodatage RFC 3161 du dossier de preuve (optionnel)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// On horodate hashes.csv, qui contient l'empreinte de tous les autres fichiers (rapports compris).
// Seule l'empreinte SHA-256 part sur Internet, vers le serveur choisi par l'utilisateur, et
// seulement s'il le demande. Sans serveur (ou en cas d'échec), l'heure système du PC est notée,
// clairement indiquée comme non certifiée.

#include <filesystem>
#include <string>

namespace horodatage
{
    // Adresse d'un serveur d'horodatage : http(s)://hôte[:port][/chemin], sans caractère spécial
    bool url_valide(const std::string& url);

    // Requête RFC 3161 (DER) pour une empreinte SHA-256 en hexadécimal, avec un nonce aléatoire
    // (rendu en hexadécimal dans `nonce_hex`) et la demande du certificat. "" en cas d'erreur.
    std::string requete(const std::string& sha256_hex, std::string& nonce_hex);

    struct Jeton
    {
        bool        lu = false;           // réponse RFC 3161 lisible
        long        statut = -1;          // 0 : accordé, 1 : accordé avec modifications, 2+ : refusé
        std::string heure;                // genTime (« 20261128103000Z » tel qu'écrit par l'autorité)
        std::string numero_serie;         // numéro du jeton (hexadécimal)
        std::string politique;            // OID de la politique d'horodatage
        std::string autorite;             // nom de l'autorité, s'il est donné
        bool        empreinte_ok = false; // le jeton porte bien l'empreinte demandée
        bool        nonce_ok = false;     // et notre nonce
        std::string erreur;

        bool valide() const { return lu && statut <= 1 && empreinte_ok && nonce_ok; }
    };

    // Lit une réponse (DER) et la compare à l'empreinte et au nonce de la requête
    Jeton lire_reponse(const std::string& der, const std::string& sha256_hex, const std::string& nonce_hex);

    // Vérifie la signature du jeton (`reponse_der`) et sa correspondance avec la requête (`requete_der` :
    // empreinte, nonce), avec les autorités reconnues par les certificats du système, plus celles de
    // `fichier_ca` s'il est donné (PEM). Sans autorité reconnue, renvoie false : le jeton n'est alors
    // pas certifié par le programme. `erreur` dit pourquoi.
    bool verifier_signature(const std::string& reponse_der, const std::string& requete_der,
                            const std::string& fichier_ca, std::string& erreur);

    // Envoie `tsq` au serveur (curl, 30 s au plus) et écrit la réponse dans `tsr` (créé en 0600,
    // jamais écrasé). Bloquant.
    bool envoyer(const std::string& url, const std::filesystem::path& tsq, const std::filesystem::path& tsr,
                 std::string& reponse, std::string& erreur);
}
