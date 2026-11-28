// Lache mon Android ! - Empreintes SHA-1 et SHA-256 (OpenSSL)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "empreinte.h"

#include <openssl/evp.h>

namespace
{
    // Empreinte hexadécimale (minuscules) avec l'algorithme demandé
    std::string empreinte_hex(const std::string& donnees, const EVP_MD* algo)
    {
        unsigned char resultat[EVP_MAX_MD_SIZE];
        unsigned int taille = 0;
        if (!EVP_Digest(donnees.data(), donnees.size(), resultat, &taille, algo, nullptr))
            return "";
        static const char* hexa = "0123456789abcdef";
        std::string texte;
        for (unsigned int k = 0; k < taille; ++k)
        {
            texte += hexa[resultat[k] >> 4];
            texte += hexa[resultat[k] & 0xF];
        }
        return texte;
    }
}

namespace empreinte
{
    std::string sha256(const std::string& donnees)
    {
        return empreinte_hex(donnees, EVP_sha256());
    }

    std::string sha1(const std::string& donnees)
    {
        return empreinte_hex(donnees, EVP_sha1());
    }
}
