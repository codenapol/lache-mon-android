// Lache mon Android ! - Empreintes SHA-1 et SHA-256 (OpenSSL)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once

#include <string>

namespace empreinte
{
    // Empreinte en hexadécimal minuscule des octets de `donnees`, ou "" si OpenSSL échoue
    std::string sha256(const std::string& donnees);
    std::string sha1(const std::string& donnees);
}
