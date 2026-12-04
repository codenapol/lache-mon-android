// Lache mon Android ! - Tests du mode débogage (trace des commandes dans outils.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test

#include "../src/outils.h"
#include "outils_test.h"

#include <iostream>
#include <sstream>

int main()
{
    std::ostringstream capture;
    std::streambuf* ancien = std::clog.rdbuf(capture.rdbuf());

    // --- Sans --debug : aucune trace ---
    activer_debug(false);
    executer("echo bonjour 192.168.1.42:37123");
    const std::string sans_debug = capture.str();

    // --- Avec --debug : tout en clair ---
    activer_debug(true);
    executer("printf 'ligne 1\\nligne 2\\n'; echo 192.168.1.42:37123");
    executer_binaire("printf 'binaire'; exit 3");
    std::clog.rdbuf(ancien);
    const std::string trace = capture.str();

    verifier(sans_debug.empty(), "rien sans --debug");
    verifier(debug_actif(), "debug_actif");
    verifier(contient(trace, "[DEBUG] commande : printf"), "commande tracée");
    verifier(contient(trace, "-> code 0 en "), "code de retour et durée");
    verifier(contient(trace, "(35 octets)"), "taille de la sortie");
    verifier(contient(trace, "[DEBUG]   | ligne 1\n[DEBUG]   | ligne 2\n[DEBUG]   | 192.168.1.42:37123"),
             "sortie complète, ligne par ligne, IP et port en clair");
    verifier(contient(trace, "[DEBUG] commande (binaire) : printf 'binaire'; exit 3"), "commande binaire tracée");
    verifier(contient(trace, "-> code 3 en "), "code de retour non nul");
    verifier(contient(trace, "(7 octets)"), "taille de la sortie binaire");
    verifier(!contient(trace, "| binaire"), "sortie binaire non affichée");

    return bilan();
}
