// Lache mon Android ! - Petites fonctions communes aux tests (sans framework)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test

#pragma once

#include <iostream>
#include <string>

namespace test
{
    inline int tests = 0, echecs = 0;

    inline void verifier(bool condition, const std::string& description)
    {
        ++tests;
        if (!condition)
        {
            ++echecs;
            std::cerr << "ÉCHEC : " << description << std::endl;
        }
    }

    template <typename T>
    inline void egal(const T& obtenu, const T& attendu, const std::string& description)
    {
        ++tests;
        if (!(obtenu == attendu))
        {
            ++echecs;
            std::cerr << "ÉCHEC : " << description << "\n  obtenu  : " << obtenu
                      << "\n  attendu : " << attendu << std::endl;
        }
    }

    inline void egal(size_t obtenu, size_t attendu, const std::string& description)
    {
        egal<size_t>(obtenu, attendu, description);
    }

    inline void egal(const std::string& obtenu, const char* attendu, const std::string& description)
    {
        egal<std::string>(obtenu, attendu, description);
    }

    inline bool contient(const std::string& texte, const std::string& motif)
    {
        return texte.find(motif) != std::string::npos;
    }

    inline int bilan()
    {
        std::cout << (tests - echecs) << "/" << tests << " tests réussis" << std::endl;
        return echecs == 0 ? 0 : 1;
    }
}

using test::verifier;
using test::egal;
using test::contient;
using test::bilan;
