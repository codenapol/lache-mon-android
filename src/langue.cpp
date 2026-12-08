// Lache mon Android ! - Langue de l'interface et des rapports (français ou anglais)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "langue.h"

#include <atomic>
#include <iostream>
#include <mutex>
#include <set>
#include <unordered_map>

namespace
{
    std::atomic<Langue> langue_choisie{Langue::FR};
    std::atomic<bool>   signaler{false};

    const std::unordered_map<std::string_view, const char*>& table()
    {
        static const std::unordered_map<std::string_view, const char*> t = []
        {
            std::unordered_map<std::string_view, const char*> m;
            for (const Traduction& e : liste_traductions())
                m.emplace(e.fr, e.en);
            return m;
        }();
        return t;
    }

    // Traduction anglaise de `fr`, nullptr si elle manque
    const char* anglais(std::string_view fr)
    {
        const auto& t = table();
        const auto it = t.find(fr);
        if (it != t.end())
            return it->second;
        if (signaler)
        {
            static std::mutex verrou;
            static std::set<std::string, std::less<>> deja;
            std::lock_guard<std::mutex> garde(verrou);
            if (deja.insert(std::string(fr)).second)
                std::clog << "[TRADUCTION] manquante : " << fr << std::endl;
        }
        return nullptr;
    }
}

void definir_langue(Langue l)
{
    langue_choisie = l;
}

Langue langue()
{
    return langue_choisie;
}

const char* code_langue(Langue l)
{
    return l == Langue::EN ? "en" : "fr";
}

const char* tr(const char* fr)
{
    if (langue_choisie == Langue::FR || !fr)
        return fr;
    const char* en = anglais(fr);
    return en ? en : fr;
}

std::string tr(const std::string& fr)
{
    if (langue_choisie == Langue::FR)
        return fr;
    const char* en = anglais(fr);
    return en ? std::string(en) : fr;
}

std::string tr(const char* fr, std::initializer_list<std::string> valeurs)
{
    const std::string modele = tr(fr);
    std::string r;
    auto valeur = valeurs.begin();
    for (size_t i = 0; i < modele.size(); ++i)
    {
        if (modele[i] == '{' && i + 1 < modele.size() && modele[i + 1] == '}' && valeur != valeurs.end())
        {
            r += *valeur++;
            ++i;
        }
        else
            r += modele[i];
    }
    return r;
}

void signaler_traductions_manquantes(bool actif)
{
    signaler = actif;
}
