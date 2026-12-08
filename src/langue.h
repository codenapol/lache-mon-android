// Lache mon Android ! - Langue de l'interface et des rapports (français ou anglais)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Traduction maison : le texte français reste dans le code et sert de clé. tr("texte français")
// renvoie ce texte en français, ou sa traduction de la table français → anglais (traductions.cpp).
// tests/test_traductions.cpp vérifie que chaque texte passé à tr() ou a_traduire() a sa traduction.

#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

enum class Langue { FR, EN };

// Langue utilisée par tr() (français au départ). Choisie une fois au démarrage.
void   definir_langue(Langue langue);
Langue langue();

// « fr » ou « en » (fichier de config, attribut lang des rapports HTML)
const char* code_langue(Langue langue);

// Texte dans la langue choisie. Texte absent de la table : le français est renvoyé tel quel
// (et signalé sur std::clog si signaler_traductions_manquantes(true)).
// Le pointeur renvoyé reste valable tant que `fr` l'est (littéral ou table) : utilisable par ImGui.
const char* tr(const char* fr);

// Même chose pour un texte français rangé dans une variable (libellés, alertes, tableaux statiques)
std::string tr(const std::string& fr);

// Texte avec des valeurs : chaque « {} » est remplacé, dans l'ordre, par une valeur.
// L'anglais peut ainsi placer les valeurs ailleurs dans la phrase que le français.
std::string tr(const char* fr, std::initializer_list<std::string> valeurs);

// Marque un texte à traduire plus tard (tableaux statiques, constantes) sans le traduire ici :
// il est traduit à l'affichage par tr(). Ne fait rien d'autre que le rendre.
constexpr const char* a_traduire(const char* fr) { return fr; }

// Mode débogage : signale chaque texte sans traduction anglaise
void signaler_traductions_manquantes(bool actif);

// Table français → anglais (traductions.cpp)
struct Traduction
{
    std::string_view fr;
    const char*      en;
};
const std::vector<Traduction>& liste_traductions();
