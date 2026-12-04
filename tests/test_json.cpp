// Lache mon Android ! - Tests du mini lecteur JSON (json.h)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test

#include "../src/json.h"
#include "outils_test.h"

using test::egal;

namespace
{
    bool lire(const std::string& texte, Json& j)
    {
        j = Json();
        return LecteurJson(texte).lire(j);
    }

    bool valide(const std::string& texte)
    {
        Json j;
        return lire(texte, j);
    }

    // Texte d'une chaîne JSON lue seule ("" si refusée)
    std::string chaine(const std::string& texte)
    {
        Json j;
        return lire(texte, j) && j.type == Json::TEXTE ? j.texte : "";
    }

    void tests_documents()
    {
        Json j;
        verifier(lire(R"({"type":"bundle","objects":[{"pattern":"[app:id = 'com.x']","n":2}],"ok":true,"rien":null})", j),
                 "document STIX2 simple");
        verifier(j.type == Json::OBJET, "objet");
        egal(j.texte_de("type"), "bundle", "champ texte");
        const Json* objets = j.champ("objects");
        verifier(objets && objets->type == Json::TABLEAU && objets->tableau.size() == 1, "tableau d'un objet");
        verifier(valide("  [ ]  "), "tableau vide avec espaces");
        verifier(valide("{}"), "objet vide");
        verifier(!valide("{\"a\":1,}"), "virgule finale");
        verifier(!valide("[1 2]"), "virgule manquante");
        verifier(!valide("{\"a\":1} x"), "texte après le document");
        verifier(!valide(""), "document vide");
        std::string profond(70, '[');
        profond += std::string(70, ']');
        verifier(!valide(profond), "imbrication trop profonde");
    }

    void tests_nombres()
    {
        for (const char* n : {"0", "-0", "12", "-12", "1.5", "0.25", "1e10", "1E+3", "2.5e-3", "-0.0e0"})
            verifier(valide(n), std::string("nombre valide : ") + n);
        for (const char* n : {"+1", "-", "01", "1.", ".5", "1e", "1e+", "--1", "1-2e+", "+-.e", "0x10", "1.2.3"})
            verifier(!valide(n), std::string("nombre refusé : ") + n);
        Json j;
        verifier(lire("[-3.5e2]", j) && j.tableau[0].type == Json::NOMBRE && j.tableau[0].texte == "-3.5e2",
                 "nombre gardé tel quel");
    }

    void tests_chaines()
    {
        egal(chaine(R"("a\"b\\c\/d\n")"), "a\"b\\c/d\n", "échappements simples");
        egal(chaine(R"("é")"), "\xC3\xA9", "é en \\u");
        egal(chaine(R"("€")"), "\xE2\x82\xAC", "€ en \\u");
        egal(chaine(R"("😀")"), "\xF0\x9F\x98\x80", "paire de substitution valide (emoji)");

        verifier(!valide(R"("\uD800A")"), "moitié haute suivie d'un caractère ordinaire");
        verifier(!valide(R"("\uD800")"), "moitié haute seule");
        verifier(!valide(R"("\uD800x")"), "moitié haute suivie de texte");
        verifier(!valide(R"("\uDC00")"), "moitié basse seule");
        verifier(!valide(R"("\uD800\uD800")"), "deux moitiés hautes");
        verifier(!valide(R"("\u0000")"), "octet nul échappé");
        verifier(!valide(R"("\u12")"), "\\u trop court");
        verifier(!valide(R"("\u12G4")"), "\\u non hexadécimal");
        verifier(!valide(R"("\x")"), "échappement inconnu");
        verifier(!valide("\"a\nb\""), "saut de ligne brut dans une chaîne");
        verifier(!valide("\"a\tb\""), "tabulation brute dans une chaîne");
        verifier(!valide("\"abc"), "chaîne non fermée");
        egal(chaine("\"\xC3\xA9t\xC3\xA9\""), "\xC3\xA9t\xC3\xA9", "UTF-8 brut conservé");
    }
}

int main()
{
    tests_documents();
    tests_nombres();
    tests_chaines();
    return test::bilan();
}
