// Lache mon Android ! - Tests de la traduction (langue.cpp, traductions.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test
// Lit les sources (src/*.cpp, src/*.h) et relève chaque texte passé à tr() ou a_traduire() :
// chacun doit avoir sa traduction anglaise, et la table ne doit rien contenir d'autre.

#include "../src/langue.h"
#include "outils_test.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <sstream>

namespace fs = std::filesystem;
using test::egal;

namespace
{
    struct Cle
    {
        std::string texte;
        std::string ou; // fichier:ligne
    };

    bool car_identifiant(char c) { return std::isalnum((unsigned char)c) || c == '_'; }

    // Relève les littéraux passés à tr( et a_traduire( dans `source` (commentaires et chaînes sautés)
    class Releveur
    {
    public:
        Releveur(const std::string& source, const std::string& nom) : s(source), nom(nom) {}

        void relever(std::vector<Cle>& cles, std::vector<std::string>& erreurs)
        {
            while (i < s.size())
            {
                if (sauter_commentaire_ou_chaine())
                    continue;
                if (car_identifiant(s[i]) && (i == 0 || !car_identifiant(s[i - 1])))
                {
                    size_t fin = i;
                    while (fin < s.size() && car_identifiant(s[fin]))
                        ++fin;
                    const std::string mot = s.substr(i, fin - i);
                    const bool precede_par_membre = i > 0 && (s[i - 1] == '.' || s[i - 1] == '>');
                    i = fin;
                    if ((mot == "tr" || mot == "a_traduire") && !precede_par_membre)
                    {
                        sauter_blancs();
                        if (i < s.size() && s[i] == '(')
                        {
                            ++i;
                            argument(cles, erreurs);
                        }
                    }
                    continue;
                }
                ++i;
            }
        }

    private:
        const std::string& s;
        std::string nom;
        size_t i = 0;

        std::string position(size_t p) const
        {
            return nom + ":" + std::to_string(std::count(s.begin(), s.begin() + (long)p, '\n') + 1);
        }

        void sauter_blancs()
        {
            while (i < s.size())
            {
                if (std::isspace((unsigned char)s[i]))
                    ++i;
                else if (s.compare(i, 2, "//") == 0)
                    i = std::min(s.find('\n', i), s.size());
                else if (s.compare(i, 2, "/*") == 0)
                    i = std::min(s.find("*/", i) + 2, s.size());
                else
                    break;
            }
        }

        bool sauter_commentaire_ou_chaine()
        {
            if (s.compare(i, 2, "//") == 0 || s.compare(i, 2, "/*") == 0)
            {
                sauter_blancs();
                return true;
            }
            if (s[i] == 'R' && i + 1 < s.size() && s[i + 1] == '"' && (i == 0 || !car_identifiant(s[i - 1])))
            {
                const size_t paren = s.find('(', i);
                const std::string fin = ")" + s.substr(i + 2, paren - i - 2) + "\"";
                i = std::min(s.find(fin, paren) + fin.size(), s.size());
                return true;
            }
            if (s[i] == '"' || (s[i] == '\'' && (i == 0 || !std::isxdigit((unsigned char)s[i - 1]))))
            {
                std::string ignore;
                litteral(ignore);
                return true;
            }
            return false;
        }

        // Lit le littéral qui commence en s[i] (« " » ou « ' ») et le décode dans `texte`
        bool litteral(std::string& texte)
        {
            bool gere = true;
            const char guillemet = s[i++];
            while (i < s.size() && s[i] != guillemet)
            {
                if (s[i] == '\\' && i + 1 < s.size())
                {
                    const char e = s[i + 1];
                    i += 2;
                    switch (e)
                    {
                        case 'n': texte += '\n'; break;
                        case 't': texte += '\t'; break;
                        case 'r': texte += '\r'; break;
                        case '"': case '\'': case '\\': texte += e; break;
                        default: texte += '\\'; texte += e; gere = false; break; // non géré dans une clé
                    }
                }
                else
                    texte += s[i++];
            }
            ++i;
            return gere;
        }

        void argument(std::vector<Cle>& cles, std::vector<std::string>& erreurs)
        {
            const size_t debut = i;
            sauter_blancs();
            if (i >= s.size() || s[i] != '"')
                return; // texte dans une variable : tr(std::string)
            std::string texte;
            while (i < s.size() && s[i] == '"')
            {
                if (!litteral(texte))
                    erreurs.push_back(position(debut) + " : échappement non géré dans " + texte);
                sauter_blancs();
            }
            if (i < s.size() && (s[i] == ')' || s[i] == ','))
                cles.push_back({texte, position(debut)});
            else
                erreurs.push_back(position(debut) + " : texte construit dans tr() (utiliser des {}) : " + texte);
        }
    };

    std::vector<std::string> formats_printf(const std::string& t)
    {
        static const std::regex motif(R"(%[-+ #0]*[0-9*]*(\.[0-9*]+)?(hh|h|ll|l|z|j|t|L)?[diouxXeEfgGcsp%])");
        std::vector<std::string> r;
        for (std::sregex_iterator it(t.begin(), t.end(), motif), fin; it != fin; ++it)
            r.push_back(it->str());
        return r;
    }

    size_t accolades(const std::string& t)
    {
        size_t n = 0;
        for (size_t p = t.find("{}"); p != std::string::npos; p = t.find("{}", p + 2))
            ++n;
        return n;
    }

    void tests_fonction()
    {
        definir_langue(Langue::FR);
        egal(std::string(tr("Texte absent de la table")), std::string("Texte absent de la table"), "FR : texte inchangé");
        egal(tr("du {} au {}", {"A", "B"}), std::string("du A au B"), "FR : valeurs dans l'ordre");
        egal(tr("{} et {}", {"un"}), std::string("un et {}"), "valeur manquante : {} laissé");
        definir_langue(Langue::EN);
        egal(std::string(tr("Texte absent de la table")), std::string("Texte absent de la table"), "EN : clé absente → français");
        if (!liste_traductions().empty())
        {
            const Traduction& t = liste_traductions().front();
            egal(std::string(tr(std::string(t.fr).c_str())), std::string(t.en), "EN : traduction de la table");
            egal(tr(std::string(t.fr)), std::string(t.en), "EN : tr(std::string)");
        }
        egal(std::string(code_langue(Langue::EN)), std::string("en"), "code en");
        egal(std::string(code_langue(Langue::FR)), std::string("fr"), "code fr");
        definir_langue(Langue::FR);
    }

    void tests_table()
    {
        const fs::path src = fs::path(__FILE__).parent_path().parent_path() / "src";
        std::vector<Cle> cles;
        std::vector<std::string> erreurs;
        std::vector<fs::path> fichiers;
        for (const auto& e : fs::directory_iterator(src))
        {
            const std::string nom = e.path().filename().string();
            if ((e.path().extension() == ".cpp" || e.path().extension() == ".h") && nom != "traductions.cpp" &&
                nom != "langue.h" && nom != "langue.cpp")
                fichiers.push_back(e.path());
        }
        std::sort(fichiers.begin(), fichiers.end());
        verifier(fichiers.size() > 20, "sources trouvées dans " + src.string());
        for (const fs::path& f : fichiers)
        {
            std::ifstream flux(f, std::ios::binary);
            std::stringstream contenu;
            contenu << flux.rdbuf();
            const std::string texte = contenu.str();
            Releveur(texte, f.filename().string()).relever(cles, erreurs);
        }
        for (const std::string& e : erreurs)
            std::cerr << "ERREUR : " << e << std::endl;
        egal(erreurs.size(), (size_t)0, "aucun texte construit dans tr()");

        std::map<std::string_view, const char*> table;
        size_t doublons = 0, vides = 0, accolades_differentes = 0, formats_differents = 0;
        for (const Traduction& t : liste_traductions())
        {
            if (!table.emplace(t.fr, t.en).second)
            {
                ++doublons;
                std::cerr << "DOUBLON : " << t.fr << std::endl;
            }
            const std::string fr(t.fr), en(t.en ? t.en : "");
            if (en.empty())
            {
                ++vides;
                std::cerr << "VIDE : " << fr << std::endl;
            }
            if (accolades(fr) != accolades(en))
            {
                ++accolades_differentes;
                std::cerr << "{} DIFFÉRENTS : " << fr << " → " << en << std::endl;
            }
            if (formats_printf(fr) != formats_printf(en))
            {
                ++formats_differents;
                std::cerr << "FORMATS DIFFÉRENTS : " << fr << " → " << en << std::endl;
            }
        }
        egal(doublons, (size_t)0, "aucun doublon dans la table");
        egal(vides, (size_t)0, "aucune traduction vide");
        egal(accolades_differentes, (size_t)0, "mêmes {} en français et en anglais");
        egal(formats_differents, (size_t)0, "mêmes formats printf en français et en anglais");

        std::set<std::string> utilisees;
        size_t manquantes = 0;
        for (const Cle& c : cles)
        {
            utilisees.insert(c.texte);
            if (!table.count(c.texte))
            {
                ++manquantes;
                std::cerr << "MANQUANTE : " << c.ou << " : " << c.texte << std::endl;
            }
        }
        egal(manquantes, (size_t)0, "chaque texte de tr() / a_traduire() a sa traduction");
        size_t inutiles = 0;
        for (const auto& [fr, en] : table)
            if (!utilisees.count(std::string(fr)))
            {
                ++inutiles;
                std::cerr << "INUTILISÉE : " << fr << std::endl;
            }
        egal(inutiles, (size_t)0, "aucune traduction inutilisée");
        std::clog << utilisees.size() << " textes à traduire relevés" << std::endl;
    }
}

int main()
{
    tests_fonction();
    tests_table();
    return test::bilan();
}
