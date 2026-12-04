// Lache mon Android ! - Tests du générateur de rapports (rapport.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test

#include "../src/rapport.h"
#include "../src/outils.h"
#include "outils_test.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace
{
    // Vérifie la table xref : chaque position pointe bien sur « n 0 obj »
    bool xref_coherente(const std::string& pdf, size_t& objets)
    {
        const size_t p = pdf.rfind("startxref\n");
        if (p == std::string::npos)
            return false;
        const size_t debut = std::stoul(pdf.substr(p + 10));
        if (pdf.compare(debut, 5, "xref\n") != 0)
            return false;
        size_t pos = pdf.find('\n', debut + 5) + 1;          // « 0 N »
        objets = std::stoul(pdf.substr(debut + 7)) - 1;
        pos = pdf.find('\n', pos) + 1;                         // entrée 0 (libre)
        for (size_t k = 1; k <= objets; ++k, pos += 20)
        {
            const size_t offset = std::stoul(pdf.substr(pos, 10));
            if (pdf.compare(offset, std::to_string(k).size() + 6, std::to_string(k) + " 0 obj") != 0)
                return false;
        }
        return true;
    }

    size_t compter(const std::string& texte, const std::string& motif)
    {
        size_t n = 0;
        for (size_t p = texte.find(motif); p != std::string::npos; p = texte.find(motif, p + 1))
            ++n;
        return n;
    }

    // Position verticale (opérateur Td) de chaque texte du PDF, et contenu de toutes ses chaînes
    void textes_pdf(const std::string& pdf, std::vector<double>& ys, std::string& contenu)
    {
        for (size_t p = pdf.find(" Td ("); p != std::string::npos; p = pdf.find(" Td (", p + 1))
        {
            const size_t debut_y = pdf.rfind(' ', p - 1) + 1;
            ys.push_back(std::stod(pdf.substr(debut_y, p - debut_y)));
            const size_t fin = pdf.find(") Tj", p);
            contenu += pdf.substr(p + 5, fin - p - 5) + "\n";
        }
    }

    Rapport rapport_judiciaire(size_t lignes)
    {
        Rapport r;
        r.style = StyleRapport::JUDICIAIRE;
        r.titre = "Rapport complet";
        r.surtitre = "Lâche mon Android !";
        r.meta = {"Référence : X-1", "Version : 1.0"};
        r.date_creation = "20261128112106";
        r.ajouter(TypeBloc::TITRE, "Rapport complet");
        r.ajouter(TypeBloc::SECTION, "En bref");
        r.ajouter(TypeBloc::TEXTE, "Texte <script> & « guillemets »");
        r.ajouter(TypeBloc::DANGER, "Détection");
        r.cle_valeur("Empreinte", std::string(64, 'a'), true);
        r.ajouter(TypeBloc::SECTION, "Constatations");
        std::vector<std::vector<std::string>> l;
        for (size_t k = 0; k < lignes; ++k)
            l.push_back({"Critique", "com.exemple.paquet.tres.long.nom" + std::to_string(k), std::string(64, 'f')});
        r.tableau({"Gravité", "Paquet", "SHA-256"}, l, {Colonne::BADGE, Colonne::MONO, Colonne::MONO});
        r.ajouter(TypeBloc::CHASSE_FIXE, "ligne 1\n\tligne 2 avec tabulation\n" + std::string(300, 'x'));
        r.signatures("Examinateur\nFait à ...", "Titulaire");
        return r;
    }

    void tests_romain()
    {
        egal(rapport::romain(1), "I", "I");
        egal(rapport::romain(4), "IV", "IV");
        egal(rapport::romain(9), "IX", "IX");
        egal(rapport::romain(14), "XIV", "XIV");
        egal(rapport::romain(40), "XL", "XL");
    }

    void tests_pdf()
    {
        const std::string pdf = rapport::en_pdf(rapport_judiciaire(3));
        size_t objets = 0;
        verifier(xref_coherente(pdf, objets), "PDF judiciaire : table xref cohérente");
        verifier(contient(pdf, "/BaseFont /Times-Roman") && contient(pdf, "/BaseFont /Courier"), "Times et Courier");
        verifier(contient(pdf, "/CreationDate (D:20261128112106Z)"), "date de création");
        verifier(contient(pdf, "(I. EN BREF)") && contient(pdf, "(II. CONSTATATIONS)"), "sections en chiffres romains et capitales");
        verifier(contient(pdf, "(Page 1 / 1)"), "page X / Y");

        // Beaucoup de lignes : plusieurs pages, en-tête du tableau répété, numérotation juste
        const std::string long_pdf = rapport::en_pdf(rapport_judiciaire(150));
        verifier(xref_coherente(long_pdf, objets), "PDF long : xref cohérente");
        const size_t pages = compter(long_pdf, "/Type /Page /");
        verifier(pages > 2, "plusieurs pages");
        verifier(contient(long_pdf, "(Page " + std::to_string(pages) + " / " + std::to_string(pages) + ")"), "dernière page numérotée");
        verifier(compter(long_pdf, "(SHA-256)") >= pages - 1, "en-tête du tableau répété sur chaque page");

        // Cellule plus haute qu'une page : coupée sur plusieurs pages, rien ne sort de la page
        for (const StyleRapport style : {StyleRapport::JUDICIAIRE, StyleRapport::BASIQUE})
        {
            Rapport g;
            g.style = style;
            g.titre = "Grande cellule";
            g.ajouter(TypeBloc::TITRE, "Grande cellule");
            std::string mots;
            for (int k = 0; k < 3000; ++k)
                mots += "mot" + std::to_string(k) + " ";
            g.tableau({"Court", "Valeur", "Texte"}, {{"a", std::string(20000, '#'), mots}, {"b", "x", "ligne_suivante"}},
                      {Colonne::TEXTE, Colonne::MONO, Colonne::TEXTE});
            const std::string pg = rapport::en_pdf(g);
            const std::string nom = style == StyleRapport::JUDICIAIRE ? "judiciaire" : "basique";
            verifier(xref_coherente(pg, objets), "grande cellule (" + nom + ") : xref cohérente");
            std::vector<double> ys;
            std::string texte;
            textes_pdf(pg, ys, texte);
            // Corps de page entre la marge basse (64) et le haut ; le pied de page est à y = 36
            const bool dans_la_page = std::all_of(ys.begin(), ys.end(), [](double y) { return (y >= 64 || y == 36) && y <= 842; });
            verifier(!ys.empty() && dans_la_page, "grande cellule (" + nom + ") : tout le texte est dans la page");
            egal(compter(texte, "#"), (size_t)20000, "grande cellule (" + nom + ") : aucun caractère perdu");
            verifier(contient(texte, "mot0") && contient(texte, "mot2999"), "grande cellule (" + nom + ") : premier et dernier mot");
            verifier(compter(pg, "/Type /Page /") > 3, "grande cellule (" + nom + ") : plusieurs pages");
            verifier(contient(texte, "ligne_suivante"), "grande cellule (" + nom + ") : la ligne suivante est dessinée");
        }

        Rapport b;
        b.titre = "Basique";
        b.ajouter(TypeBloc::TITRE, "Basique");
        b.ajouter(TypeBloc::SECTION, "Section");
        b.ajouter(TypeBloc::PUCE, "puce");
        const std::string pb = rapport::en_pdf(b);
        verifier(xref_coherente(pb, objets), "PDF basique : xref cohérente");
        verifier(contient(pb, "/BaseFont /Helvetica ") && !contient(pb, "/CreationDate"), "basique : Helvetica, pas de date");
        verifier(contient(pb, "(Section)"), "basique : sections non numérotées");
    }

    void tests_html()
    {
        const std::string h = rapport::en_html(rapport_judiciaire(2));
        verifier(contient(h, "Texte &lt;script&gt; &amp; « guillemets »"), "HTML échappé");
        verifier(!contient(h, "<script>"), "aucun script");
        verifier(!contient(h, "http://") && !contient(h, "https://") && !contient(h, "<link"), "aucune ressource externe");
        verifier(contient(h, "counter(sec, upper-roman)"), "sections numérotées en chiffres romains");
        verifier(contient(h, "<span class=\"badge\">Critique</span>"), "badge");
        verifier(contient(h, "<dl class=\"kv\">") && contient(h, "<dd class=\"mono\">"), "clé/valeur à chasse fixe");
        verifier(contient(h, "Examinateur<br>Fait à"), "saut de ligne dans la signature");
        egal(compter(h, "<section>"), compter(h, "</section>"), "sections fermées");
        verifier(contient(h, "@bottom-right { content: \"Page \" counter(page) \" / \" counter(pages)"), "pagination à l'impression");

        Rapport b;
        b.titre = "T";
        b.ajouter(TypeBloc::TITRE, "T");
        b.ajouter(TypeBloc::PUCE, "a");
        b.ajouter(TypeBloc::OK, "b");
        const std::string hb = rapport::en_html(b);
        verifier(contient(hb, "<h1>T</h1>\n<ul>\n<li>a</li>\n</ul>\n<p class=\"ok\">b</p>\n"), "HTML basique inchangé");
    }

    void tests_enregistrer()
    {
        char modele[] = "/tmp/test_lma_rapport_XXXXXX";
        const char* temp = mkdtemp(modele);
        verifier(temp != nullptr, "dossier temporaire");
        if (!temp)
            return;
        setenv("HOME", temp, 1);
        setenv("XDG_CONFIG_HOME", (std::string(temp) + "/config").c_str(), 1);
        Rapport r;
        r.titre = "T";
        r.ajouter(TypeBloc::TEXTE, "x");
        fs::path c1, c2;
        std::string erreur;
        verifier(rapport::enregistrer(r, FormatRapport::HTML, "rapport", c1, erreur), "premier rapport");
        verifier(rapport::enregistrer(r, FormatRapport::HTML, "rapport", c2, erreur), "second rapport");
        egal(c1.filename().string(), "rapport.html", "nom");
        egal(c2.filename().string(), "rapport_2.html", "pas d'écrasement : numéro ajouté");
        struct stat s{};
        stat(c2.c_str(), &s);
        egal((unsigned)(s.st_mode & 0777), 0600u, "rapport en 0600");
        std::error_code ec;
        fs::remove_all(temp, ec);
    }
}

int main()
{
    tests_romain();
    tests_pdf();
    tests_html();
    tests_enregistrer();
    return bilan();
}
