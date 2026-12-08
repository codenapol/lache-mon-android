// Lache mon Android ! - Rapports d'analyse (PDF ou HTML)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "rapport.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <sstream>

#include "langue.h" // tr, langue, code_langue
#include "outils.h" // lire_fichier, nettoyer

namespace fs = std::filesystem;

namespace
{
    // =====================================================================
    // HTML
    // =====================================================================

    std::string echapper_html(const std::string& s)
    {
        std::string r;
        for (char c : s)
            switch (c)
            {
                case '&': r += "&amp;";  break;
                case '<': r += "&lt;";   break;
                case '>': r += "&gt;";   break;
                case '"': r += "&quot;"; break;
                default:  r += c;
            }
        return r;
    }

    const char* STYLE_HTML = R"(
  body { font-family: "Noto Sans", "Helvetica Neue", Arial, sans-serif; color: #1c1c20; background: #ffffff;
         max-width: 760px; margin: 40px auto; padding: 0 20px; line-height: 1.5; font-size: 15px; }
  h1 { font-size: 26px; margin: 0 0 8px; }
  h2 { font-size: 18px; color: #3361bf; margin: 28px 0 8px; padding-bottom: 4px; border-bottom: 1px solid #d8dbe3; }
  p { margin: 0 0 8px; }
  ul { margin: 0 0 10px; padding-left: 22px; }
  li { margin: 0 0 4px; overflow-wrap: anywhere; }
  .danger { color: #b32626; font-weight: bold; }
  .alerte { color: #b8650a; }
  .ok { color: #25883f; }
  .discret { color: #6b6b73; font-size: 13px; }
  footer { margin-top: 36px; color: #6b6b73; font-size: 12px; }
  @media print { body { margin: 0 auto; } }
)";

    // =====================================================================
    // PDF : texte seul, polices standard (Helvetica ou Times selon le style, Courier pour la chasse fixe),
    // aucune police embarquée
    // =====================================================================

    // UTF-8 → WinAnsiEncoding (Windows-1252), le codage des polices standard du PDF.
    // Les caractères absents de ce codage deviennent '?'.
    std::string vers_winansi(const std::string& s)
    {
        std::string r;
        for (size_t i = 0; i < s.size();)
        {
            const unsigned char c = (unsigned char)s[i];
            unsigned int cp = c;
            size_t n = 1;
            if      (c >= 0xF0 && i + 3 < s.size()) { cp = ((c & 0x07) << 18) | ((s[i+1] & 0x3F) << 12) | ((s[i+2] & 0x3F) << 6) | (s[i+3] & 0x3F); n = 4; }
            else if (c >= 0xE0 && i + 2 < s.size())     { cp = ((c & 0x0F) << 12) | ((s[i+1] & 0x3F) << 6) | (s[i+2] & 0x3F); n = 3; }
            else if (c >= 0xC0 && i + 1 < s.size())     { cp = ((c & 0x1F) << 6) | (s[i+1] & 0x3F); n = 2; }
            i += n;

            if (cp < 0x80 || (cp >= 0xA0 && cp <= 0xFF)) { r += (char)cp; continue; }
            switch (cp)
            {
                case 0x20AC: r += '\x80'; break; // €
                case 0x2026: r += '\x85'; break; // …
                case 0x0152: r += '\x8C'; break; // Œ
                case 0x2018: r += '\x91'; break; // ‘
                case 0x2019: r += '\x92'; break; // ’
                case 0x201C: r += '\x93'; break; // “
                case 0x201D: r += '\x94'; break; // ”
                case 0x2022: r += '\x95'; break; // •
                case 0x2013: r += '\x96'; break; // –
                case 0x2014: r += '\x97'; break; // —
                case 0x0153: r += '\x9C'; break; // œ
                case 0x202F: r += '\xA0'; break; // espace fine insécable
                default:     r += '?';
            }
        }
        return r;
    }

    // Polices standard du PDF (aucune police embarquée) : F1 normale, F2 grasse, F3 chasse fixe.
    // BASIQUE : Helvetica ; JUDICIAIRE : Times. La chasse fixe est toujours Courier.
    enum class Police { NORMALE, GRASSE, MONO };

    // Largeurs des caractères 32 à 126 (unités de 1/1000 du corps), métriques Adobe
    const short HELVETICA[95] = {
        278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,
        556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,
        667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,
        556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584};
    const short HELVETICA_GRAS[95] = {
        278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,
        556,556,333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,
        667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,
        611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584};
    const short TIMES[95] = {
        250,333,408,500,500,833,778,180,333,333,500,564,250,333,250,278,500,500,500,500,500,500,500,500,
        500,500,278,278,564,564,564,444,921,722,667,667,722,611,556,722,722,333,389,722,611,889,722,722,
        556,722,667,556,611,722,722,944,722,722,611,333,278,333,469,500,333,444,500,444,500,444,333,500,
        500,278,278,500,278,778,500,500,500,500,333,389,278,500,500,722,500,500,444,480,200,480,541};
    const short TIMES_GRAS[95] = {
        250,333,555,500,500,1000,833,278,333,333,500,570,250,333,250,278,500,500,500,500,500,500,500,500,
        500,500,333,333,570,570,570,500,930,722,667,722,722,667,611,778,778,389,500,778,667,944,722,778,
        611,778,722,556,667,722,722,1000,722,722,667,333,278,333,581,500,333,500,556,444,556,444,333,500,
        556,278,333,556,278,833,556,500,556,556,444,389,333,556,500,722,500,500,444,394,220,394,520};

    // Largeur d'un caractère WinAnsi (lettres accentuées : largeur de la lettre de base)
    int largeur_caractere(unsigned char c, Police p, bool serif)
    {
        if (p == Police::MONO)
            return 600;
        const short* t = serif ? (p == Police::GRASSE ? TIMES_GRAS : TIMES)
                               : (p == Police::GRASSE ? HELVETICA_GRAS : HELVETICA);
        if (c >= 32 && c <= 126) return t[c - 32];
        if (c >= 0xC0 && c <= 0xC5) return t['A' - 32];
        if (c == 0xC7)              return t['C' - 32];
        if (c >= 0xC8 && c <= 0xCB) return t['E' - 32];
        if (c >= 0xCC && c <= 0xCF) return t['I' - 32];
        if (c >= 0xD2 && c <= 0xD6) return t['O' - 32];
        if (c >= 0xD9 && c <= 0xDC) return t['U' - 32];
        if (c >= 0xE0 && c <= 0xE5) return t['a' - 32];
        if (c == 0xE7)              return t['c' - 32];
        if (c >= 0xE8 && c <= 0xEB) return t['e' - 32];
        if (c >= 0xEC && c <= 0xEF) return t['i' - 32];
        if (c >= 0xF2 && c <= 0xF6) return t['o' - 32];
        if (c >= 0xF9 && c <= 0xFC) return t['u' - 32];
        switch (c)
        {
            case 0x95: return 350;                              // •
            case 0x85: case 0x97: return 1000;                  // … —
            case 0x96: return serif ? 500 : 556;                // –
            case 0x8C: return serif && p != Police::GRASSE ? 889 : 1000; // Œ
            case 0x9C: return serif ? 722 : 944;                // œ
            case 0xA0: return serif ? 250 : 278;                // espace insécable
            case 0xAB: case 0xBB: return serif ? 500 : 556;     // « »
            case 0xB7: return serif ? 250 : 278;                // ·
            case 0xB0: return 400;                              // °
            case 0x91: case 0x92: return serif ? 333 : 222;     // ‘ ’
            default:   return serif ? 500 : 556;
        }
    }

    double largeur_texte(const std::string& winansi, Police p, bool serif, double corps)
    {
        double l = 0;
        for (char c : winansi)
            l += largeur_caractere((unsigned char)c, p, serif);
        return l * corps / 1000.0;
    }

    // Découpe un texte (déjà en WinAnsi) en lignes d'au plus `largeur` points ;
    // un mot trop long (nom de paquet, chemin, empreinte) est coupé où il le faut.
    std::vector<std::string> couper_lignes(const std::string& texte, Police p, bool serif, double corps, double largeur)
    {
        std::vector<std::string> lignes;
        std::string ligne;
        std::istringstream mots(texte);
        std::string mot;
        while (mots >> mot)
        {
            const std::string essai = ligne.empty() ? mot : ligne + " " + mot;
            if (largeur_texte(essai, p, serif, corps) <= largeur)
            {
                ligne = essai;
                continue;
            }
            if (!ligne.empty())
                lignes.push_back(ligne);
            ligne.clear();
            while (largeur_texte(mot, p, serif, corps) > largeur && mot.size() > 1) // mot plus large que la ligne
            {
                size_t n = 1;
                while (n < mot.size() && largeur_texte(mot.substr(0, n + 1), p, serif, corps) <= largeur)
                    ++n;
                lignes.push_back(mot.substr(0, n));
                mot.erase(0, n);
            }
            ligne = mot;
        }
        if (!ligne.empty())
            lignes.push_back(ligne);
        return lignes;
    }

    // Texte à chasse fixe : lignes conservées, coupées au nombre de caractères qui tiennent
    std::vector<std::string> couper_mono(const std::string& texte, double corps, double largeur)
    {
        const size_t max = std::max<size_t>(1, (size_t)(largeur / (corps * 0.6)));
        std::vector<std::string> lignes;
        std::istringstream flux(texte);
        std::string ligne;
        while (std::getline(flux, ligne))
        {
            for (char& c : ligne)
                if (c == '\t') c = ' ';
            if (ligne.empty())
                lignes.push_back("");
            for (size_t k = 0; k < ligne.size(); k += max)
                lignes.push_back(ligne.substr(k, max));
        }
        return lignes;
    }

    // Majuscules (lettres ASCII et accentuées en WinAnsi)
    std::string majuscules_winansi(std::string s)
    {
        for (char& c : s)
        {
            unsigned char u = (unsigned char)c;
            if (u >= 'a' && u <= 'z') c = (char)(u - 32);
            else if (u >= 0xE0 && u <= 0xFE && u != 0xF7) c = (char)(u - 32);
            else if (u == 0x9C) c = (char)0x8C;
        }
        return s;
    }

    std::string chaine_pdf(const std::string& winansi)
    {
        std::string r = "(";
        for (char c : winansi)
        {
            if (c == '(' || c == ')' || c == '\\')
                r += '\\';
            r += c;
        }
        return r + ")";
    }

    std::string nombre(double v)
    {
        char tampon[32];
        std::snprintf(tampon, sizeof(tampon), "%.2f", v);
        return tampon;
    }


    // Style 1 « Expertise judiciaire » de template.html : règles de base et règles
    // [data-style="judiciaire"], sans la barre de choix ni les autres thèmes
    const char* STYLE_JUDICIAIRE = R"(
*, *::before, *::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: #e9eaee; color: #1c1c20; font: 15px/1.5 "Noto Sans", "Segoe UI", "Helvetica Neue", Arial, sans-serif; }
code, .hash, .mono { font-family: "Noto Sans Mono", "DejaVu Sans Mono", Consolas, monospace; font-size: .86em; }
.hash { overflow-wrap: anywhere; word-break: break-all; }
.page { max-width: 880px; margin: 24px auto; padding: 48px 56px; background: #fff; box-shadow: 0 1px 4px rgba(0,0,0,.12);
        font-family: "Noto Serif", "Liberation Serif", Georgia, "Times New Roman", serif; font-size: 15.5px; counter-reset: sec; }
.entete { margin-bottom: 28px; text-align: center; border-bottom: 3px double #111; padding-bottom: 16px; }
.entete .surtitre { font-size: 12px; text-transform: uppercase; letter-spacing: .25em; }
.entete h1 { margin: 4px 0 6px; line-height: 1.2; font-size: 26px; text-transform: uppercase; letter-spacing: .06em; }
.entete .meta { display: flex; flex-wrap: wrap; gap: 6px 22px; font-size: 13px; justify-content: center; }
section { margin: 0 0 26px; }
h2 { font-size: 19px; margin: 0 0 10px; }
section > h2 { counter-increment: sec; font-size: 16px; text-transform: uppercase; letter-spacing: .08em;
               border-bottom: 1px solid #111; padding-bottom: 3px; }
section > h2::before { content: counter(sec, upper-roman) ". "; }
h3 { font-size: 15px; margin: 16px 0 6px; }
p { margin: 0 0 8px; }
ul, ol { margin: 0 0 10px; padding-left: 22px; }
li { margin: 0 0 4px; overflow-wrap: anywhere; }
.discret { color: #555; font-size: 13px; }
.kv { display: grid; grid-template-columns: minmax(150px, 34%) 1fr; gap: 4px 16px; margin: 0 0 10px; }
.kv dt { font-weight: 600; }
.kv dd { margin: 0; overflow-wrap: anywhere; }
.tableau-conteneur { overflow-x: auto; margin: 0 0 12px; }
table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
th, td { text-align: left; vertical-align: top; padding: 7px 9px; }
th { border-bottom: 1.5px solid #111; font-weight: 700; }
td { border-bottom: 1px solid #ccc; }
td.mono { overflow-wrap: anywhere; word-break: break-all; min-width: 120px; }
pre.mono { white-space: pre-wrap; overflow-wrap: anywhere; border: 1px solid #ccc; padding: 8px 10px; margin: 0 0 12px; font-size: 12px; }
.encadre { padding: 12px 16px; margin: 0 0 12px; background: none; border: 1px solid #111; border-left-width: 4px; }
.encadre > :last-child { margin-bottom: 0; }
.encadre.danger p { font-weight: 700; }
.badge { display: inline-block; font-size: 11.5px; font-weight: 700; padding: 1px 8px; white-space: nowrap;
         background: none; color: #111; border: 1px solid #111; border-radius: 0; text-transform: uppercase; }
.signature { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-top: 18px; }
.signature .cadre { border: 1px solid #111; min-height: 90px; padding: 10px; font-size: 13px; }
.pied { margin-top: 30px; padding-top: 10px; border-top: 1px solid #d5d7de; font-size: 12px; color: #6b6b73;
        display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px; }
@media (max-width: 640px)
{
    .page { margin: 0; padding: 24px 16px; box-shadow: none; }
    .kv { grid-template-columns: 1fr; }
    .kv dd { margin-bottom: 6px; }
    .signature { grid-template-columns: 1fr; }
}
@page { size: A4; margin: 18mm 16mm 20mm;
        @bottom-right { content: "Page " counter(page) " / " counter(pages); font-size: 9pt; color: #555; } }
@media print
{
    body { background: #fff !important; }
    .page { margin: 0; padding: 0; max-width: none; box-shadow: none; }
    section { break-inside: auto; }
    h2, h3 { break-after: avoid; }
    tr, .encadre, .signature { break-inside: avoid; }
}
)";

    std::string html_basique(const Rapport& r)
    {
        std::string h = std::string("<!DOCTYPE html>\n<html lang=\"") + code_langue(langue()) +
                        "\">\n<head>\n<meta charset=\"utf-8\">\n"
                        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>" +
                        echapper_html(r.titre) + "</title>\n<style>" + STYLE_HTML + "</style>\n</head>\n<body>\n";
        bool dans_liste = false;
        for (const BlocRapport& b : r.blocs)
        {
            if (b.type != TypeBloc::PUCE && dans_liste)
            {
                h += "</ul>\n";
                dans_liste = false;
            }
            const std::string t = echapper_html(b.texte);
            switch (b.type)
            {
                case TypeBloc::TITRE:        h += "<h1>" + t + "</h1>\n"; break;
                case TypeBloc::SECTION:      h += "<h2>" + t + "</h2>\n"; break;
                case TypeBloc::SOUS_SECTION: h += "<h3>" + t + "</h3>\n"; break;
                case TypeBloc::PUCE:
                    if (!dans_liste) { h += "<ul>\n"; dans_liste = true; }
                    h += "<li>" + t + "</li>\n";
                    break;
                case TypeBloc::DANGER:  h += "<p class=\"danger\">" + t + "</p>\n"; break;
                case TypeBloc::ALERTE:  h += "<p class=\"alerte\">" + t + "</p>\n"; break;
                case TypeBloc::OK:      h += "<p class=\"ok\">" + t + "</p>\n"; break;
                case TypeBloc::DISCRET: h += "<p class=\"discret\">" + t + "</p>\n"; break;
                case TypeBloc::CLE_VALEUR: h += "<p><b>" + t + "</b> : " + echapper_html(b.valeur) + "</p>\n"; break;
                case TypeBloc::CHASSE_FIXE: h += "<pre>" + t + "</pre>\n"; break;
                case TypeBloc::TABLEAU:
                {
                    h += "<table>\n<tr>";
                    for (const std::string& c : b.colonnes)
                        h += "<th>" + echapper_html(c) + "</th>";
                    h += "</tr>\n";
                    for (const auto& ligne : b.lignes)
                    {
                        h += "<tr>";
                        for (const std::string& c : ligne)
                            h += "<td>" + echapper_html(c) + "</td>";
                        h += "</tr>\n";
                    }
                    h += "</table>\n";
                    break;
                }
                case TypeBloc::SIGNATURES:
                    h += "<p>" + t + "</p>\n<p>" + echapper_html(b.valeur) + "</p>\n";
                    break;
                default: h += "<p>" + t + "</p>\n";
            }
        }
        if (dans_liste)
            h += "</ul>\n";
        h += std::string("<footer>") + tr("Généré par Lâche mon Android !") + "</footer>\n</body>\n</html>\n";
        return h;
    }

    std::string html_judiciaire(const Rapport& r)
    {
        std::string h = std::string("<!DOCTYPE html>\n<html lang=\"") + code_langue(langue()) +
                        "\">\n<head>\n<meta charset=\"utf-8\">\n"
                        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>" +
                        echapper_html(r.titre) + "</title>\n<style>" + STYLE_JUDICIAIRE +
                        "</style>\n</head>\n<body>\n<main class=\"page\">\n";
        std::string titre = r.titre;
        for (const BlocRapport& b : r.blocs)
            if (b.type == TypeBloc::TITRE) { titre = b.texte; break; }
        h += "<header class=\"entete\">\n";
        if (!r.surtitre.empty())
            h += "<div class=\"surtitre\">" + echapper_html(r.surtitre) + "</div>\n";
        h += "<h1>" + echapper_html(titre) + "</h1>\n<div class=\"meta\">";
        for (const std::string& m : r.meta)
            h += "<span>" + echapper_html(m) + "</span>";
        h += "</div>\n</header>\n";

        bool section = false, liste = false, kv = false;
        auto fermer_listes = [&]()
        {
            if (liste) { h += "</ul>\n"; liste = false; }
            if (kv)    { h += "</dl>\n"; kv = false; }
        };
        for (const BlocRapport& b : r.blocs)
        {
            if ((b.type != TypeBloc::PUCE && liste) || (b.type != TypeBloc::CLE_VALEUR && kv))
                fermer_listes();
            const std::string t = echapper_html(b.texte);
            switch (b.type)
            {
                case TypeBloc::TITRE: break;
                case TypeBloc::SECTION:
                    if (section)
                        h += "</section>\n";
                    h += "<section>\n<h2>" + t + "</h2>\n";
                    section = true;
                    break;
                case TypeBloc::SOUS_SECTION: h += "<h3>" + t + "</h3>\n"; break;
                case TypeBloc::PUCE:
                    if (!liste) { h += "<ul>\n"; liste = true; }
                    h += "<li>" + t + "</li>\n";
                    break;
                case TypeBloc::DANGER: h += "<div class=\"encadre danger\"><p>" + t + "</p></div>\n"; break;
                case TypeBloc::ALERTE: h += "<div class=\"encadre alerte\"><p>" + t + "</p></div>\n"; break;
                case TypeBloc::OK:     h += "<div class=\"encadre ok\"><p>" + t + "</p></div>\n"; break;
                case TypeBloc::DISCRET: h += "<p class=\"discret\">" + t + "</p>\n"; break;
                case TypeBloc::CHASSE_FIXE: h += "<pre class=\"mono\">" + t + "</pre>\n"; break;
                case TypeBloc::CLE_VALEUR:
                    if (!kv) { h += "<dl class=\"kv\">\n"; kv = true; }
                    h += "<dt>" + t + "</dt><dd" + std::string(b.mono ? " class=\"mono\"" : "") + ">" +
                         echapper_html(b.valeur) + "</dd>\n";
                    break;
                case TypeBloc::TABLEAU:
                {
                    h += "<div class=\"tableau-conteneur\"><table>\n<thead><tr>";
                    for (const std::string& c : b.colonnes)
                        h += "<th>" + echapper_html(c) + "</th>";
                    h += "</tr></thead>\n<tbody>\n";
                    for (const auto& ligne : b.lignes)
                    {
                        h += "<tr>";
                        for (size_t c = 0; c < ligne.size(); ++c)
                        {
                            const Colonne s = c < b.styles.size() ? b.styles[c] : Colonne::TEXTE;
                            const std::string v = echapper_html(ligne[c]);
                            if (s == Colonne::MONO)
                                h += "<td class=\"mono\">" + v + "</td>";
                            else if (s == Colonne::BADGE && !v.empty())
                                h += "<td><span class=\"badge\">" + v + "</span></td>";
                            else
                                h += "<td>" + v + "</td>";
                        }
                        h += "</tr>\n";
                    }
                    h += "</tbody>\n</table></div>\n";
                    break;
                }
                case TypeBloc::SIGNATURES:
                {
                    auto lignes = [](std::string v)
                    {
                        for (size_t p = v.find('\n'); p != std::string::npos; p = v.find('\n', p))
                            v.replace(p, 1, "<br>");
                        return v;
                    };
                    h += "<div class=\"signature\"><div class=\"cadre\">" + lignes(t) + "</div><div class=\"cadre\">" +
                         lignes(echapper_html(b.valeur)) + "</div></div>\n";
                }
                    break;
                default: h += "<p>" + t + "</p>\n";
            }
        }
        fermer_listes();
        if (section)
            h += "</section>\n";
        h += "<footer class=\"pied\"><span>" + echapper_html(r.pied.empty() ? "Lâche mon Android !" : r.pied) +
             "</span><span>" + tr("Document confidentiel, ne contient pas l'adresse IP du téléphone") +
             "</span></footer>\n</main>\n</body>\n</html>\n";
        return h;
    }
    struct Couleur { double r, v, b; };
    const Couleur NOIR{0.07, 0.07, 0.07}, GRIS{0.42, 0.42, 0.45}, GRIS_CLAIR{0.80, 0.80, 0.80};

    struct StyleBloc
    {
        Police  police;
        double  corps;          // taille de la police (points)
        Couleur couleur;
        double  avant, apres;   // espaces verticaux
        double  retrait;        // décalage à gauche
    };

    StyleBloc style_de(TypeBloc type, bool judiciaire)
    {
        if (judiciaire) // noir et blanc, Times
            switch (type)
            {
                case TypeBloc::TITRE:        return {Police::GRASSE,  17.0, NOIR, 0, 6, 0};
                case TypeBloc::SECTION:      return {Police::GRASSE,  11.5, NOIR, 16, 6, 0};
                case TypeBloc::SOUS_SECTION: return {Police::GRASSE,  10.5, NOIR, 8, 4, 0};
                case TypeBloc::PUCE:         return {Police::NORMALE, 10.5, NOIR, 0, 3, 14};
                case TypeBloc::DANGER:       return {Police::GRASSE,  10.5, NOIR, 2, 8, 12};
                case TypeBloc::ALERTE:       return {Police::NORMALE, 10.5, NOIR, 2, 8, 12};
                case TypeBloc::OK:           return {Police::NORMALE, 10.5, NOIR, 2, 8, 12};
                case TypeBloc::DISCRET:      return {Police::NORMALE,  9.0, GRIS, 0, 5, 0};
                case TypeBloc::CHASSE_FIXE:  return {Police::MONO,     7.5, NOIR, 2, 6, 0};
                default:                     return {Police::NORMALE, 10.5, NOIR, 0, 5, 0};
            }
        switch (type)
        {
            case TypeBloc::TITRE:        return {Police::GRASSE,  20.0, {0.11, 0.11, 0.13}, 0, 10, 0};
            case TypeBloc::SECTION:      return {Police::GRASSE,  13.0, {0.20, 0.38, 0.75}, 16, 6, 0};
            case TypeBloc::SOUS_SECTION: return {Police::GRASSE,  11.0, {0.11, 0.11, 0.13}, 8, 4, 0};
            case TypeBloc::PUCE:         return {Police::NORMALE, 10.5, {0.11, 0.11, 0.13}, 0, 3, 14};
            case TypeBloc::DANGER:       return {Police::GRASSE,  10.5, {0.70, 0.15, 0.15}, 0, 5, 0};
            case TypeBloc::ALERTE:       return {Police::NORMALE, 10.5, {0.72, 0.40, 0.04}, 0, 5, 0};
            case TypeBloc::OK:           return {Police::NORMALE, 10.5, {0.15, 0.53, 0.25}, 0, 5, 0};
            case TypeBloc::DISCRET:      return {Police::NORMALE,  9.5, {0.42, 0.42, 0.45}, 0, 5, 0};
            case TypeBloc::CHASSE_FIXE:  return {Police::MONO,     7.5, {0.11, 0.11, 0.13}, 2, 6, 0};
            default:                     return {Police::NORMALE, 10.5, {0.11, 0.11, 0.13}, 0, 5, 0};
        }
    }

    // Page A4 en points
    const double PAGE_L = 595.28, PAGE_H = 841.89;
    const double MARGE_G = 56, MARGE_D = 56, MARGE_HAUT = 60, MARGE_BAS = 64;
    const double LARGEUR_UTILE = PAGE_L - MARGE_G - MARGE_D;
    const double HAUT = PAGE_H - MARGE_HAUT;

    // Mise en page : un flux de dessin par page, position verticale courante
    class Pages
    {
    public:
        explicit Pages(bool serif) : serif(serif), flux(1) {}

        const bool serif;
        std::vector<std::string> flux;
        double y = HAUT;

        bool en_haut() const { return y >= HAUT; }
        void nouvelle_page()
        {
            flux.emplace_back();
            y = HAUT;
        }
        // Passe à la page suivante si `besoin` points ne tiennent plus
        void reserver(double besoin)
        {
            if (y - besoin < MARGE_BAS && !en_haut())
                nouvelle_page();
        }
        void texte(const std::string& winansi, Police p, double corps, const Couleur& c, double x)
        {
            const char* f = p == Police::GRASSE ? "F2 " : p == Police::MONO ? "F3 " : "F1 ";
            flux.back() += "BT /" + std::string(f) + nombre(corps) + " Tf " + nombre(c.r) + " " + nombre(c.v) + " " +
                           nombre(c.b) + " rg " + nombre(x) + " " + nombre(y) + " Td " + chaine_pdf(winansi) + " Tj ET\n";
        }
        void trait(double x1, double y1, double x2, double y2, double epaisseur, const Couleur& c)
        {
            flux.back() += nombre(c.r) + " " + nombre(c.v) + " " + nombre(c.b) + " RG " + nombre(epaisseur) + " w " +
                           nombre(x1) + " " + nombre(y1) + " m " + nombre(x2) + " " + nombre(y2) + " l S\n";
        }
        void cadre(double x, double y_bas, double l, double h, double epaisseur, const Couleur& c)
        {
            flux.back() += nombre(c.r) + " " + nombre(c.v) + " " + nombre(c.b) + " RG " + nombre(epaisseur) + " w " +
                           nombre(x) + " " + nombre(y_bas) + " " + nombre(l) + " " + nombre(h) + " re S\n";
        }
        double largeur(const std::string& w, Police p, double corps) const { return largeur_texte(w, p, serif, corps); }
    };

    // ---------- Blocs ----------

    void dessiner_paragraphe(Pages& pg, const BlocRapport& b, bool judiciaire)
    {
        const StyleBloc s = style_de(b.type, judiciaire);
        const double interligne = s.corps * 1.35;
        std::string texte = vers_winansi(b.texte);
        if (judiciaire && b.type == TypeBloc::SECTION)
            texte = majuscules_winansi(texte);
        const bool encadre = judiciaire && (b.type == TypeBloc::DANGER || b.type == TypeBloc::ALERTE || b.type == TypeBloc::OK);
        const double marge_cadre = encadre ? 6.0 : 0.0;
        const double marge_haut = encadre ? 2.0 : 0.0, marge_bas = encadre ? 8.0 : 0.0; // la ligne de base est basse
        const std::vector<std::string> lignes = b.type == TypeBloc::CHASSE_FIXE
            ? couper_mono(b.texte, s.corps, LARGEUR_UTILE - s.retrait)
            : couper_lignes(texte, s.police, pg.serif, s.corps, LARGEUR_UTILE - s.retrait - marge_cadre);

        // Un titre de section ne reste jamais seul en bas de page
        double besoin = s.avant + interligne * (double)std::max<size_t>(std::min<size_t>(lignes.size(), 3), 1) + 2 * marge_cadre;
        if (b.type == TypeBloc::SECTION || b.type == TypeBloc::SOUS_SECTION)
            besoin += 4 + 10.5 * 1.35 * 2;
        if (pg.y - besoin < MARGE_BAS && !pg.en_haut())
            pg.nouvelle_page();
        else if (!pg.en_haut())
            pg.y -= s.avant;

        double haut_cadre = pg.y; // morceau d'encadré sur la page courante
        auto fermer_cadre = [&]()
        {
            if (!encadre)
                return;
            const double bas = pg.y - marge_bas;
            pg.cadre(MARGE_G, bas, LARGEUR_UTILE, haut_cadre - bas, 0.6, NOIR);
            pg.trait(MARGE_G + 1.5, bas, MARGE_G + 1.5, haut_cadre, 3, NOIR);
        };
        if (encadre)
            pg.y -= marge_haut;
        for (size_t n = 0; n < lignes.size(); ++n)
        {
            if (pg.y - interligne < MARGE_BAS)
            {
                fermer_cadre();
                pg.nouvelle_page();
                haut_cadre = pg.y;
                if (encadre)
                    pg.y -= marge_haut;
            }
            pg.y -= interligne;
            const std::string ligne = b.type == TypeBloc::CHASSE_FIXE ? vers_winansi(lignes[n]) : lignes[n];
            if (b.type == TypeBloc::PUCE && n == 0)
                pg.texte("\x95", Police::NORMALE, s.corps, s.couleur, MARGE_G + 3);
            pg.texte(ligne, s.police, s.corps, s.couleur, MARGE_G + s.retrait);
        }
        fermer_cadre();
        if (encadre)
            pg.y -= marge_bas;
        if (b.type == TypeBloc::SECTION) // filet sous le titre de section
        {
            pg.y -= 4;
            if (judiciaire)
                pg.trait(MARGE_G, pg.y, PAGE_L - MARGE_D, pg.y, 0.8, NOIR);
            else
                pg.trait(MARGE_G, pg.y, PAGE_L - MARGE_D, pg.y, 0.6, {0.85, 0.86, 0.89});
        }
        pg.y -= s.apres;
    }

    // En-tête du style judiciaire : surtitre, titre centré en capitales, méta, double filet
    void dessiner_entete(Pages& pg, const Rapport& r)
    {
        auto centrer = [&](const std::string& w, Police p, double corps, const Couleur& c)
        {
            for (const std::string& ligne : couper_lignes(w, p, pg.serif, corps, LARGEUR_UTILE))
            {
                pg.y -= corps * 1.35;
                pg.texte(ligne, p, corps, c, MARGE_G + (LARGEUR_UTILE - pg.largeur(ligne, p, corps)) / 2);
            }
        };
        if (!r.surtitre.empty())
            centrer(majuscules_winansi(vers_winansi(r.surtitre)), Police::NORMALE, 8.5, NOIR);
        pg.y -= 4;
        const BlocRapport* titre = nullptr;
        for (const BlocRapport& b : r.blocs)
            if (b.type == TypeBloc::TITRE) { titre = &b; break; }
        centrer(majuscules_winansi(vers_winansi(titre ? titre->texte : r.titre)), Police::GRASSE, 16, NOIR);
        pg.y -= 4;
        std::string meta;
        for (const std::string& m : r.meta)
            meta += (meta.empty() ? "" : "   \xC2\xB7   ") + m; // « · » entre les informations
        if (!meta.empty())
            centrer(vers_winansi(meta), Police::NORMALE, 9, NOIR);
        pg.y -= 10;
        pg.trait(MARGE_G, pg.y, PAGE_L - MARGE_D, pg.y, 0.8, NOIR);
        pg.trait(MARGE_G, pg.y - 2.5, PAGE_L - MARGE_D, pg.y - 2.5, 0.8, NOIR);
        pg.y -= 20;
    }

    void dessiner_cle_valeur(Pages& pg, const BlocRapport& b, bool judiciaire)
    {
        const double corps = 9.5, interligne = corps * 1.35;
        const double l_cle = LARGEUR_UTILE * 0.32, ecart = 10, l_val = LARGEUR_UTILE - l_cle - ecart;
        const Couleur c = judiciaire ? NOIR : Couleur{0.11, 0.11, 0.13};
        const std::vector<std::string> cle = couper_lignes(vers_winansi(b.texte), Police::GRASSE, pg.serif, corps, l_cle);
        const double corps_val = b.mono ? 8.5 : corps;
        const std::vector<std::string> val = b.mono
            ? couper_mono(b.valeur, corps_val, l_val)
            : couper_lignes(vers_winansi(b.valeur), Police::NORMALE, pg.serif, corps, l_val);
        const size_t n = std::max<size_t>(std::max(cle.size(), val.size()), 1);
        pg.reserver(interligne * (double)std::min<size_t>(n, 4));
        for (size_t k = 0; k < n; ++k)
        {
            if (pg.y - interligne < MARGE_BAS)
                pg.nouvelle_page();
            pg.y -= interligne;
            if (k < cle.size())
                pg.texte(cle[k], Police::GRASSE, corps, c, MARGE_G);
            if (k < val.size())
                pg.texte(b.mono ? vers_winansi(val[k]) : val[k], b.mono ? Police::MONO : Police::NORMALE, corps_val, c,
                         MARGE_G + l_cle + ecart);
        }
        pg.y -= 3;
    }

    void dessiner_tableau(Pages& pg, const BlocRapport& b, bool judiciaire)
    {
        const size_t nc = b.colonnes.size();
        if (nc == 0)
            return;
        const double corps = 8.5, interligne = corps * 1.3, marge = 3;
        auto style = [&](size_t c) { return c < b.styles.size() ? b.styles[c] : Colonne::TEXTE; };
        auto police = [&](size_t c) { return style(c) == Colonne::MONO ? Police::MONO : Police::NORMALE; };
        auto corps_de = [&](size_t c) { return style(c) == Colonne::MONO ? 7.5 : corps; };

        // Largeurs : selon la longueur naturelle du contenu, bornée, puis mise à l'échelle
        std::vector<double> naturelle(nc, 0), minimum(nc, 0);
        for (size_t c = 0; c < nc; ++c)
        {
            naturelle[c] = pg.largeur(vers_winansi(b.colonnes[c]), Police::GRASSE, corps);
            for (const auto& ligne : b.lignes)
                if (c < ligne.size())
                    naturelle[c] = std::max(naturelle[c], pg.largeur(vers_winansi(ligne[c]), police(c), corps_de(c)) + 8);
            naturelle[c] = std::min(std::max(naturelle[c] + 2 * marge, 40.0), LARGEUR_UTILE * 0.6);
            // Un mot de l'en-tête n'est jamais coupé
            std::istringstream mots(vers_winansi(b.colonnes[c]));
            std::string mot;
            while (mots >> mot)
                minimum[c] = std::max(minimum[c], pg.largeur(mot, Police::GRASSE, corps) + 2 * marge + 1);
            naturelle[c] = std::max(naturelle[c], minimum[c]);
        }
        double total = 0;
        for (double l : naturelle)
            total += l;
        // Mise à l'échelle sur la largeur utile, sans descendre sous le minimum d'une colonne
        std::vector<double> largeur(nc);
        double fixe = 0, souple = 0;
        for (size_t c = 0; c < nc; ++c)
            largeur[c] = naturelle[c] * LARGEUR_UTILE / total;
        for (size_t c = 0; c < nc; ++c)
        {
            if (largeur[c] < minimum[c])
                fixe += minimum[c];
            else
                souple += naturelle[c];
        }
        if (fixe > 0 && souple > 0)
            for (size_t c = 0; c < nc; ++c)
                largeur[c] = largeur[c] < minimum[c] ? minimum[c] : naturelle[c] * (LARGEUR_UTILE - fixe) / souple;

        const Couleur texte = judiciaire ? NOIR : Couleur{0.11, 0.11, 0.13};
        const Couleur filet = judiciaire ? GRIS_CLAIR : Couleur{0.85, 0.86, 0.89};

        auto cellules = [&](const std::vector<std::string>& ligne, bool entete)
        {
            std::vector<std::vector<std::string>> r(nc);
            for (size_t c = 0; c < nc; ++c)
            {
                const std::string t = c < ligne.size() ? ligne[c] : "";
                const double l = largeur[c] - 2 * marge - (style(c) == Colonne::BADGE && !entete ? 6 : 0);
                if (entete)
                    r[c] = couper_lignes(vers_winansi(t), Police::GRASSE, pg.serif, corps, l);
                else if (style(c) == Colonne::MONO)
                    r[c] = couper_mono(t, corps_de(c), l);
                else
                    r[c] = couper_lignes(vers_winansi(t), Police::NORMALE, pg.serif,
                                         corps, l);
            }
            return r;
        };
        auto hauteur = [&](const std::vector<std::vector<std::string>>& cel)
        {
            size_t n = 1;
            for (const auto& c : cel)
                n = std::max(n, c.size());
            return (double)n * interligne + 2 * marge;
        };
        auto dessiner_ligne = [&](const std::vector<std::vector<std::string>>& cel, bool entete)
        {
            const double h = hauteur(cel), haut = pg.y;
            double x = MARGE_G;
            for (size_t c = 0; c < nc; ++c)
            {
                double yl = haut - marge;
                for (const std::string& l : cel[c])
                {
                    yl -= interligne;
                    pg.y = yl + 2;
                    const bool badge = style(c) == Colonne::BADGE && !entete;
                    const std::string w = style(c) == Colonne::MONO && !entete ? vers_winansi(l) : l;
                    pg.texte(badge ? majuscules_winansi(w) : w, entete ? Police::GRASSE : police(c),
                             entete ? corps : corps_de(c), texte, x + marge + (badge ? 3 : 0));
                    if (badge)
                        pg.cadre(x + marge, yl - 0.5, pg.largeur(majuscules_winansi(w), Police::NORMALE, corps) + 6,
                                 interligne, 0.5, judiciaire ? NOIR : texte);
                }
                x += largeur[c];
            }
            pg.y = haut - h;
            pg.trait(MARGE_G, pg.y, PAGE_L - MARGE_D, pg.y, entete ? (judiciaire ? 1.2 : 0.8) : 0.4,
                     entete ? texte : filet);
        };

        // Lignes de texte [debut, fin[ de chaque cellule (morceau d'une ligne trop haute pour une page)
        auto tranche = [&](const std::vector<std::vector<std::string>>& cel, size_t debut, size_t fin)
        {
            std::vector<std::vector<std::string>> r(nc);
            for (size_t c = 0; c < nc; ++c)
                for (size_t k = debut; k < fin && k < cel[c].size(); ++k)
                    r[c].push_back(cel[c][k]);
            return r;
        };

        const auto entete = cellules(b.colonnes, true);
        pg.y -= 2;
        pg.reserver(hauteur(entete) + interligne * 2 + 2 * marge);
        dessiner_ligne(entete, true);
        for (const auto& ligne : b.lignes)
        {
            const auto cel = cellules(ligne, false);
            if (pg.y - hauteur(cel) < MARGE_BAS)
            {
                pg.nouvelle_page();
                dessiner_ligne(entete, true); // en-tête répété
            }
            // Une ligne plus haute qu'une page entière est coupée : chaque morceau remplit la place
            // restante, puis la suite continue sur la page suivante (rien ne sort de la page)
            size_t total = 1;
            for (const auto& c : cel)
                total = std::max(total, c.size());
            size_t debut = 0;
            while (true)
            {
                // (+1e-6 : une ligne qui tient tout juste n'est pas coupée à cause d'un arrondi)
                const size_t place = std::max<size_t>(1, (size_t)((pg.y - MARGE_BAS - 2 * marge) / interligne + 1e-6));
                if (total - debut <= place)
                {
                    dessiner_ligne(debut == 0 ? cel : tranche(cel, debut, total), false);
                    break;
                }
                dessiner_ligne(tranche(cel, debut, debut + place), false);
                debut += place;
                pg.nouvelle_page();
                dessiner_ligne(entete, true);
            }
        }
        pg.y -= 8;
    }

    void dessiner_signatures(Pages& pg, const BlocRapport& b, bool judiciaire)
    {
        const double h = 80, ecart = 20, l = (LARGEUR_UTILE - ecart) / 2;
        pg.reserver(h + 10);
        pg.y -= 6;
        const Couleur c = judiciaire ? NOIR : Couleur{0.45, 0.45, 0.5};
        const std::string textes[2] = {b.texte, b.valeur};
        for (int k = 0; k < 2; ++k)
        {
            const double x = MARGE_G + k * (l + ecart);
            pg.cadre(x, pg.y - h, l, h, 0.6, c);
            const double y0 = pg.y;
            std::istringstream paragraphes(textes[k]); // un saut de ligne commence une nouvelle ligne
            std::string paragraphe;
            while (std::getline(paragraphes, paragraphe))
                for (const std::string& ligne : couper_lignes(vers_winansi(paragraphe), Police::NORMALE, pg.serif, 9, l - 12))
                {
                    pg.y -= 12;
                    pg.texte(ligne, Police::NORMALE, 9, c, x + 6);
                }
            pg.y = y0;
        }
        pg.y -= h + 10;
    }
}

namespace rapport
{
    std::string romain(int n)
    {
        static const std::pair<int, const char*> valeurs[] = {
            {1000, "M"}, {900, "CM"}, {500, "D"}, {400, "CD"}, {100, "C"}, {90, "XC"},
            {50, "L"}, {40, "XL"}, {10, "X"}, {9, "IX"}, {5, "V"}, {4, "IV"}, {1, "I"}};
        std::string r;
        for (const auto& [v, s] : valeurs)
            while (n >= v)
            {
                r += s;
                n -= v;
            }
        return r;
    }

    std::string en_pdf(const Rapport& r)
    {
        const bool judiciaire = r.style == StyleRapport::JUDICIAIRE;
        Pages pg(judiciaire);
        if (judiciaire)
            dessiner_entete(pg, r);

        int section = 0;
        for (const BlocRapport& b : r.blocs)
            switch (b.type)
            {
                case TypeBloc::TITRE:
                    if (!judiciaire)
                        dessiner_paragraphe(pg, b, false);
                    break;
                case TypeBloc::SECTION:
                    if (judiciaire)
                    {
                        BlocRapport numerote = b;
                        numerote.texte = romain(++section) + ". " + b.texte;
                        dessiner_paragraphe(pg, numerote, true);
                    }
                    else
                        dessiner_paragraphe(pg, b, false);
                    break;
                case TypeBloc::CLE_VALEUR: dessiner_cle_valeur(pg, b, judiciaire); break;
                case TypeBloc::TABLEAU:    dessiner_tableau(pg, b, judiciaire); break;
                case TypeBloc::SIGNATURES: dessiner_signatures(pg, b, judiciaire); break;
                default:                   dessiner_paragraphe(pg, b, judiciaire);
            }

        // Pied de page : texte (ou nom du programme) et numéro de page « Page X / Y »
        const Couleur pied = judiciaire ? GRIS : Couleur{0.42, 0.42, 0.45};
        const std::vector<std::string>& pages = pg.flux;
        for (size_t p = 0; p < pages.size(); ++p)
        {
            const std::string gauche = vers_winansi(r.pied.empty() ? "Lâche mon Android !" : r.pied);
            const std::string droite = "Page " + std::to_string(p + 1) + " / " + std::to_string(pages.size());
            const std::string couleur = nombre(pied.r) + " " + nombre(pied.v) + " " + nombre(pied.b) + " rg ";
            pg.flux[p] += "BT /F1 8 Tf " + couleur + nombre(MARGE_G) + " 36 Td " + chaine_pdf(gauche) + " Tj ET\n";
            pg.flux[p] += "BT /F1 8 Tf " + couleur +
                          nombre(PAGE_L - MARGE_D - largeur_texte(droite, Police::NORMALE, judiciaire, 8)) +
                          " 36 Td " + chaine_pdf(droite) + " Tj ET\n";
        }

        // --- Objets du fichier PDF ---
        // 1 catalogue, 2 arbre des pages, 3 à 5 polices, 6 informations, puis page + contenu par page
        std::vector<std::string> objets;
        std::string kids;
        for (size_t p = 0; p < pages.size(); ++p)
            kids += std::to_string(7 + 2 * p) + " 0 R ";
        const std::string normale = judiciaire ? "Times-Roman" : "Helvetica";
        const std::string grasse  = judiciaire ? "Times-Bold" : "Helvetica-Bold";
        objets.push_back("<< /Type /Catalog /Pages 2 0 R >>");
        objets.push_back("<< /Type /Pages /Kids [ " + kids + "] /Count " + std::to_string(pages.size()) + " >>");
        objets.push_back("<< /Type /Font /Subtype /Type1 /BaseFont /" + normale + " /Encoding /WinAnsiEncoding >>");
        objets.push_back("<< /Type /Font /Subtype /Type1 /BaseFont /" + grasse + " /Encoding /WinAnsiEncoding >>");
        objets.push_back("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>");
        std::string infos = "<< /Title " + chaine_pdf(vers_winansi(r.titre)) + " /Producer " +
                            chaine_pdf(vers_winansi("Lâche mon Android !"));
        if (r.date_creation.size() == 14 && r.date_creation.find_first_not_of("0123456789") == std::string::npos)
            infos += " /CreationDate (D:" + r.date_creation + "Z)";
        objets.push_back(infos + " >>");
        for (size_t p = 0; p < pages.size(); ++p)
        {
            objets.push_back("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 " + nombre(PAGE_L) + " " + nombre(PAGE_H) +
                             "] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents " +
                             std::to_string(8 + 2 * p) + " 0 R >>");
            objets.push_back("<< /Length " + std::to_string(pages[p].size()) + " >>\nstream\n" + pages[p] +
                             "endstream");
        }

        std::string pdf = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
        std::vector<size_t> positions;
        for (size_t i = 0; i < objets.size(); ++i)
        {
            positions.push_back(pdf.size());
            pdf += std::to_string(i + 1) + " 0 obj\n" + objets[i] + "\nendobj\n";
        }
        const size_t debut_xref = pdf.size();
        pdf += "xref\n0 " + std::to_string(objets.size() + 1) + "\n0000000000 65535 f \n";
        for (size_t pos : positions)
        {
            char ligne[24];
            std::snprintf(ligne, sizeof(ligne), "%010zu 00000 n \n", pos);
            pdf += ligne;
        }
        pdf += "trailer\n<< /Size " + std::to_string(objets.size() + 1) + " /Root 1 0 R /Info 6 0 R >>\n"
               "startxref\n" + std::to_string(debut_xref) + "\n%%EOF\n";
        return pdf;
    }

    std::string en_html(const Rapport& r)
    {
        return r.style == StyleRapport::JUDICIAIRE ? html_judiciaire(r) : html_basique(r);
    }

    fs::path dossier_documents()
    {
        const char* home = std::getenv("HOME");
        const std::string maison = home ? home : ".";

        // ~/.config/user-dirs.dirs : XDG_DOCUMENTS_DIR="$HOME/Documents" (nom traduit selon la langue)
        std::istringstream lignes(lire_fichier(dossier_configuration() / "user-dirs.dirs"));
        std::string ligne;
        while (std::getline(lignes, ligne))
        {
            ligne = nettoyer(ligne);
            const std::string cle = "XDG_DOCUMENTS_DIR=";
            if (ligne.rfind(cle, 0) != 0)
                continue;
            std::string valeur = ligne.substr(cle.size());
            if (valeur.size() >= 2 && valeur.front() == '"' && valeur.back() == '"')
                valeur = valeur.substr(1, valeur.size() - 2);
            if (valeur.rfind("$HOME", 0) == 0)
                valeur = maison + valeur.substr(5);
            // Un dossier Documents égal au dossier personnel signifie « désactivé »
            if (!valeur.empty() && valeur.front() == '/' && fs::path(valeur) != fs::path(maison))
                return valeur;
        }
        return fs::path(maison) / "Documents";
    }

    bool enregistrer(const Rapport& r, FormatRapport format, const std::string& nom_base,
                     fs::path& chemin, std::string& erreur)
    {
        const fs::path dossier = dossier_documents();
        std::error_code ec;
        fs::create_directories(dossier, ec);
        if (ec)
        {
            erreur = tr("Impossible de créer le dossier {} : {}", {dossier.string(), ec.message()});
            return false;
        }

        // Jamais d'écrasement : « nom.pdf », puis « nom_2.pdf », « nom_3.pdf »... La création
        // exclusive (O_EXCL) rend le test et l'écriture indivisibles ; 0600 dès la création.
        const std::string extension = format == FormatRapport::PDF ? ".pdf" : ".html";
        const std::string contenu = format == FormatRapport::PDF ? en_pdf(r) : en_html(r);
        for (int n = 1; n < 1000; ++n)
        {
            chemin = dossier / (nom_base + (n == 1 ? "" : "_" + std::to_string(n)) + extension);
            if (fs::exists(chemin, ec) || fs::is_symlink(chemin, ec))
                continue;
            if (ecrire_fichier_exclusif(chemin, contenu, erreur))
                return true;
            if (!fs::exists(chemin, ec)) // échec qui n'est pas « le fichier existe déjà »
                return false;
        }
        erreur = tr("Trop de rapports portent déjà ce nom dans {}.", {dossier.string()});
        return false;
    }
}
