// Lache mon Android ! - Rapports d'analyse (PDF ou HTML)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#pragma once
// Un rapport est une suite de blocs (titres, paragraphes, puces, tableaux...) indépendante du format.
// Il est ensuite écrit en PDF (généré ici, sans bibliothèque) ou en HTML (une seule page autonome).
// Deux apparences : BASIQUE (rapport simple) et JUDICIAIRE (rapport complet : serif, noir et
// blanc, sections numérotées en chiffres romains, comme le style 1 de template.html).

#include <filesystem>
#include <string>
#include <vector>

enum class TypeBloc
{
    TITRE,        // titre du rapport
    SECTION,      // titre de section (numéroté I., II.... en style judiciaire)
    SOUS_SECTION, // titre de sous-section
    TEXTE,        // paragraphe
    PUCE,         // élément de liste
    DANGER,       // paragraphe en rouge (encadré en style judiciaire)
    ALERTE,       // paragraphe en orange (encadré en style judiciaire)
    OK,           // paragraphe en vert (encadré en style judiciaire)
    DISCRET,      // paragraphe en gris (précisions)
    CLE_VALEUR,   // paire « clé : valeur » (texte = clé, valeur = valeur)
    TABLEAU,      // tableau (colonnes, lignes)
    CHASSE_FIXE,  // texte à chasse fixe, lignes conservées (extraits de sorties)
    SIGNATURES,   // deux cadres de signature (texte = gauche, valeur = droite)
};

// Apparence d'une colonne de tableau
enum class Colonne { TEXTE, MONO, BADGE };

struct BlocRapport
{
    BlocRapport(TypeBloc t, std::string tx = "") : type(t), texte(std::move(tx)) {}

    TypeBloc    type;
    std::string texte;  // UTF-8
    std::string valeur; // CLE_VALEUR, SIGNATURES
    bool        mono = false; // CLE_VALEUR : valeur à chasse fixe
    std::vector<std::string>              colonnes; // TABLEAU : en-têtes
    std::vector<Colonne>                  styles;   // TABLEAU : apparence de chaque colonne (TEXTE par défaut)
    std::vector<std::vector<std::string>> lignes;   // TABLEAU : cellules
};

enum class StyleRapport { BASIQUE, JUDICIAIRE };

struct Rapport
{
    std::string titre;              // titre du document (métadonnées, onglet du navigateur)
    std::vector<BlocRapport> blocs;

    StyleRapport style = StyleRapport::BASIQUE;
    std::string surtitre;           // au-dessus du titre (style judiciaire)
    std::vector<std::string> meta;  // sous le titre : référence, version, date (style judiciaire)
    std::string pied;               // pied de page (gauche) ; vide : nom du programme
    std::string date_creation;      // « AAAAMMJJHHMMSS » en UTC, pour /CreationDate du PDF (vide : absente)

    void ajouter(TypeBloc type, const std::string& texte) { blocs.push_back({type, texte}); }
    void cle_valeur(const std::string& cle, const std::string& valeur, bool mono = false)
    {
        BlocRapport b{TypeBloc::CLE_VALEUR, cle};
        b.valeur = valeur;
        b.mono   = mono;
        blocs.push_back(b);
    }
    void tableau(const std::vector<std::string>& colonnes, const std::vector<std::vector<std::string>>& lignes,
                 const std::vector<Colonne>& styles = {})
    {
        BlocRapport b{TypeBloc::TABLEAU, ""};
        b.colonnes = colonnes;
        b.lignes   = lignes;
        b.styles   = styles;
        blocs.push_back(b);
    }
    void signatures(const std::string& gauche, const std::string& droite)
    {
        BlocRapport b{TypeBloc::SIGNATURES, gauche};
        b.valeur = droite;
        blocs.push_back(b);
    }
};

enum class FormatRapport { PDF, HTML };

namespace rapport
{
    std::string en_html(const Rapport& r);
    std::string en_pdf(const Rapport& r);

    // Chiffres romains (1 → « I », 4 → « IV ») pour la numérotation des sections
    std::string romain(int n);

    // Dossier Documents de l'utilisateur (XDG_DOCUMENTS_DIR, sinon ~/Documents)
    std::filesystem::path dossier_documents();

    // Écrit le rapport dans le dossier Documents sous le nom `nom_base` + extension, sans écraser
    // un fichier existant (un numéro est ajouté). Fichier créé en 0600, de façon atomique (O_EXCL).
    // Renvoie false et remplit `erreur` en cas d'échec.
    bool enregistrer(const Rapport& r, FormatRapport format, const std::string& nom_base,
                     std::filesystem::path& chemin, std::string& erreur);
}
