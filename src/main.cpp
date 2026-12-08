// Lache mon Android ! - Interface, connexion ADB et debloat
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include <iostream>
#include <string>
#include <cstdlib>
#include <unistd.h> // access

#include <SDL2/SDL.h>
#include <SDL2/SDL_opengl.h>
#include <SDL2/SDL_image.h>

#include "imgui.h"
#include "imgui_impl_sdl2.h"
#include "imgui_impl_opengl3.h"
#include "imgui_stdlib.h" // InputText avec std::string

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <thread>
#include <vector>

#include "adb.h"            // adb embarqué, connexion, commandes sur le téléphone
#include "alternatives.h" // alternatives libres : catalogue, version et logo
#include "association.h"  // association du PC au téléphone (adb pair)
#include "conseils_espion.h" // avertissement avant de supprimer un logiciel espion
#include "analyse.h"        // analyse du téléphone (InfosAppareil, detection_info)
#include "catalogue_apps.h" // applications connues (nom_de, alternative_de)
#include "config.h"         // fichier de configuration (langue)
#include "decouverte.h"   // découverte automatique du port du débogage sans fil
#include "modeles_telephone.h" // modèles reconnus et leur photo
#include "generation.h"   // rapport complet : collecte, dossier de preuve, horodatage
#include "langue.h"       // traduction : tr("texte français")
#include "rapport.h"      // rapports d'analyse (PDF ou HTML)
#include "rapport_analyse.h" // contenu du rapport basique
#include "outils.h"   // executer, nettoyer, paquet_valide
#include "securite.h" // détection de logiciels espions
#include "tuto.h"     // tutoriel de connexion (étapes en carrousel)
#include "uad.h"      // liste de debloat UAD-ng
#include "usb.h"      // téléphones branchés en USB
#include "version.h"  // numéro de version du programme

// Action demandée par un clic dans une liste
enum TypeAction { AUCUNE, DESACTIVER, DESINSTALLER, REACTIVER, REINSTALLER, REMPLACER };
struct Action
{
    TypeAction type = AUCUNE;
    std::string paquet;
    std::string nom;
};

// Couleurs de l'interface (un seul accent, style Fossify)
const ImVec4 COULEUR_ACCENT = ImVec4(0.40f, 0.60f, 0.95f, 1.0f);
const ImVec4 COULEUR_DANGER = ImVec4(0.90f, 0.45f, 0.45f, 1.0f);
const ImVec4 COULEUR_ALERTE = ImVec4(0.95f, 0.70f, 0.35f, 1.0f);
const ImVec4 COULEUR_OK     = ImVec4(0.45f, 0.75f, 0.50f, 1.0f);

// Couleur d'accent avec transparence (sélection, surlignage)
ImVec4 accent_transparent(float alpha)
{
    return ImVec4(COULEUR_ACCENT.x, COULEUR_ACCENT.y, COULEUR_ACCENT.z, alpha);
}

// Texte en police grasse (police normale si la grasse est absente)
void texte_gras(ImFont* police_grasse, const std::string& texte)
{
    if (police_grasse) ImGui::PushFont(police_grasse);
    ImGui::TextUnformatted(texte.c_str());
    if (police_grasse) ImGui::PopFont();
}

void texte_gras(ImFont* police_grasse, const std::string& texte, const ImVec4& couleur)
{
    ImGui::PushStyleColor(ImGuiCol_Text, couleur);
    texte_gras(police_grasse, texte);
    ImGui::PopStyleColor();
}

// Ouvre une fenêtre modale centrée, sans barre de titre, de largeur fixe (hauteur automatique).
// Renvoie true si elle est ouverte : terminer alors par ImGui::EndPopup().
bool debut_modale(const char* id, float largeur)
{
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Always, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(largeur, 0));
    return ImGui::BeginPopupModal(id, nullptr,
        ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove);
}

// Largeur de chaque bouton pour en mettre `nombre` côte à côte sur toute la largeur disponible
float largeur_boutons(int nombre)
{
    return (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x * (nombre - 1)) / nombre;
}

// Style des titres de section : espace au-dessus, police grasse, couleur ; fermé par fin_titre
void debut_titre(ImFont* police_grasse, const ImVec4& couleur)
{
    ImGui::Dummy(ImVec2(0, 6));
    if (police_grasse) ImGui::PushFont(police_grasse);
    ImGui::PushStyleColor(ImGuiCol_Text, couleur);
}

void fin_titre(ImFont* police_grasse)
{
    ImGui::PopStyleColor();
    if (police_grasse) ImGui::PopFont();
}

// Titre de section suivi du nombre d'éléments
void titre_section(ImFont* police_grasse, const char* titre, int nombre, ImVec4 couleur = COULEUR_ACCENT)
{
    debut_titre(police_grasse, couleur);
    ImGui::TextUnformatted(titre);
    fin_titre(police_grasse);
    ImGui::SameLine();
    ImGui::TextDisabled("%d", nombre);
}

// Avertissement en haut des résultats quand l'analyse n'a pas pu aller jusqu'au bout
void avertissement_incomplet(const InfosAppareil& infos)
{
    if (!infos.incomplet)
        return;
    ImGui::PushTextWrapPos(0.0f);
    ImGui::TextColored(COULEUR_ALERTE, tr("Analyse incomplète : %s."), infos.raison_incomplet.c_str());
    ImGui::TextDisabled("%s", tr("Les listes ci-dessous peuvent être fausses ou partielles. "
                              "Déconnecte-toi puis reconnecte le téléphone pour relancer l'analyse."));
    ImGui::PopTextWrapPos();
}

// Petit bouton discret (couleur des champs, peu de marge)
bool petit_bouton(const char* texte, float largeur, bool destructif = false)
{
    const ImGuiStyle& s = ImGui::GetStyle();
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(s.FramePadding.x * 0.5f, s.FramePadding.y));
    ImGui::PushStyleColor(ImGuiCol_Button,        s.Colors[ImGuiCol_FrameBg]);
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, s.Colors[ImGuiCol_FrameBgHovered]);
    ImGui::PushStyleColor(ImGuiCol_ButtonActive,  s.Colors[ImGuiCol_FrameBgActive]);
    if (destructif)
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.90f, 0.55f, 0.55f, 1.0f));
    const bool clic = ImGui::Button(texte, ImVec2(largeur, 0));
    ImGui::PopStyleColor(destructif ? 4 : 3);
    ImGui::PopStyleVar();
    return clic;
}

// Petit bouton à droite d'un en-tête (titre + ligne discrète), centré sur ses deux lignes :
// « Générer un rapport » une fois connecté, « Connexion USB » avant.
// `haut_entete` = position Y du début de l'en-tête.
bool bouton_entete(const char* texte, float haut_entete)
{
    const ImVec2 suite = ImGui::GetCursorPos(); // position après l'en-tête, rétablie à la fin
    const ImGuiStyle& s = ImGui::GetStyle();
    const float largeur = ImGui::CalcTextSize(texte).x + s.FramePadding.x * 2.0f;
    const float hauteur_entete = suite.y - s.ItemSpacing.y - haut_entete;
    ImGui::SetCursorPos(ImVec2(ImGui::GetWindowContentRegionMax().x - largeur,
                               haut_entete + (hauteur_entete - ImGui::GetFrameHeight()) * 0.5f));
    const bool clic = petit_bouton(texte, largeur);
    ImGui::SetCursorPos(suite);
    return clic;
}

// Fenêtre d'erreur modale (même style que la confirmation de désinstallation)
void fenetre_erreur(ImFont* police_grasse, const char* id, const std::string& titre, const std::string& message)
{
    if (!debut_modale(id, 420))
        return;
    texte_gras(police_grasse, titre);
    ImGui::PushTextWrapPos(0.0f);
    ImGui::TextDisabled("%s", message.c_str());
    ImGui::PopTextWrapPos();
    ImGui::Dummy(ImVec2(0, 4));
    if (petit_bouton(tr("Fermer"), -FLT_MIN))
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

// Infobulle d'une appli : paquet, description UAD-ng, applis qui en dépendent
void infobulle_app(const AppTrouvee& app)
{
    if (!ImGui::BeginItemTooltip())
        return;
    ImGui::PushTextWrapPos(ImGui::GetFontSize() * 28.0f);
    ImGui::TextDisabled("%s", app.paquet.c_str());
    if (!app.description.empty())
        ImGui::TextUnformatted(app.description.c_str());
    if (!app.requis_par.empty())
        ImGui::TextColored(COULEUR_ALERTE, tr("Nécessaire à : %s"), app.requis_par.c_str());
    ImGui::PopTextWrapPos();
    ImGui::EndTooltip();
}

// Titre de section repliable (fermé par défaut), même style que titre_section
bool titre_repliable(ImFont* police_grasse, const char* titre, int nombre, const char* id)
{
    debut_titre(police_grasse, COULEUR_ACCENT);
    ImGui::PushStyleColor(ImGuiCol_Header, ImVec4(0, 0, 0, 0));
    const std::string etiquette = std::string(titre) + "  (" + std::to_string(nombre) + ")###" + id;
    const bool ouvert = ImGui::TreeNodeEx(etiquette.c_str(),
        ImGuiTreeNodeFlags_NoTreePushOnOpen | ImGuiTreeNodeFlags_SpanAvailWidth);
    ImGui::PopStyleColor();
    fin_titre(police_grasse);
    return ouvert;
}

// Bouton d'une colonne d'action dans une liste d'applis (rouge si destructif)
struct BoutonListe
{
    const char* texte;
    TypeAction  type;
    bool        destructif;
};

// Textes traduits à l'affichage (table_apps) : la langue n'est pas encore choisie à l'initialisation
const std::vector<BoutonListe> BOUTONS_RETIRER   = {{a_traduire("Désactiver"), DESACTIVER, false},
                                                    {a_traduire("Désinstaller"), DESINSTALLER, true}};
const std::vector<BoutonListe> BOUTONS_REMPLACER = {{a_traduire("Remplacer"), REMPLACER, false},
                                                    {a_traduire("Désactiver"), DESACTIVER, false},
                                                    {a_traduire("Désinstaller"), DESINSTALLER, true}};

// Alternative libre proposée pour une ligne (nullptr : pas de bouton « Remplacer »).
// Seules les AppTrouvee peuvent en avoir une.
const std::string* alternative_proposee(const AppTrouvee& app)
{
    return app.alternative.empty() ? nullptr : &app.alternative;
}
template <typename T>
const std::string* alternative_proposee(const T&)
{
    return nullptr;
}

// Table d'applis : colonne nom dessinée par `decrire` (qui renvoie le nom de l'action), puis un bouton par colonne
template <typename T, typename Fonction>
void table_apps(const char* id, const std::vector<T>& apps, const std::vector<BoutonListe>& boutons,
                Action& action, Fonction decrire)
{
    const float marge = ImGui::GetStyle().FramePadding.x;
    ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(3, 3));
    if (ImGui::BeginTable(id, 1 + (int)boutons.size(), ImGuiTableFlags_SizingStretchProp))
    {
        ImGui::TableSetupColumn("nom", ImGuiTableColumnFlags_WidthStretch);
        for (const BoutonListe& b : boutons)
            ImGui::TableSetupColumn(tr(b.texte), ImGuiTableColumnFlags_WidthFixed, ImGui::CalcTextSize(tr(b.texte)).x + marge);

        for (const T& app : apps)
        {
            ImGui::PushID(app.paquet.c_str());
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::AlignTextToFramePadding();
            const std::string nom = decrire(app);
            const std::string* alternative = alternative_proposee(app);

            for (const BoutonListe& b : boutons)
            {
                ImGui::TableNextColumn();
                if (b.type == REMPLACER && !alternative)
                    continue;
                if (petit_bouton(tr(b.texte), -FLT_MIN, b.destructif))
                    action = {b.type, app.paquet, nom};
                if (b.type == REMPLACER)
                    ImGui::SetItemTooltip(tr("par %s"), alternative->c_str());
            }
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    ImGui::PopStyleVar();
}

// Liste d'applis de l'analyse (« Aucune » si vide) ; survol du nom : paquet, description UAD-ng, dépendances
void afficher_liste_apps(const char* id, const std::vector<AppTrouvee>& apps,
                         const std::vector<BoutonListe>& boutons, Action& action)
{
    if (apps.empty())
    {
        ImGui::TextDisabled("%s", tr("Aucune"));
        return;
    }
    table_apps(id, apps, boutons, action, [](const AppTrouvee& app)
    {
        ImGui::TextUnformatted(app.nom.c_str());
        infobulle_app(app);
        return app.nom;
    });
}

// ================== Sécurité (logiciels espions) ==================

// Ligne discrète : état de la base d'indicateurs + lien de mise à jour. Renvoie true si clic.
bool ligne_base_indicateurs(bool maj_en_cours, const std::string& message_maj)
{
    bool clic = false;
    if (maj_en_cours)
        ImGui::TextDisabled("%s", tr("Mise à jour de la base anti-espions..."));
    else
    {
        const size_t n = securite::nombre_indicateurs();
        if (n == 0)
            ImGui::TextColored(COULEUR_ALERTE, "%s", tr("Base anti-espions absente"));
        else
        {
            const std::string date = securite::date_mise_a_jour();
            const std::string texte = tr("Base anti-espions : {} indicateurs", {std::to_string(n)}) +
                                      (date.empty() ? "" : " · " + date);
            ImGui::TextDisabled("%s", texte.c_str());
        }
        ImGui::SameLine();
        clic = ImGui::TextLink(n == 0 ? tr("Télécharger") : tr("Mettre à jour"));
        ImGui::SetItemTooltip("%s", tr("Indicateurs de compromission du projet MVT\n"
                                    "(Amnesty International, Echap, Citizen Lab, Google...)"));
    }
    if (!maj_en_cours)
    {
        const size_t n_uad = uad::nombre();
        if (n_uad == 0)
            ImGui::TextColored(COULEUR_ALERTE, "%s", tr("Liste de debloat UAD-ng absente : clique sur « Mettre à jour » ci-dessus"));
        else
            ImGui::TextDisabled(tr("Liste de debloat UAD-ng : %zu applis"), n_uad);
    }
    if (!message_maj.empty())
    {
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextDisabled("%s", message_maj.c_str());
        ImGui::PopTextWrapPos();
    }
    return clic;
}

// Section « Sécurité » : logiciels espions connus, accès sensibles, réglages affaiblis
void afficher_securite(ImFont* police_grasse, const RapportSecurite& r, Action& action)
{
    // --- Logiciels espions connus ---
    if (!r.detections.empty() || !r.traces.empty())
    {
        titre_section(police_grasse, tr("Logiciels espions détectés"),
                      (int)(r.detections.size() + r.traces.size()), COULEUR_DANGER);

        // Applis : on peut les désactiver / désinstaller
        table_apps("##espions", r.detections, BOUTONS_RETIRER, action, [](const Detection& d)
        {
            ImGui::TextColored(COULEUR_DANGER, "%s", d.menace.c_str());
            ImGui::SetItemTooltip(tr("Paquet : %s\nCorrespondance : %s\nSource : %s"),
                                  d.paquet.c_str(), tr(d.preuve).c_str(), d.source.c_str());
            ImGui::SameLine();
            ImGui::TextDisabled("%s", d.paquet.c_str());
            return d.menace;
        });

        // Traces (processus, fichiers, propriétés) : rien à désinstaller, on informe
        for (const Trace& t : r.traces)
        {
            ImGui::TextColored(COULEUR_DANGER, "%s", t.menace.c_str());
            ImGui::SetItemTooltip(tr("Correspondance : %s\nSource : %s"), t.preuve.c_str(), t.source.c_str());
            ImGui::SameLine();
            ImGui::TextDisabled("%s : %s", t.preuve.c_str(), t.element.c_str());
        }
        if (!r.traces.empty())
        {
            ImGui::PushTextWrapPos(0.0f);
            ImGui::TextDisabled("%s", tr("Ces traces ne se suppriment pas d'ici : fais analyser le téléphone "
                                      "(MVT, ligne d'aide Amnesty Tech ou Access Now)."));
            ImGui::PopTextWrapPos();
        }
    }
    else
    {
        titre_section(police_grasse, tr("Sécurité"), 0);
        if (r.indicateurs_verifies > 0 && !r.non_verifies.empty())
        {
            std::string non_faites;
            for (const std::string& c : r.non_verifies)
                non_faites += (non_faites.empty() ? "" : ", ") + tr(c); // libellés gardés en français (comparés)
            ImGui::PushTextWrapPos(0.0f);
            ImGui::TextColored(COULEUR_ALERTE, "%s", tr("Aucun logiciel espion connu parmi ce qui a pu être vérifié : "
                                                     "recherche incomplète, impossible de conclure"));
            ImGui::TextDisabled(tr("Non vérifié : %s. Relance l'analyse."), non_faites.c_str());
            ImGui::PopTextWrapPos();
        }
        else if (r.indicateurs_verifies > 0)
            ImGui::TextColored(COULEUR_OK, "%s", tr("Aucun logiciel espion connu détecté"));
        else
            ImGui::TextColored(COULEUR_ALERTE, "%s", tr("Télécharge la base anti-espions pour lancer la recherche"));
    }

    // --- Réglages affaiblis ---
    for (const std::string& alerte : r.alertes)
    {
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextColored(COULEUR_ALERTE, "• %s", tr(alerte).c_str()); // alertes gardées en français (comparées)
        ImGui::PopTextWrapPos();
    }

    // --- Applis tierces avec des accès sensibles ---
    if (!r.a_surveiller.empty())
    {
        titre_section(police_grasse, tr("Accès sensibles à vérifier"), (int)r.a_surveiller.size());
        table_apps("##sensibles", r.a_surveiller, BOUTONS_RETIRER, action, [](const AppSensible& a)
        {
            const std::string nom = nom_de(a.paquet);
            ImGui::TextUnformatted(nom.c_str());

            std::string acces, aide;
            auto ajouter = [&](bool actif, const char* etiquette, const char* explication)
            {
                if (!actif) return;
                acces += (acces.empty() ? "" : " · ") + std::string(etiquette);
                aide  += std::string("\n• ") + explication;
            };
            ajouter(a.accessibilite,  tr("accessibilité"),  tr("Accessibilité : peut lire l'écran et agir à ta place"));
            ajouter(a.administrateur, tr("administrateur"), tr("Administrateur : retire-lui ce droit avant de la désinstaller "
                                                              "(Paramètres > Sécurité > Applis d'administration)"));
            ajouter(a.notifications,  tr("notifications"),  tr("Notifications : lit tous tes messages et codes reçus"));
            ImGui::SetItemTooltip(tr("%s\nPas forcément malveillante : vérifie que tu l'as installée toi-même.%s"),
                                  a.paquet.c_str(), aide.c_str());

            ImGui::SameLine();
            ImGui::TextDisabled("%s", acces.c_str());
            if (a.hors_magasin)
            {
                ImGui::SameLine();
                ImGui::TextColored(COULEUR_ALERTE, "%s", tr("· hors magasin"));
                ImGui::SetItemTooltip("%s", tr("Installée depuis un fichier APK ou par ADB, "
                                            "comme le sont souvent les logiciels espions."));
            }
            return nom;
        });
    }
}

// Fenêtre « Générer un rapport » : type (basique ou complet), format du basique (PDF, HTML),
// saisie du rapport complet. Le rapport complet est généré dans un thread.
struct ChoixRapport
{
    int         type = 0;        // 0 = basique, 1 = complet
    int         format = 0;      // 0 = PDF (par défaut), 1 = HTML
    std::string message;         // résultat de la dernière génération
    bool        reussi = false;

    // Rapport complet (saisie gardée tant que le programme tourne)
    rapport_complet::Saisie saisie;
    collecte::Options       options;
    std::string             destination;  // dossier où créer le dossier de preuve
    int                     horodatage = 0; // 0 = heure système (non certifiée), 1 = serveur RFC 3161
    std::string             url_horodatage;

    // Génération en cours : protégé par `verrou` (écrit par le thread, lu par l'interface)
    std::mutex        verrou;
    std::thread       thread;
    std::atomic<bool> en_cours{false};
    std::string       progres;
    bool              termine = false;
    generation::Bilan bilan;
};

// Une ligne de saisie : libellé au-dessus, champ sur toute la largeur
bool champ_texte(const char* libelle, const char* id, std::string& valeur, const char* indice = "")
{
    ImGui::TextUnformatted(libelle);
    ImGui::SetNextItemWidth(-1);
    return ImGui::InputTextWithHint(id, indice, &valeur);
}

void saisie_rapport_complet(ImFont* police_grasse, ChoixRapport& choix)
{
    rapport_complet::Saisie& s = choix.saisie;
    auto titre = [&](const char* t)
    {
        ImGui::Dummy(ImVec2(0, 4));
        texte_gras(police_grasse, t);
    };

    titre(tr("Cadre de l'examen"));
    ImGui::Checkbox(tr("Ce téléphone est celui de la personne qui demande l'examen"), &s.telephone_du_demandeur);
    ImGui::TextDisabled("%s", tr("Examiner le téléphone d'une autre personne à son insu est une infraction : "
                              "le programme ne le permet pas."));
    ImGui::Checkbox(tr("La/le titulaire a donné son consentement écrit"), &s.consentement);
    champ_texte(tr("Date du consentement"), "##date_consentement", s.date_consentement, "28/11/2026");
    ImGui::Checkbox(tr("Je déclare n'avoir aucun lien avec les parties"), &s.independance);
    ImGui::Checkbox(tr("Le débogage a été activé par la/le titulaire pour l'examen"), &s.debogage_active_pour_examen);

    titre(tr("Examinateur et dossier"));
    champ_texte(tr("Examinateur (nom, prénom)"), "##examinateur", s.examinateur);
    champ_texte(tr("Fonction et organisme"), "##qualite", s.qualite, tr("bénévole formé·e, association..."));
    champ_texte(tr("Demandeur"), "##demandeur", s.demandeur, tr("la/le titulaire du téléphone"));
    champ_texte(tr("Numéro de dossier"), "##reference", s.reference, "LMA-2026-0042");
    champ_texte(tr("Objet de l'examen"), "##objet", s.objet, tr("rechercher un logiciel espion et dater son installation"));
    champ_texte(tr("Lieu"), "##lieu", s.lieu);
    champ_texte(tr("Version du rapport"), "##version", s.version, "1.0");
    champ_texte(tr("Remplace (correction d'un rapport précédent)"), "##remplace", s.remplace, "LMA-2026-0042 version 1.0");

    titre(tr("Téléphone"));
    ImGui::TextUnformatted(tr("État à la réception"));
    ImGui::InputTextMultiline("##etat_reception", &s.etat_reception, ImVec2(-1, ImGui::GetTextLineHeight() * 3));
    champ_texte(tr("IMEI relevé avec *#06# (si le programme ne peut pas le lire)"), "##imei", s.imei_manuel);

    titre(tr("Chaîne de possession"));
    int a_retirer = -1;
    for (size_t k = 0; k < s.possession.size(); ++k)
    {
        rapport_complet::Possession& p = s.possession[k];
        ImGui::PushID((int)k);
        const float l = (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x * 4 - 70) / 4;
        ImGui::SetNextItemWidth(l); ImGui::InputTextWithHint("##date", tr("date et heure"), &p.date); ImGui::SameLine();
        ImGui::SetNextItemWidth(l); ImGui::InputTextWithHint("##de", tr("de"), &p.de); ImGui::SameLine();
        ImGui::SetNextItemWidth(l); ImGui::InputTextWithHint("##a", tr("à"), &p.a); ImGui::SameLine();
        ImGui::SetNextItemWidth(l); ImGui::InputTextWithHint("##motif", tr("motif"), &p.motif); ImGui::SameLine();
        if (ImGui::Button(tr("Retirer"), ImVec2(70, 0)))
            a_retirer = (int)k;
        ImGui::PopID();
    }
    if (a_retirer >= 0)
        s.possession.erase(s.possession.begin() + a_retirer);
    if (s.possession.size() < 20 && ImGui::Button(tr("Ajouter une remise du téléphone")))
        s.possession.push_back({});

    titre(tr("Collectes sensibles (désactivées par défaut)"));
    ImGui::TextDisabled("%s", tr("Elles exposent la vie privée de la/du titulaire. Ne les coche qu'avec son accord explicite : "
                              "l'accord sera noté dans le rapport."));
    collecte::Options& o = choix.options;
    ImGui::Checkbox(tr("Utilisation des applis (usagestats)"), &o.usagestats);
    ImGui::Checkbox(tr("Localisation (location)"), &o.localisation);
    ImGui::Checkbox(tr("Réseaux Wi-Fi (wifi)"), &o.wifi);
    ImGui::Checkbox(tr("Comptes (account)"), &o.comptes);
    ImGui::Checkbox(tr("Bases de données des applis (dbinfo)"), &o.bases);
    ImGui::Checkbox(tr("Journal système (logcat)"), &o.logcat);
    ImGui::Checkbox(tr("Rapport de bogue complet (bugreport, plusieurs minutes)"), &o.bugreport);

    titre(tr("Dossier de preuve"));
    champ_texte(tr("Créer le dossier de preuve dans"), "##destination", choix.destination);
    ImGui::TextDisabled("%s", tr("Un dossier neuf y est créé (fichiers lisibles par toi seul, jamais écrasés). "
                              "Une clé USB convient."));

    titre(tr("Horodatage"));
    ImGui::RadioButton(tr("Heure système du PC (non certifiée)"), &choix.horodatage, 0);
    ImGui::RadioButton(tr("Serveur d'horodatage RFC 3161"), &choix.horodatage, 1);
    if (choix.horodatage == 1)
    {
        champ_texte(tr("Adresse du serveur"), "##url_tsa", choix.url_horodatage, "https://...");
        ImGui::TextDisabled("%s", tr("Seule l'empreinte SHA-256 de hashes.csv est envoyée à ce serveur. Fait par un prestataire "
                                  "qualifié, l'horodatage a une présomption d'exactitude (eIDAS, article 41). "
                                  "En cas d'échec, l'heure système est notée."));
    }
}

void fenetre_rapport(ImFont* police_grasse, const InfosAppareil& infos, ChoixRapport& choix,
                     const std::string& cible, bool telephone_occupe, const std::vector<std::string>& actions_session)
{
    if (!debut_modale("Rapport", choix.type == 1 ? 640.0f : 460.0f))
        return;

    // Fin de la génération du rapport complet (thread) : on récupère le bilan
    const bool en_cours = choix.en_cours;
    std::string progres;
    {
        std::lock_guard<std::mutex> garde(choix.verrou);
        progres = choix.progres;
        if (choix.termine)
        {
            choix.termine = false;
            const generation::Bilan& b = choix.bilan;
            choix.reussi = b.reussi;
            if (b.reussi)
            {
                choix.message = tr("Dossier de preuve créé : {}\nSHA-256 de hashes.csv : {}\nHorodatage : {}",
                                   {b.dossier.string(), b.sha256_hashes, b.horodatage});
                for (const std::string& a : b.avertissements)
                    choix.message += "\n" + a;
            }
            else
                choix.message = b.erreur;
        }
    }
    if (!en_cours && choix.thread.joinable())
        choix.thread.join();

    texte_gras(police_grasse, tr("Générer un rapport"));
    ImGui::PushTextWrapPos(0.0f);

    // --- Type de rapport ---
    ImGui::BeginDisabled(en_cours);
    ImGui::RadioButton(tr("Basique"), &choix.type, 0);
    ImGui::Indent();
    ImGui::TextDisabled("%s", tr("Résumé de l'analyse : appareil, logiciels espions, accès sensibles, "
                              "réglages, nombre d'applis, et les limites de l'analyse."));
    ImGui::Unindent();
    ImGui::RadioButton(tr("Complet"), &choix.type, 1);
    ImGui::Indent();
    ImGui::TextDisabled("%s", tr("Pour une analyse par un expert, ou pour servir de pièce à conviction en justice : "
                              "nouvelle collecte en lecture seule, dossier de preuve (sorties brutes, empreintes), "
                              "rapport HTML et PDF."));
    ImGui::Unindent();
    ImGui::EndDisabled();

    ImGui::Dummy(ImVec2(0, 2));
    ImGui::Separator();

    if (choix.type == 0)
    {
        // --- Format ---
        ImGui::TextDisabled("%s", tr("Format"));
        ImGui::RadioButton("PDF", &choix.format, 0);
        ImGui::SameLine(0.0f, 24.0f);
        ImGui::RadioButton("HTML", &choix.format, 1);
        std::string dossier = rapport::dossier_documents().string(); // affiché avec « ~ » pour le dossier personnel
        if (const char* home = std::getenv("HOME"); home && *home && dossier.rfind(home, 0) == 0)
            dossier = "~" + dossier.substr(std::string(home).size());
        ImGui::TextDisabled(tr("Enregistré dans %s"), dossier.c_str());
        if (infos.incomplet)
            ImGui::TextColored(COULEUR_ALERTE, "%s", tr("L'analyse est incomplète : le rapport le signalera."));
    }
    else
    {
        if (choix.destination.empty())
            choix.destination = rapport::dossier_documents().string();
        const float hauteur = ImGui::GetMainViewport()->Size.y * 0.55f;
        ImGui::BeginChild("saisie_complet", ImVec2(0, hauteur), ImGuiChildFlags_None);
        ImGui::BeginDisabled(en_cours);
        saisie_rapport_complet(police_grasse, choix);
        ImGui::EndDisabled();
        ImGui::EndChild();
        if (en_cours)
            ImGui::TextColored(COULEUR_OK, tr("En cours : %s"), progres.c_str());
        else if (telephone_occupe)
            ImGui::TextColored(COULEUR_ALERTE, "%s", tr("Une action est en cours sur le téléphone : attends qu'elle se termine."));
    }

    if (!choix.message.empty() && !en_cours)
        ImGui::TextColored(choix.reussi ? COULEUR_OK : COULEUR_ALERTE, "%s", choix.message.c_str());
    ImGui::PopTextWrapPos();
    ImGui::Dummy(ImVec2(0, 4));

    // --- Boutons ---
    const float l = largeur_boutons(2);
    ImGui::BeginDisabled(en_cours);
    if (petit_bouton(choix.reussi ? tr("Fermer") : tr("Annuler"), l))
        ImGui::CloseCurrentPopup();
    ImGui::SameLine();
    ImGui::BeginDisabled(choix.type == 1 && telephone_occupe);
    if (petit_bouton(tr("Générer"), l))
    {
        if (choix.type == 0)
        {
            std::filesystem::path chemin;
            std::string erreur;
            const FormatRapport format = choix.format == 0 ? FormatRapport::PDF : FormatRapport::HTML;
            choix.reussi = rapport::enregistrer(rapport_basique(infos), format, nom_fichier_rapport(infos), chemin, erreur);
            // Le dossier est affiché au-dessus : le message ne donne que le nom du fichier
            choix.message = choix.reussi ? tr("Rapport enregistré : {}", {chemin.filename().string()}) : erreur;
            std::clog << "[RAPPORT] " << (choix.reussi ? "Rapport enregistré : " + chemin.string() : erreur) << std::endl;
        }
        else
        {
            generation::Demande d;
            d.cible = cible;
            d.options = choix.options;
            d.saisie = choix.saisie;
            d.destination = choix.destination;
            d.horodater = choix.horodatage == 1;
            d.url_horodatage = nettoyer(choix.url_horodatage);
            d.actions_session = actions_session;
            d.version_programme = VERSION;
            std::string erreur;
            if (!generation::verifier(d, erreur))
            {
                choix.reussi = false;
                choix.message = erreur;
            }
            else
            {
                if (choix.thread.joinable())
                    choix.thread.join();
                choix.message.clear();
                choix.reussi = false;
                choix.progres = tr("préparation");
                choix.en_cours = true;
                choix.thread = std::thread([&choix, d]()
                {
                    generation::Bilan b = generation::generer(d, [&choix](const std::string& t)
                    {
                        std::lock_guard<std::mutex> garde(choix.verrou);
                        choix.progres = t;
                    });
                    {
                        std::lock_guard<std::mutex> garde(choix.verrou);
                        choix.bilan = std::move(b);
                        choix.termine = true;
                    }
                    choix.en_cours = false;
                });
            }
        }
    }
    ImGui::EndDisabled();
    ImGui::EndDisabled();
    ImGui::EndPopup();
}

// Contenu de la fenêtre « Association » (modifié par le thread de l'interface seulement)
struct EtatAssociation
{
    std::string ip;           // téléphone à associer (adresse vérifiée à l'ouverture)
    int  port = 0;            // port d'association : annoncé en mDNS, ou saisi à la main
    bool port_saisi = false;  // saisi à la main : l'annonce mDNS ne l'écrase plus
    char code[7] = {};        // code à 6 chiffres
    std::string message;      // erreur de la dernière tentative
    std::string detail;       // réponse brute d'adb (diagnostic)
    bool fermer = false;      // association réussie : la fenêtre se ferme
};

// Fenêtre « Association » : port d'association (trouvé tout seul si le téléphone l'annonce)
// et code à 6 chiffres. Renvoie true quand l'utilisateur lance l'association avec des valeurs valides.
bool fenetre_association(ImFont* police_grasse, EtatAssociation& a, bool en_cours)
{
    if (!debut_modale("Association", 460))
        return false;
    if (a.fermer)
    {
        ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return false;
    }

    texte_gras(police_grasse, tr("Associer ce PC au téléphone"));
    ImGui::PushTextWrapPos(0.0f);
    ImGui::TextDisabled("%s", tr("À faire une seule fois. Sur le téléphone : Options pour les développeurs > "
                              "Débogage sans fil > Associer l'appareil avec un code. Laisse cette fenêtre "
                              "ouverte sur le téléphone jusqu'à la fin."));
    ImGui::PopTextWrapPos();
    ImGui::Dummy(ImVec2(0, 2));
    ImGui::TextDisabled(tr("Téléphone : %s"), a.ip.c_str());
    ImGui::Dummy(ImVec2(0, 2));

    ImGui::BeginDisabled(en_cours);
    ImGui::TextDisabled("%s", tr("Port d'association"));
    ImGui::SetNextItemWidth(-FLT_MIN);
    if (ImGui::InputInt("##port_association", &a.port, 0, 0))
    {
        a.port = std::clamp(a.port, 0, 65535);
        a.port_saisi = true;
    }
    if (!a.port_saisi)
        ImGui::TextDisabled("%s", a.port > 0 ? tr("Trouvé automatiquement.")
                                             : tr("Recherche du téléphone... Tu peux aussi recopier le port affiché."));
    ImGui::TextDisabled("%s", tr("Code d'association (6 chiffres)"));
    ImGui::SetNextItemWidth(-FLT_MIN);
    const bool entree = ImGui::InputText("##code_association", a.code, sizeof(a.code),
        ImGuiInputTextFlags_CharsDecimal | ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::EndDisabled();

    if (!a.message.empty())
    {
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextColored(COULEUR_ALERTE, "%s", a.message.c_str());
        if (!a.detail.empty())
            ImGui::TextDisabled(tr("Réponse d'adb : %s"), a.detail.c_str());
        ImGui::PopTextWrapPos();
    }
    ImGui::Dummy(ImVec2(0, 4));

    // Pendant l'association (30 s au plus), la fenêtre ne peut pas être fermée : le résultat
    // arrive toujours fenêtre ouverte
    const bool pret = !en_cours && a.port >= 1 && a.port <= 65535 && association::code_valide(a.code);
    const float l = largeur_boutons(2);
    ImGui::BeginDisabled(en_cours);
    if (petit_bouton(tr("Annuler"), l))
        ImGui::CloseCurrentPopup();
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(!pret);
    bool associer = petit_bouton(en_cours ? tr("Association...") : tr("Associer"), l);
    ImGui::EndDisabled();

    associer = (associer || entree) && pret;
    if (associer)
    {
        a.message.clear();
        a.detail.clear();
    }
    ImGui::EndPopup();
    return associer;
}

// Fenêtre « Connexion USB » : liste des téléphones branchés (mise à jour par un thread),
// l'utilisateur choisit le sien. Renvoie true quand il demande la connexion : `choisi`
// contient alors le numéro de série, déjà vérifié par AppareilUsb::connectable.
bool fenetre_usb(ImFont* police_grasse, const ListeUsb& liste, bool liste_prete, std::string& choisi)
{
    if (!debut_modale("Choix USB", 460))
        return false;

    const ImGuiStyle& style = ImGui::GetStyle();
    texte_gras(police_grasse, tr("Connexion USB"));
    ImGui::PushTextWrapPos(0.0f);
    ImGui::TextDisabled("%s", tr("Branche le téléphone par câble, active « Débogage USB » dans les options "
                              "pour les développeurs, puis choisis-le."));
    ImGui::PopTextWrapPos();
    ImGui::Dummy(ImVec2(0, 2));

    // Le choix doit toujours désigner un appareil prêt de la liste ; s'il n'y en a qu'un, il est choisi d'office
    const AppareilUsb* selection = nullptr;
    int prets = 0;
    const AppareilUsb* seul_pret = nullptr;
    for (const AppareilUsb& a : liste.appareils)
    {
        if (!a.connectable())
            continue;
        ++prets;
        seul_pret = &a;
        if (a.serie == choisi)
            selection = &a;
    }
    if (!selection)
        selection = prets == 1 ? seul_pret : nullptr;
    choisi = selection ? selection->serie : "";

    // --- Liste (deux lignes par appareil : nom, puis numéro de série) ---
    bool connecter = false;
    const float hauteur_ligne = ImGui::GetTextLineHeight() * 2.0f + style.FramePadding.y * 2.0f;
    // Trois lignes si la fenêtre de l'appli est assez haute, sinon ce qui reste (au moins une ligne et demie)
    const float hauteur_aide = ImGui::GetTextLineHeightWithSpacing() * 4.0f;
    const float reste = ImGui::GetMainViewport()->Size.y - 40.0f            // marge autour de la fenêtre
                      - (ImGui::GetCursorPosY() + style.WindowPadding.y)   // titre et description
                      - hauteur_aide - ImGui::GetTextLineHeightWithSpacing()
                      - ImGui::GetFrameHeightWithSpacing() - 4.0f - style.ItemSpacing.y * 3.0f;
    const float hauteur_liste = std::max(hauteur_ligne * 1.5f + style.WindowPadding.y * 2.0f,
        std::min(reste, hauteur_ligne * 3.0f + style.ItemSpacing.y * 2.0f + style.WindowPadding.y * 2.0f));
    // Fond de la liste = couleur des champs : la ligne choisie prend l'accent bleu, le survol s'éclaircit
    ImGui::PushStyleColor(ImGuiCol_ChildBg,       style.Colors[ImGuiCol_FrameBg]);
    ImGui::PushStyleColor(ImGuiCol_Border,        ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_Header,        accent_transparent(0.28f));
    ImGui::PushStyleColor(ImGuiCol_HeaderHovered, ImVec4(0.29f, 0.29f, 0.31f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_HeaderActive,  accent_transparent(0.40f));
    ImGui::BeginChild("##appareils_usb", ImVec2(0, hauteur_liste), ImGuiChildFlags_Borders);
    if (liste.appareils.empty())
    {
        const char* texte = liste_prete ? tr("Aucun téléphone détecté") : tr("Recherche des téléphones...");
        const ImVec2 taille = ImGui::CalcTextSize(texte);
        const ImVec2 zone = ImGui::GetContentRegionAvail();
        ImGui::SetCursorPos(ImVec2((ImGui::GetWindowWidth() - taille.x) * 0.5f,
                                   ImGui::GetCursorPosY() + (zone.y - taille.y) * 0.5f));
        ImGui::TextDisabled("%s", texte);
    }
    for (const AppareilUsb& a : liste.appareils)
    {
        const bool pret = a.connectable();
        ImGui::PushID(a.serie.c_str());
        ImGui::BeginDisabled(!pret);
        if (ImGui::Selectable("##appareil", selection == &a, ImGuiSelectableFlags_AllowDoubleClick,
                              ImVec2(0, hauteur_ligne)))
        {
            choisi = a.serie;
            if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))
                connecter = true;
        }
        ImGui::EndDisabled();

        // Texte dessiné par-dessus la ligne (sans ajouter d'élément qui déplacerait le curseur)
        const ImVec2 haut  = ImGui::GetItemRectMin();
        const ImVec2 bas   = ImGui::GetItemRectMax();
        const float marge  = style.FramePadding.x;
        const float y1     = haut.y + style.FramePadding.y;
        const float y2     = y1 + ImGui::GetTextLineHeight();
        ImDrawList* dessin = ImGui::GetWindowDrawList();
        const ImU32 couleur_nom   = ImGui::GetColorU32(pret ? ImGuiCol_Text : ImGuiCol_TextDisabled);
        const ImU32 couleur_serie = ImGui::GetColorU32(ImGuiCol_TextDisabled);
        const std::string etat    = usb::etat_court(a);
        const ImU32 couleur_etat  = ImGui::GetColorU32(pret ? COULEUR_OK : COULEUR_ALERTE);
        const float largeur_etat  = ImGui::CalcTextSize(etat.c_str()).x;
        dessin->PushClipRect(haut, ImVec2(bas.x - largeur_etat - marge * 2.0f, bas.y), true);
        dessin->AddText(ImVec2(haut.x + marge, y1), couleur_nom, a.nom().c_str());
        dessin->AddText(ImVec2(haut.x + marge, y2), couleur_serie, a.serie.c_str());
        dessin->PopClipRect();
        dessin->AddText(ImVec2(bas.x - marge - largeur_etat, haut.y + (hauteur_ligne - ImGui::GetTextLineHeight()) * 0.5f),
                        couleur_etat, etat.c_str());
        ImGui::PopID();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(5);

    // --- Aide : erreur d'adb, conseils pour les appareils pas prêts, ou liste vide ---
    // Hauteur fixe : la fenêtre ne change pas de taille (et les boutons ne bougent pas sous la souris)
    // quand la liste se met à jour
    ImGui::BeginChild("##aide_usb", ImVec2(0, hauteur_aide));
    ImGui::PushTextWrapPos(0.0f);
    if (!liste.erreur.empty())
        ImGui::TextColored(COULEUR_ALERTE, tr("adb ne répond pas : %s"), liste.erreur.c_str());
    std::vector<std::string> conseils;
    for (const AppareilUsb& a : liste.appareils)
    {
        const std::string c = usb::conseil(a);
        if (!c.empty() && std::find(conseils.begin(), conseils.end(), c) == conseils.end())
            conseils.push_back(c);
    }
    for (const std::string& c : conseils)
        ImGui::TextColored(COULEUR_ALERTE, "%s", c.c_str());
    if (liste_prete && liste.appareils.empty() && liste.erreur.empty())
        ImGui::TextDisabled("%s", tr("Vérifie que le câble transmet les données (certains ne font que charger) "
                                  "et que le téléphone est déverrouillé."));
    ImGui::PopTextWrapPos();
    ImGui::EndChild();
    ImGui::TextDisabled("%s", tr("La liste se met à jour toute seule."));
    ImGui::Dummy(ImVec2(0, 4));

    // --- Boutons ---
    const float l = largeur_boutons(2);
    if (petit_bouton(tr("Annuler"), l))
    {
        choisi.clear();
        ImGui::CloseCurrentPopup();
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(choisi.empty());
    if (petit_bouton(tr("Se connecter"), l))
        connecter = true;
    ImGui::EndDisabled();

    connecter = connecter && !choisi.empty();
    if (connecter)
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
    return connecter;
}

struct Photo
{
    GLuint texture = 0;
    int l = 0, h = 0;
};

// Crée une texture OpenGL à partir de pixels RGBA (`pixels_par_ligne` : largeur réelle d'une ligne en mémoire)
Photo texture_rgba(const void* pixels, int l, int h, int pixels_par_ligne)
{
    Photo photo;
    photo.l = l;
    photo.h = h;
    glGenTextures(1, &photo.texture);
    glBindTexture(GL_TEXTURE_2D, photo.texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, pixels_par_ligne);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, l, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    return photo;
}

// Charge une image (BMP ou PNG, avec transparence) en texture OpenGL (texture = 0 si échec)
Photo charger_photo(const std::string& chemin)
{
    SDL_Surface* brute = IMG_Load(chemin.c_str());
    if (!brute)
    {
        std::cerr << "Image introuvable : " << chemin << std::endl;
        return Photo();
    }
    SDL_Surface* rgba = SDL_ConvertSurfaceFormat(brute, SDL_PIXELFORMAT_ABGR8888, 0);
    SDL_FreeSurface(brute);
    if (!rgba)
        return Photo();

    const Photo photo = texture_rgba(rgba->pixels, rgba->w, rgba->h, rgba->pitch / 4);
    SDL_FreeSurface(rgba);
    return photo;
}

// ================== Fenêtre « Tutoriel » ==================

// Images de la vidéo du tuto : gardées compressées en mémoire (≈ 3,5 Mo), une seule est décodée
// à la fois dans une texture réutilisée (une texture par image prendrait plus de 100 Mo).
struct LecteurTuto
{
    std::vector<std::string> images; // JPEG compressés, dans l'ordre
    bool charge = false;             // dossier déjà lu (une seule fois, à la première ouverture)
    Photo image;                     // texture de l'image affichée
    int affichee = -1;               // index de l'image dans la texture (-1 : aucune)
};

// Lit image_001.jpg, image_002.jpg... jusqu'à la première absente (le tuto s'affiche sans vidéo si aucune)
void charger_tuto(LecteurTuto& lecteur, const std::string& dossier)
{
    lecteur.charge = true;
    for (int i = 0; i < 1000; ++i)
    {
        std::ifstream f(dossier + tuto::nom_image(i), std::ios::binary);
        if (!f)
            break;
        lecteur.images.emplace_back(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    }
    if (lecteur.images.empty())
        std::cerr << "Images du tuto introuvables : " << dossier << std::endl;
}

// Décode l'image `index` dans la texture du lecteur si elle n'y est pas déjà
void preparer_image_tuto(LecteurTuto& lecteur, int index)
{
    if (index == lecteur.affichee || index < 0 || index >= (int)lecteur.images.size())
        return;
    lecteur.affichee = index; // même en cas d'échec : pas de nouvel essai à chaque image
    const std::string& jpeg = lecteur.images[index];
    SDL_Surface* brute = IMG_Load_RW(SDL_RWFromConstMem(jpeg.data(), (int)jpeg.size()), 1);
    SDL_Surface* rgba = brute ? SDL_ConvertSurfaceFormat(brute, SDL_PIXELFORMAT_ABGR8888, 0) : nullptr;
    SDL_FreeSurface(brute);
    if (!rgba)
    {
        std::cerr << "Image du tuto illisible : " << tuto::nom_image(index) << std::endl;
        return;
    }
    if (lecteur.image.texture && lecteur.image.l == rgba->w && lecteur.image.h == rgba->h)
    {
        glBindTexture(GL_TEXTURE_2D, lecteur.image.texture);
        glPixelStorei(GL_UNPACK_ROW_LENGTH, rgba->pitch / 4);
        glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, rgba->w, rgba->h, GL_RGBA, GL_UNSIGNED_BYTE, rgba->pixels);
        glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    }
    else
    {
        if (lecteur.image.texture)
            glDeleteTextures(1, &lecteur.image.texture);
        lecteur.image = texture_rgba(rgba->pixels, rgba->w, rgba->h, rgba->pitch / 4);
    }
    SDL_FreeSurface(rgba);
}

// Position dans le tuto (modifiée par le thread de l'interface seulement)
struct EtatTuto
{
    tuto::Mode mode = tuto::SANS_FIL;
    int etape = 0;
    double temps = 0.0; // secondes de lecture depuis l'arrivée sur l'étape
    bool pause = false;
};

// Fenêtre « Tutoriel » : carrousel d'étapes (vidéo à gauche, explication à droite),
// onglets « Sans fil » / « USB », flèches du clavier pour changer d'étape
void fenetre_tuto(ImFont* police_grasse, EtatTuto& t, LecteurTuto& lecteur)
{
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    if (!debut_modale("Tutoriel", std::min(640.0f, vp->Size.x - 40.0f)))
        return;

    const ImGuiStyle& style = ImGui::GetStyle();
    auto aller_a = [&](int etape)
    {
        t.etape = std::clamp(etape, 0, (int)tuto::etapes(t.mode).size() - 1);
        t.temps = 0.0;
        t.pause = false;
    };

    // --- En-tête : titre et choix du mode ---
    texte_gras(police_grasse, tr("Connecter ton téléphone"));
    const char* modes[] = {tr("Sans fil"), "USB"};
    float largeur_modes = style.ItemSpacing.x;
    for (const char* m : modes)
        largeur_modes += ImGui::CalcTextSize(m).x + style.FramePadding.x * 3.0f;
    ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - largeur_modes);
    for (int m = 0; m < 2; ++m)
    {
        if (m > 0)
            ImGui::SameLine();
        const bool actif = (t.mode == m);
        if (actif)
            ImGui::PushStyleColor(ImGuiCol_Text, COULEUR_ACCENT);
        if (petit_bouton(modes[m], ImGui::CalcTextSize(modes[m]).x + style.FramePadding.x * 3.0f) && !actif)
        {
            t.mode = (tuto::Mode)m;
            aller_a(0);
        }
        if (actif)
            ImGui::PopStyleColor();
    }
    const int nb_etapes = (int)tuto::etapes(t.mode).size();
    t.etape = std::clamp(t.etape, 0, nb_etapes - 1);
    const tuto::Etape& e = tuto::etapes(t.mode)[t.etape];
    ImGui::Dummy(ImVec2(0, 4));

    // --- Vidéo : extrait de l'étape joué en boucle, clic pour pause / lecture ---
    if (!t.pause)
        t.temps += ImGui::GetIO().DeltaTime;
    const float hauteur = std::clamp(vp->Size.y - 280.0f, 200.0f, 420.0f);
    const float largeur = hauteur * 288.0f / 616.0f; // proportions des images du tuto
    const int index = tuto::image_a(e, t.temps, (int)lecteur.images.size());
    preparer_image_tuto(lecteur, index);
    const ImVec2 coin = ImGui::GetCursorScreenPos();
    const ImVec2 fin(coin.x + largeur, coin.y + hauteur);
    ImDrawList* dessin = ImGui::GetWindowDrawList();
    const float arrondi = 10.0f;
    if (index >= 0 && lecteur.affichee == index && lecteur.image.texture)
        dessin->AddImageRounded((ImTextureID)(intptr_t)lecteur.image.texture, coin, fin,
                                ImVec2(0, 0), ImVec2(1, 1), IM_COL32_WHITE, arrondi);
    else
    {
        dessin->AddRectFilled(coin, fin, ImGui::GetColorU32(ImGuiCol_FrameBg), arrondi);
        const char* absent = tr("Vidéo indisponible");
        const ImVec2 l = ImGui::CalcTextSize(absent);
        dessin->AddText(ImVec2(coin.x + (largeur - l.x) * 0.5f, coin.y + (hauteur - l.y) * 0.5f),
                        ImGui::GetColorU32(ImGuiCol_TextDisabled), absent);
    }
    ImGui::InvisibleButton("##video_tuto", ImVec2(largeur, hauteur));
    const bool anime = index >= 0 && e.fin > e.debut;
    if (anime && ImGui::IsItemClicked())
        t.pause = !t.pause;
    if (anime)
        ImGui::SetItemTooltip("%s", t.pause ? tr("Clic : reprendre la vidéo") : tr("Clic : mettre la vidéo en pause"));
    if (anime && t.pause)
    {
        const char* pause = tr("En pause");
        const ImVec2 l = ImGui::CalcTextSize(pause);
        const ImVec2 p(coin.x + (largeur - l.x) * 0.5f, fin.y - l.y - 16.0f);
        dessin->AddRectFilled(ImVec2(p.x - 8, p.y - 4), ImVec2(p.x + l.x + 8, p.y + l.y + 4),
                              IM_COL32(0, 0, 0, 170), 6.0f);
        dessin->AddText(p, IM_COL32_WHITE, pause);
    }

    // --- Explication de l'étape ---
    ImGui::SameLine(0.0f, style.ItemSpacing.x * 3.0f);
    ImGui::BeginGroup();
    ImGui::PushStyleColor(ImGuiCol_Text, COULEUR_ACCENT);
    ImGui::Text(tr("Étape %d sur %d"), t.etape + 1, nb_etapes);
    ImGui::PopStyleColor();
    ImGui::PushTextWrapPos(ImGui::GetWindowContentRegionMax().x);
    texte_gras(police_grasse, tr(e.titre));
    ImGui::Dummy(ImVec2(0, 2));
    ImGui::TextUnformatted(tr(e.texte));
    ImGui::PopTextWrapPos();
    ImGui::EndGroup();
    ImGui::Dummy(ImVec2(0, 6));

    // --- Points du carrousel (cliquables) ---
    {
        const float rayon = 4.0f, ecart = 14.0f;
        const float l = (nb_etapes - 1) * ecart + rayon * 2.0f;
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float x0 = p.x + (ImGui::GetContentRegionAvail().x - l) * 0.5f + rayon;
        for (int i = 0; i < nb_etapes; ++i)
        {
            const ImVec2 centre(x0 + i * ecart, p.y + rayon + 2.0f);
            ImGui::SetCursorScreenPos(ImVec2(centre.x - ecart * 0.5f, p.y));
            ImGui::PushID(i);
            if (ImGui::InvisibleButton("##point", ImVec2(ecart, rayon * 2.0f + 4.0f)))
                aller_a(i);
            ImGui::PopID();
            const bool survol = ImGui::IsItemHovered();
            dessin->AddCircleFilled(centre, i == t.etape ? rayon + 1.0f : rayon,
                i == t.etape ? ImGui::GetColorU32(COULEUR_ACCENT)
                             : ImGui::GetColorU32(survol ? ImGuiCol_Text : ImGuiCol_TextDisabled));
        }
        ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + rayon * 2.0f + 4.0f));
        ImGui::Dummy(ImVec2(0, 4));
    }

    // --- Boutons : Fermer | Précédent | Suivant (ou Terminer) ---
    const float l = largeur_boutons(3);
    bool fermer = petit_bouton(tr("Fermer"), l) || ImGui::IsKeyPressed(ImGuiKey_Escape);
    ImGui::SameLine();
    ImGui::BeginDisabled(t.etape == 0);
    if (petit_bouton(tr("Précédent"), l) || (t.etape > 0 && ImGui::IsKeyPressed(ImGuiKey_LeftArrow)))
        aller_a(t.etape - 1);
    ImGui::EndDisabled();
    ImGui::SameLine();
    const bool derniere = (t.etape == nb_etapes - 1);
    if (petit_bouton(derniere ? tr("Terminer") : tr("Suivant"), l) ||
        (!derniere && ImGui::IsKeyPressed(ImGuiKey_RightArrow)))
    {
        if (derniere)
            fermer = true;
        else
            aller_a(t.etape + 1);
    }
    if (fermer)
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

// ================== Fenêtre « Remplacer » ==================

// Recherche de version et de logo lancée dans un thread : `infos` n'est lu qu'une fois `finie` à true
struct RechercheAlternative
{
    std::atomic<bool> finie{false};
    InfosAlternative infos;
};

// Commande shell qui ouvre une adresse sur le téléphone, dans l'appli `paquet` si elle est donnée
std::string commande_ouvrir_url(const std::string& url, const std::string& paquet = "")
{
    return "am start -a android.intent.action.VIEW -d '" + url + "'" + (paquet.empty() ? "" : " -p " + paquet);
}

// Logo carré : celui de l'appli s'il est chargé, sinon la première lettre du nom sur fond gris
void logo_alternative(const Photo& logo, const char* nom, float taille)
{
    if (logo.texture)
    {
        ImGui::Image((ImTextureID)(intptr_t)logo.texture, ImVec2(taille, taille));
        return;
    }
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImGui::Dummy(ImVec2(taille, taille));
    ImDrawList* dessin = ImGui::GetWindowDrawList();
    dessin->AddRectFilled(p, ImVec2(p.x + taille, p.y + taille),
                          ImGui::GetColorU32(ImGuiCol_FrameBg), taille * 0.22f);
    const char lettre[2] = {nom[0], 0};
    const float echelle = 2.0f;
    const ImVec2 t = ImGui::CalcTextSize(lettre);
    dessin->AddText(ImGui::GetFont(), ImGui::GetFontSize() * echelle,
                    ImVec2(p.x + (taille - t.x * echelle) * 0.5f, p.y + (taille - t.y * echelle) * 0.5f),
                    ImGui::GetColorU32(ImGuiCol_TextDisabled), lettre);
}

// Premier démarrage : fenêtre de choix de la langue, avant tout le reste de l'interface.
// Textes volontairement bilingues (aucune langue n'est encore choisie). Le choix est appliqué
// puis enregistré dans le fichier de config ; s'il ne peut pas l'être, il vaut pour cette
// session et la fenêtre reviendra au prochain démarrage. Renvoie false si la fenêtre est fermée.
bool choisir_langue(SDL_Window* fenetre, ImFont* police_grasse, const ImVec4& fond)
{
    std::string erreur;
    std::optional<Langue> choisie;
    while (true)
    {
        SDL_Event event;
        while (SDL_PollEvent(&event))
        {
            ImGui_ImplSDL2_ProcessEvent(&event);
            if (event.type == SDL_QUIT)
                return false;
        }
        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplSDL2_NewFrame();
        ImGui::NewFrame();

        const ImGuiViewport* vp = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(vp->GetCenter(), ImGuiCond_Always, ImVec2(0.5f, 0.5f));
        ImGui::SetNextWindowSize(ImVec2(420, 0));
        ImGui::Begin("langue", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
                                        ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_AlwaysAutoResize);
        texte_gras(police_grasse, "Langue / Language");
        ImGui::TextDisabled("Choisis ta langue / Choose your language");
        ImGui::Spacing();
        const float l = largeur_boutons(2);
        if (!choisie && ImGui::Button("Français", ImVec2(l, 0)))
            choisie = Langue::FR;
        ImGui::SameLine();
        if (!choisie && ImGui::Button("English", ImVec2(l, 0)))
            choisie = Langue::EN;
        if (choisie && erreur.empty())
        {
            definir_langue(*choisie);
            if (config::enregistrer_langue(*choisie, erreur))
            {
                ImGui::End();
                ImGui::EndFrame();
                return true;
            }
            std::cerr << "[CONFIG] " << erreur << std::endl;
        }
        if (!erreur.empty())
        {
            ImGui::PushTextWrapPos(0.0f);
            ImGui::TextColored(COULEUR_ALERTE, "%s", tr("Le choix n'a pas pu être enregistré, il vaut pour cette fois seulement."));
            ImGui::TextDisabled("%s", erreur.c_str());
            ImGui::PopTextWrapPos();
            if (ImGui::Button(tr("Continuer"), ImVec2(-1, 0)))
            {
                ImGui::End();
                ImGui::EndFrame();
                return true;
            }
        }
        ImGui::End();

        ImGui::Render();
        const ImGuiIO& io = ImGui::GetIO();
        glViewport(0, 0, (int)io.DisplaySize.x, (int)io.DisplaySize.y);
        glClearColor(fond.x, fond.y, fond.z, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        SDL_GL_SwapWindow(fenetre);
    }
}

int main(int argc, char** argv)
{
    // Options de la ligne de commande : --debug seulement (ou LACHE_DEBUG=1)
    for (int i = 1; i < argc; ++i)
    {
        const std::string option = argv[i];
        if (option == "--debug")
            activer_debug(true);
        else
        {
            const bool aide = (option == "-h" || option == "--aide" || option == "--help");
            (aide ? std::cout : std::cerr)
                << (aide ? "" : "Option inconnue : " + option + "\n")
                << "Utilisation : " << argv[0] << " [--debug]\n"
                << "  --debug   détail de chaque commande adb dans le terminal, sorties comprises (rien n'est masqué)\n";
            return aide ? 0 : 2;
        }
    }
    if (const char* env = std::getenv("LACHE_DEBUG"); env && std::string(env) == "1")
        activer_debug(true);
    if (debug_actif())
        std::clog << "[DEBUG] mode débogage actif : commandes et sorties affichées en clair" << std::endl;
    signaler_traductions_manquantes(debug_actif());

    // Langue enregistrée au premier démarrage (vide : la fenêtre de choix s'ouvrira)
    const std::optional<Langue> langue_enregistree = config::lire_langue();
    if (langue_enregistree)
        definir_langue(*langue_enregistree);

    //Variable de base
    std::string IP_Cible{""}; //IP du telephone
    int Port{0};

    std::clog << "Démarrage du programme !" << std::endl;

    utiliser_adb_embarque();
    bool adb_ok = ADB_VERIF();// on verifie que ADB est installé

    // État de la connexion (modifié par un thread pour ne pas figer la fenêtre)
    enum Etat { DECONNECTE, CONNEXION_EN_COURS, CONNECTE };
    std::atomic<int> etat{DECONNECTE};
    std::mutex       verrou;        // protège les variables ci-dessous
    InfosAppareil    infos;         // résultat de detection_info
    std::string      message_erreur;
    bool             erreur_association = false; // l'échec vient peut-être d'un PC pas encore associé
    std::string      message_action;  // résultat de la dernière action (désactiver, ...)
    std::vector<std::string> actions_session; // actions qui ont modifié le téléphone (rapport complet)
    std::string      cible_connectee; // "IP:Port" (sans fil) ou numéro de série (USB) de l'appareil connecté
    bool             connexion_usb = false; // l'appareil connecté l'est par câble (protégé par verrou)
    std::thread      travail;
    std::atomic<bool> action_en_cours{false};
    Action           a_confirmer;     // désinstallation en attente de confirmation
    Action           a_avertir;       // logiciel espion à désactiver / désinstaller, en attente de confirmation
    AvertissementEspion avertissement_espion; // texte de la fenêtre « Avertissement espion »
    ChoixRapport     choix_rapport;   // fenêtre « Générer un rapport »

    // Découverte automatique du port (thread pour ne pas figer la fenêtre)
    std::thread        thread_decouverte;
    std::atomic<bool>  decouverte_en_cours{false};
    bool               decouverte_finie = false; // résultat prêt à lire (protégé par verrou)
    ResultatDecouverte resultat_decouverte;      // protégé par verrou
    std::string        titre_erreur_decouverte, message_erreur_decouverte; // fenêtre d'erreur
    std::string        ip_connexion_auto; // se connecter à cette IP dès le port trouvé (vide = non)

    auto lancer_decouverte = [&](const std::string& ip, bool connecter_ensuite = false)
    {
        if (decouverte_en_cours)
            return;
        ip_connexion_auto = connecter_ensuite ? ip : "";
        if (thread_decouverte.joinable())
            thread_decouverte.join();
        decouverte_en_cours = true;
        thread_decouverte = std::thread([&, ip]()
        {
            ResultatDecouverte r = decouverte::trouver_port(ip);
            {
                std::lock_guard<std::mutex> garde(verrou);
                resultat_decouverte = std::move(r);
                decouverte_finie = true;
            }
            decouverte_en_cours = false;
        });
    };

    // Connexion par câble : la liste des téléphones est relue chaque seconde tant que la fenêtre
    // « Connexion USB » est ouverte (un téléphone branché ou autorisé apparaît tout seul)
    std::thread       thread_usb;
    std::atomic<bool> usb_actif{false};
    ListeUsb          liste_usb;              // protégé par verrou
    bool              liste_usb_prete = false; // première lecture faite (protégé par verrou)
    std::string       usb_choisi;             // numéro de série choisi dans la fenêtre

    auto demarrer_liste_usb = [&]()
    {
        usb_actif = false;
        if (thread_usb.joinable())
            thread_usb.join();
        {
            std::lock_guard<std::mutex> garde(verrou);
            liste_usb = ListeUsb();
            liste_usb_prete = false;
        }
        usb_choisi.clear();
        usb_actif = true;
        thread_usb = std::thread([&]()
        {
            while (usb_actif)
            {
                ListeUsb liste = usb::lister();
                if (!usb_actif)
                    break;
                {
                    std::lock_guard<std::mutex> garde(verrou);
                    liste_usb = std::move(liste);
                    liste_usb_prete = true;
                }
                for (int i = 0; i < 10 && usb_actif; ++i)
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        });
    };

    // Association (adb pair) : le port d'association annoncé en mDNS est relu toutes les 1,5 s
    // tant que la fenêtre « Association » est ouverte (il change à chaque ouverture sur le téléphone)
    EtatAssociation     association_ui;
    std::thread         thread_veille_association;
    std::atomic<bool>   veille_association{false};
    int                 port_association_vu = 0;   // protégé par verrou
    std::thread         thread_association;
    std::atomic<bool>   association_en_cours{false};
    bool                association_finie = false; // résultat prêt à lire (protégé par verrou)
    ResultatAssociation resultat_association;      // protégé par verrou

    auto demarrer_veille_association = [&](const std::string& ip)
    {
        veille_association = false;
        if (thread_veille_association.joinable())
            thread_veille_association.join();
        {
            std::lock_guard<std::mutex> garde(verrou);
            port_association_vu = 0;
        }
        veille_association = true;
        thread_veille_association = std::thread([&, ip]()
        {
            while (veille_association)
            {
                const int port = decouverte::port_association(ip);
                if (!veille_association)
                    break;
                {
                    std::lock_guard<std::mutex> garde(verrou);
                    port_association_vu = port;
                }
                for (int i = 0; i < 15 && veille_association; ++i)
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        });
    };

    auto lancer_association = [&](const std::string& ip, int port, const std::string& code)
    {
        if (association_en_cours)
            return;
        if (thread_association.joinable())
            thread_association.join();
        association_en_cours = true;
        thread_association = std::thread([&, ip, port, code]()
        {
            ResultatAssociation r = association::associer(ip, port, code);
            {
                std::lock_guard<std::mutex> garde(verrou);
                resultat_association = std::move(r);
                association_finie = true;
            }
            association_en_cours = false;
        });
    };

    // Connexion à `cible` dans un thread : adb connect (sans fil seulement), puis analyse
    auto lancer_connexion = [&](const std::string& cible, bool cable)
    {
        if (travail.joinable())
            travail.join();
        {
            std::lock_guard<std::mutex> garde(verrou);
            message_erreur.clear();
            erreur_association = false;
            if (cible_connectee != cible)
                actions_session.clear(); // autre téléphone : ses actions ne le concernent pas
            cible_connectee = cible;
            connexion_usb   = cable;
        }
        etat = CONNEXION_EN_COURS;
        travail = std::thread([&, cible, cable]()
        {
            std::string erreur;
            if (cable || connexion_adb(cible, erreur))
            {
                InfosAppareil resultat = detection_info(cible);
                std::lock_guard<std::mutex> garde(verrou);
                if (resultat.erreur.empty())
                {
                    infos = resultat;
                    etat = CONNECTE;
                    return;
                }
                message_erreur = resultat.erreur;
            }
            else
            {
                std::lock_guard<std::mutex> garde(verrou);
                message_erreur = erreur;
                erreur_association = association::cause_possible(erreur); // jamais en USB (cable)
            }
            etat = DECONNECTE;
        });
    };

    // Fenêtre « Remplacer »
    Action            a_remplacer;      // appli à remplacer (paquet + nom)
    std::map<std::string, std::shared_ptr<RechercheAlternative>> recherches; // par paquet d'alternative
    std::vector<std::thread> threads_recherche; // recherches de version et de logo (attendues à la fermeture)
    std::map<std::string, Photo> logos;        // logos déjà chargés, par paquet d'alternative
    std::thread       thread_telephone;        // commandes "am start" (ouvrir F-Droid, une page, une appli)
    std::atomic<bool> telephone_en_cours{false};
    std::string       message_remplacer;       // résultat de la dernière commande (protégé par verrou)
    std::thread       thread_suivi;            // surveille les installations pendant que la fenêtre est ouverte
    std::atomic<bool> suivi_actif{false};

    // Relit les paquets actifs toutes les 2 s : la fenêtre voit apparaître F-Droid ou l'alternative
    // dès que l'utilisateur les installe sur le téléphone
    auto demarrer_suivi = [&](const std::string& cible)
    {
        if (thread_suivi.joinable())
            thread_suivi.join();
        suivi_actif = true;
        thread_suivi = std::thread([&, cible]()
        {
            while (suivi_actif)
            {
                std::set<std::string> actifs = lister_paquets("adb -s " + cible + " shell pm list packages -e");
                if (!actifs.empty() && suivi_actif)
                {
                    std::lock_guard<std::mutex> garde(verrou);
                    infos.client_fdroid = client_fdroid(actifs);
                    infos.actifs        = std::move(actifs);
                }
                for (int i = 0; i < 20 && suivi_actif; ++i)
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        });
    };

    // Exécute une commande sur le téléphone sans figer la fenêtre ; `succes` s'affiche si elle réussit
    auto lancer_sur_telephone = [&](const std::string& cible, const std::string& commande_shell,
                                    const std::string& succes)
    {
        if (telephone_en_cours)
            return;
        if (thread_telephone.joinable())
            thread_telephone.join();
        telephone_en_cours = true;
        thread_telephone = std::thread([&, cible, commande_shell, succes]()
        {
            const std::string erreur = commande_telephone(cible, commande_shell);
            {
                std::lock_guard<std::mutex> garde(verrou);
                message_remplacer = erreur.empty() ? succes : tr("Échec : {}", {erreur});
            }
            telephone_en_cours = false;
        });
    };

    // Base d'indicateurs de compromission (logiciels espions) et liste de debloat UAD-ng
    securite::charger_indicateurs();
    uad::charger();
    std::thread       thread_maj;           // téléchargement de la base
    std::atomic<bool> maj_en_cours{false};
    std::string       message_maj;          // résultat du dernier téléchargement (protégé par verrou)

    // Télécharge la base, la recharge, puis relance l'analyse si un téléphone est connecté
    auto lancer_mise_a_jour = [&]()
    {
        if (maj_en_cours)
            return;
        if (thread_maj.joinable())
            thread_maj.join();
        maj_en_cours = true;
        thread_maj = std::thread([&]()
        {
            std::string message, message_uad;
            securite::mettre_a_jour(message);
            securite::charger_indicateurs();
            uad::mettre_a_jour(message_uad);
            uad::charger();
            message += " " + message_uad;

            std::string cible;
            {
                std::lock_guard<std::mutex> garde(verrou);
                message_maj = message;
                cible = cible_connectee;
            }
            if (etat == CONNECTE && !action_en_cours)
            {
                InfosAppareil nouvelles = detection_info(cible);
                std::lock_guard<std::mutex> garde(verrou);
                if (nouvelles.erreur.empty() && etat == CONNECTE)
                    infos = nouvelles;
            }
            maj_en_cours = false;
        });
    };

    //initialisation du GUI

    // --- Fenêtre SDL2 + contexte OpenGL ---
    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER) != 0)
    {
        std::cerr << "Erreur SDL : " << SDL_GetError() << std::endl;
        return 1;
    }

    // Formats d'image des logos d'alternatives, chargés une fois ici (avant les threads qui les décodent).
    // BMP, GIF, ICO et SVG sont toujours disponibles ; un format absent est simplement ignoré.
    int formats_image = IMG_INIT_PNG | IMG_INIT_JPG | IMG_INIT_WEBP | IMG_INIT_TIF;
#if SDL_IMAGE_VERSION_ATLEAST(2, 6, 0)
    formats_image |= IMG_INIT_AVIF | IMG_INIT_JXL;
#endif
    if ((IMG_Init(formats_image) & (IMG_INIT_PNG | IMG_INIT_WEBP)) != (IMG_INIT_PNG | IMG_INIT_WEBP))
        std::cerr << "SDL_image : PNG ou WebP indisponible (" << IMG_GetError() << ")" << std::endl;

    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 0);

    SDL_Window* fenetre = SDL_CreateWindow("lache mon android !",
        SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, 1100, 640,
        SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI);
    SDL_SetWindowMinimumSize(fenetre, 900, 500);

    // Icône de la fenêtre (logo.bmp, à côté de l'exécutable)
    {
        std::string chemin_logo = "logo.bmp";
        if (char* base = SDL_GetBasePath())
        {
            chemin_logo = std::string(base) + chemin_logo;
            SDL_free(base);
        }
        if (SDL_Surface* icone = SDL_LoadBMP(chemin_logo.c_str()))
        {
            SDL_SetWindowIcon(fenetre, icone);
            SDL_FreeSurface(icone);
        }
        else
            std::cerr << "Logo introuvable : " << chemin_logo << std::endl;
    }
    SDL_GLContext gl_context = SDL_GL_CreateContext(fenetre);
    SDL_GL_MakeCurrent(fenetre, gl_context);
    SDL_GL_SetSwapInterval(1); // VSync

    // --- ImGui ---
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr; // pas de fichier imgui.ini

    // Police sobre (Noto Sans) : d'abord à côté de l'exécutable (AppImage), sinon celle du système,
    // sinon police par défaut d'ImGui
    auto charger_police = [&](const char* fichier) -> ImFont*
    {
        for (const std::string& dossier : std::vector<std::string>{dossier_executable(), std::string("/usr/share/fonts/truetype/noto/")})
        {
            const std::string chemin = dossier + fichier;
            if (!dossier.empty() && access(chemin.c_str(), R_OK) == 0)
                return io.Fonts->AddFontFromFileTTF(chemin.c_str(), 18.0f);
        }
        return nullptr;
    };
    if (!charger_police("NotoSans-Regular.ttf"))
        io.Fonts->AddFontDefault();
    // Police grasse pour les titres de section (nullptr si absente : police normale)
    ImFont* police_grasse = charger_police("NotoSans-Bold.ttf");

    // Style minimaliste, inspiré de Fossify / IronFox : sombre, plat, arrondi, un seul accent
    ImGuiStyle& style = ImGui::GetStyle();
    ImGui::StyleColorsDark(&style);
    style.WindowPadding    = ImVec2(24, 24);
    style.FramePadding     = ImVec2(12, 9);
    style.ItemSpacing      = ImVec2(10, 12);
    style.WindowRounding   = 0.0f;
    style.ChildRounding    = 12.0f;
    style.FrameRounding    = 8.0f;
    style.PopupRounding    = 12.0f;
    style.WindowBorderSize = 0.0f;
    style.ChildBorderSize  = 0.0f;
    style.FrameBorderSize  = 0.0f;

    const ImVec4 fond       = ImVec4(0.11f, 0.11f, 0.12f, 1.0f);
    const ImVec4 surface    = ImVec4(0.16f, 0.16f, 0.17f, 1.0f);
    const ImVec4 champ      = ImVec4(0.21f, 0.21f, 0.23f, 1.0f);
    const ImVec4 champ_hov  = ImVec4(0.25f, 0.25f, 0.27f, 1.0f);
    const ImVec4 accent     = COULEUR_ACCENT;
    const ImVec4 accent_hov = ImVec4(0.48f, 0.67f, 1.00f, 1.0f);
    const ImVec4 texte      = ImVec4(0.92f, 0.92f, 0.93f, 1.0f);
    const ImVec4 texte_sec  = ImVec4(0.60f, 0.60f, 0.63f, 1.0f);

    ImVec4* c = style.Colors;
    c[ImGuiCol_WindowBg]       = fond;
    c[ImGuiCol_ChildBg]        = surface;
    c[ImGuiCol_Text]           = texte;
    c[ImGuiCol_TextDisabled]   = texte_sec;
    c[ImGuiCol_FrameBg]        = champ;
    c[ImGuiCol_FrameBgHovered] = champ_hov;
    c[ImGuiCol_FrameBgActive]  = champ_hov;
    c[ImGuiCol_Button]         = accent;
    c[ImGuiCol_ButtonHovered]  = accent_hov;
    c[ImGuiCol_ButtonActive]   = accent;
    c[ImGuiCol_TextSelectedBg] = accent_transparent(0.35f);
    c[ImGuiCol_NavHighlight]   = accent;
    c[ImGuiCol_Separator]      = champ;
    c[ImGuiCol_Header]         = champ;      // éléments sélectionnés (listes, menus)
    c[ImGuiCol_HeaderHovered]  = champ_hov;
    c[ImGuiCol_HeaderActive]   = champ_hov;
    c[ImGuiCol_PopupBg]        = surface;

    ImGui_ImplSDL2_InitForOpenGL(fenetre, gl_context);
    ImGui_ImplOpenGL3_Init("#version 130");

    // Premier démarrage : la langue est choisie avant tout le reste
    bool en_cours = langue_enregistree || choisir_langue(fenetre, police_grasse, fond);

    // --- Chargement des photos de tous les modèles du catalogue ---
    std::string dossier_photos = "photo de telephone/";
    std::string dossier_tuto = "tuto/"; // images de la vidéo du tuto, lues à sa première ouverture
    if (char* base = SDL_GetBasePath()) // dossier de l'exécutable
    {
        dossier_photos = std::string(base) + dossier_photos;
        dossier_tuto   = std::string(base) + dossier_tuto;
        SDL_free(base);
    }
    std::vector<Photo> photos;
    for (const ModeleTel& m : CATALOGUE)
        photos.push_back(charger_photo(dossier_photos + m.fichier));

    int modele_choisi = -1; // -1 = automatique (détecté), sinon index dans CATALOGUE

    EtatTuto    tuto_ui;
    LecteurTuto lecteur_tuto;

    // --- Boucle principale ---
    while (en_cours)
    {
        SDL_Event event;
        while (SDL_PollEvent(&event))
        {
            ImGui_ImplSDL2_ProcessEvent(&event);
            if (event.type == SDL_QUIT)
                en_cours = false;
        }

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplSDL2_NewFrame();
        ImGui::NewFrame();

        // Une seule fenêtre ImGui qui occupe toute la fenêtre SDL
        const ImGuiViewport* vp = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(vp->WorkPos);
        ImGui::SetNextWindowSize(vp->WorkSize);
        ImGui::Begin("principal", nullptr,
            ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
            ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus);

        const ImVec2 dispo = ImGui::GetContentRegionAvail();
        const float  gouttiere = style.ItemSpacing.x * 2.0f;
        const float  largeur_gauche = (dispo.x - gouttiere) * 0.4f; // 40 % image, 60 % panneau
        const ImGuiWindowFlags flags_panneau = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;

        // ---------- Panneau gauche : image du téléphone ----------
        ImGui::BeginChild("gauche", ImVec2(largeur_gauche, dispo.y), ImGuiChildFlags_None, flags_panneau);
        {
            // Modèle détecté (silhouette « Téléphone non reconnu » tant qu'aucun téléphone n'est connecté)
            int modele_detecte = 0;
            if (etat == CONNECTE)
            {
                std::lock_guard<std::mutex> garde(verrou);
                modele_detecte = trouver_modele(infos.fabricant, infos.modele, infos.nom_commercial);
            }
            const int modele = (modele_choisi >= 0) ? modele_choisi : modele_detecte;
            const Photo& photo = photos[modele];

            // Place réservée en bas pour le menu déroulant
            const ImVec2 zone = ImGui::GetContentRegionAvail();
            const float hauteur_menu = ImGui::GetFrameHeight();
            const float marge = 24.0f;

            if (photo.texture)
            {
                // Mise à l'échelle en gardant les proportions, centrée, sans déborder
                float echelle = std::min((zone.x - 2 * marge) / photo.l,
                                         (zone.y - hauteur_menu - 2 * marge) / photo.h);
                if (echelle < 0.0f) echelle = 0.0f;
                const ImVec2 taille(photo.l * echelle, photo.h * echelle);
                ImGui::SetCursorPos(ImVec2((zone.x - taille.x) * 0.5f,
                                           (zone.y - hauteur_menu - taille.y) * 0.5f));
                ImGui::Image((ImTextureID)(intptr_t)photo.texture, taille);
            }
            else
                ImGui::TextDisabled("%s", tr("Image du téléphone introuvable"));

            // Menu déroulant discret, centré sous le téléphone (si ce n'est pas le bon modèle)
            const float largeur_menu = std::min(240.0f, zone.x - 2 * marge);
            ImGui::SetCursorPos(ImVec2((zone.x - largeur_menu) * 0.5f, zone.y - hauteur_menu - 4.0f));
            ImGui::SetNextItemWidth(largeur_menu);
            ImGui::PushStyleColor(ImGuiCol_FrameBg,        ImVec4(0, 0, 0, 0));
            ImGui::PushStyleColor(ImGuiCol_FrameBgHovered, champ);
            ImGui::PushStyleColor(ImGuiCol_Button,         ImVec4(0, 0, 0, 0));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered,  champ);
            ImGui::PushStyleColor(ImGuiCol_Text,           texte_sec);
            ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(10, 4));
            const std::string apercu = tr(CATALOGUE[modele].nom);
            if (ImGui::BeginCombo("##modele", apercu.c_str(), ImGuiComboFlags_HeightRegular))
            {
                ImGui::PopStyleColor(); // texte normal dans la liste
                const std::string automatique = tr("Automatique ({})", {tr(CATALOGUE[modele_detecte].nom)});
                if (ImGui::Selectable(automatique.c_str(), modele_choisi < 0))
                    modele_choisi = -1;
                for (int i = 0; i < (int)CATALOGUE.size(); ++i)
                    if (ImGui::Selectable(tr(CATALOGUE[i].nom), modele_choisi == i))
                        modele_choisi = i;
                ImGui::EndCombo();
                ImGui::PushStyleColor(ImGuiCol_Text, texte_sec);
            }
            ImGui::PopStyleVar();
            ImGui::PopStyleColor(5);
            ImGui::SetItemTooltip("%s", tr("Pas le bon modèle ? Choisis-le ici."));
        }
        ImGui::EndChild();

        ImGui::SameLine(0.0f, gouttiere);

        // ---------- Panneau droit ----------
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(28, 28));
        ImGui::BeginChild("droite", ImVec2(0, dispo.y), ImGuiChildFlags_AlwaysUseWindowPadding, flags_panneau);
        if (etat == CONNECTE)
        {
            // ===== Informations sur l'appareil =====
            // Copie locale pour ne pas bloquer le thread pendant l'affichage
            InfosAppareil vue;
            std::string   msg_action, cible, msg_maj;
            bool          par_usb;
            std::vector<std::string> actions;
            {
                std::lock_guard<std::mutex> garde(verrou);
                actions    = actions_session;
                vue        = infos;
                msg_action = message_action;
                cible      = cible_connectee;
                msg_maj    = message_maj;
                par_usb    = connexion_usb;
            }

            const float haut_entete = ImGui::GetCursorPosY();
            ImGui::SetWindowFontScale(1.35f);
            ImGui::TextUnformatted((vue.fabricant + " " + vue.modele).c_str());
            ImGui::SetWindowFontScale(1.0f);
            ImGui::TextDisabled("Android %s  ·  %s", vue.version_android.c_str(), par_usb ? "USB" : cible.c_str());
            if (bouton_entete(tr("Générer un rapport"), haut_entete))
            {
                choix_rapport.message.clear();
                choix_rapport.reussi = false;
                ImGui::OpenPopup("Rapport");
            }
            fenetre_rapport(police_grasse, vue, choix_rapport, cible, action_en_cours || maj_en_cours, actions);
            avertissement_incomplet(vue);

            ImGui::Dummy(ImVec2(0, 4));
            ImGui::Separator();

            // Zone défilante pour les listes ; message + bouton restent en bas
            Action action;
            const bool occupe = action_en_cours || maj_en_cours;
            const float hauteur_bas = ImGui::GetFrameHeight() + ImGui::GetTextLineHeight() + style.ItemSpacing.y * 2;
            ImGui::BeginChild("listes", ImVec2(0, -hauteur_bas), ImGuiChildFlags_None);
            ImGui::BeginDisabled(occupe);
            {
                afficher_securite(police_grasse, vue.securite, action);
                if (ligne_base_indicateurs(maj_en_cours, msg_maj))
                    lancer_mise_a_jour();

                titre_section(police_grasse, tr("Bloatwares"), (int)vue.bloatwares.size());
                afficher_liste_apps("##bloat", vue.bloatwares, BOUTONS_REMPLACER, action);

                // Niveaux UAD-ng plus risqués : repliés par défaut, cachés s'ils sont vides
                if (!vue.avancees.empty() &&
                    titre_repliable(police_grasse, tr("Suppression avancée"), (int)vue.avancees.size(), "avancees"))
                {
                    ImGui::PushTextWrapPos(0.0f);
                    ImGui::TextDisabled("%s", tr("Peut retirer une fonction utile. Lis la description (survol) avant."));
                    ImGui::PopTextWrapPos();
                    afficher_liste_apps("##avancees", vue.avancees, BOUTONS_REMPLACER, action);
                }
                if (!vue.expertes.empty() &&
                    titre_repliable(police_grasse, tr("Suppression experte"), (int)vue.expertes.size(), "expertes"))
                {
                    ImGui::PushTextWrapPos(0.0f);
                    ImGui::TextColored(COULEUR_ALERTE, "%s", tr("Peut casser une partie du système. "
                                             "Préfère « Désactiver » : c'est réversible depuis « Applications désactivées »."));
                    ImGui::PopTextWrapPos();
                    afficher_liste_apps("##expertes", vue.expertes, BOUTONS_REMPLACER, action);
                }

                titre_section(police_grasse, tr("Applications problématiques"), (int)vue.problematiques.size());
                afficher_liste_apps("##prob", vue.problematiques, BOUTONS_REMPLACER, action);

                titre_section(police_grasse, tr("Applications désactivées"), (int)vue.desactivees.size());
                afficher_liste_apps("##desact", vue.desactivees, {{a_traduire("Réactiver"), REACTIVER, false}}, action);

                titre_section(police_grasse, tr("Applications désinstallées"), (int)vue.desinstallees.size());
                afficher_liste_apps("##desinst", vue.desinstallees, {{a_traduire("Réinstaller"), REINSTALLER, false}}, action);
            }
            ImGui::EndDisabled();
            ImGui::EndChild();

            // Ligne d'état de la dernière action
            if (occupe)
                ImGui::TextDisabled("%s", tr("En cours..."));
            else
                ImGui::TextDisabled("%s", msg_action.c_str());

            ImGui::BeginDisabled(occupe);
            if (ImGui::Button(tr("Se déconnecter"), ImVec2(-FLT_MIN, 0)))
            {
                suivi_actif = false;
                if (!par_usb) // en USB, il suffit de débrancher le câble
                    executer("adb disconnect " + cible);
                {
                    std::lock_guard<std::mutex> garde(verrou);
                    message_action.clear();
                }
                etat = DECONNECTE;
            }
            ImGui::EndDisabled();

            // ===== Fenêtre « Remplacer » : fiche de l'alternative, installation via F-Droid =====
            if (action.type == REMPLACER)
            {
                a_remplacer = action;
                action = Action();
                if (const Alternative* alt = fiche_alternative(alternative_de(a_remplacer.paquet)))
                {
                    // Version et logo (relancé si la recherche précédente a échoué)
                    std::shared_ptr<RechercheAlternative>& r = recherches[alt->paquet];
                    if (!r || (r->finie && (!r->infos.trouve || r->infos.icone.empty())))
                    {
                        r = std::make_shared<RechercheAlternative>();
                        threads_recherche.emplace_back([r, alt]()
                        {
                            r->infos = alternatives::chercher(*alt);
                            r->finie = true;
                        });
                    }
                    {
                        std::lock_guard<std::mutex> garde(verrou);
                        message_remplacer.clear();
                    }
                    demarrer_suivi(cible);
                    ImGui::OpenPopup("Remplacer");
                }
            }
            bool fenetre_remplacer = false;
            if (debut_modale("Remplacer", 480))
            {
                fenetre_remplacer = true;
                const Alternative* alt = fiche_alternative(alternative_de(a_remplacer.paquet));
                if (!alt) // ne devrait pas arriver : le bouton n'existe que pour les applis avec une fiche
                {
                    ImGui::CloseCurrentPopup();
                    ImGui::EndPopup();
                }
                else
                {
                    // Recherche terminée : création du logo (une seule fois)
                    const std::shared_ptr<RechercheAlternative> recherche = recherches[alt->paquet];
                    const bool recherche_finie = recherche && recherche->finie;
                    if (recherche_finie && !recherche->infos.icone.empty() && !logos.count(alt->paquet))
                    {
                        const InfosAlternative& f = recherche->infos;
                        logos[alt->paquet] = texture_rgba(f.icone.data(), f.largeur, f.hauteur, f.largeur);
                    }

                    std::string message;
                    bool alternative_installee, fdroid_installe;
                    std::string client;
                    {
                        std::lock_guard<std::mutex> garde(verrou);
                        message               = message_remplacer;
                        alternative_installee = infos.actifs.count(alt->paquet) > 0;
                        client                = infos.client_fdroid;
                        fdroid_installe       = !client.empty();
                    }

                    // --- En-tête : logo, nom, version, description ---
                    const float taille_logo = 64.0f;
                    const auto logo = logos.find(alt->paquet);
                    logo_alternative(logo != logos.end() ? logo->second : Photo(), alt->nom, taille_logo);
                    ImGui::SameLine(0.0f, 16.0f);
                    ImGui::BeginGroup();
                    ImGui::SetWindowFontScale(1.35f);
                    ImGui::TextUnformatted(alt->nom);
                    ImGui::SetWindowFontScale(1.0f);
                    const char* source = alt->page_officielle ? tr("site officiel") : "F-Droid";
                    if (!recherche_finie)
                        ImGui::TextDisabled("%s", tr("Recherche de la dernière version..."));
                    else if (recherche->infos.trouve)
                        ImGui::TextDisabled(tr("Version %s · %s"), recherche->infos.version.c_str(), source);
                    else
                        ImGui::TextDisabled(tr("Version inconnue (pas de connexion ?) · %s"), source);
                    ImGui::EndGroup();

                    ImGui::PushTextWrapPos(0.0f);
                    ImGui::TextUnformatted(alt->description);
                    ImGui::TextDisabled(tr("Pour remplacer %s"), a_remplacer.nom.c_str());
                    ImGui::PopTextWrapPos();

                    ImGui::Dummy(ImVec2(0, 2));
                    ImGui::Separator();

                    // --- Étape 1 : installer l'alternative ---
                    texte_gras(police_grasse, tr("1. Installer {}", {alt->nom}));

                    ImGui::PushTextWrapPos(0.0f);
                    ImGui::BeginDisabled(telephone_en_cours);
                    const std::string paquet_alt = alt->paquet;
                    if (alternative_installee)
                    {
                        ImGui::TextColored(COULEUR_OK, tr("%s est installée sur le téléphone."), alt->nom);
                        if (ImGui::Button(tr("Ouvrir sur le téléphone"), ImVec2(-FLT_MIN, 0)))
                            lancer_sur_telephone(cible,
                                "monkey -p " + paquet_alt + " -c android.intent.category.LAUNCHER 1",
                                tr("{} est ouverte sur le téléphone.", {alt->nom}));
                    }
                    else if (alt->page_officielle)
                    {
                        ImGui::TextDisabled("%s", tr("Cette appli n'est pas sur F-Droid : elle se télécharge "
                                                  "depuis son site officiel, qui s'ouvre sur le téléphone."));
                        if (ImGui::Button(tr("Ouvrir le site officiel"), ImVec2(-FLT_MIN, 0)))
                            lancer_sur_telephone(cible,
                                commande_ouvrir_url(alt->page_officielle),
                                tr("Site ouvert sur le téléphone."));
                    }
                    else if (fdroid_installe && paquet_valide(client))
                    {
                        if (ImGui::Button(tr("Ouvrir dans F-Droid"), ImVec2(-FLT_MIN, 0)))
                            lancer_sur_telephone(cible,
                                commande_ouvrir_url("market://details?id=" + paquet_alt, client),
                                tr("Fiche ouverte dans F-Droid : appuie sur « Installer » sur le téléphone."));
                        ImGui::TextDisabled("%s", tr("F-Droid installe l'appli et la tient à jour."));
                    }
                    else
                    {
                        ImGui::TextColored(COULEUR_ALERTE, "%s", tr("F-Droid n'est pas installé."));
                        ImGui::TextDisabled(tr("F-Droid est le magasin d'applis libres : il installe %s "
                                               "et la tient à jour."), alt->nom);
                        if (ImGui::Button(tr("Installer F-Droid"), ImVec2(-FLT_MIN, 0)))
                            lancer_sur_telephone(cible,
                                commande_ouvrir_url(URL_APK_FDROID),
                                tr("Téléchargement lancé : ouvre F-Droid.apk sur le téléphone et "
                                   "autorise l'installation si Android le demande."));
                    }
                    ImGui::EndDisabled();

                    if (telephone_en_cours)
                        ImGui::TextDisabled("%s", tr("En cours..."));
                    else if (!message.empty())
                        ImGui::TextDisabled("%s", message.c_str());
                    if (!alternative_installee)
                        ImGui::TextDisabled("%s", tr("Cette fenêtre se met à jour dès que l'installation est faite."));
                    ImGui::PopTextWrapPos();

                    ImGui::Dummy(ImVec2(0, 2));
                    ImGui::Separator();

                    // --- Étape 2 : retirer l'appli d'origine ---
                    texte_gras(police_grasse, tr("2. Retirer {}", {a_remplacer.nom}));
                    if (!alternative_installee)
                    {
                        ImGui::PushTextWrapPos(0.0f);
                        ImGui::TextColored(COULEUR_ALERTE, tr("Installe d'abord %s pour ne pas rester sans appli."),
                                           alt->nom);
                        ImGui::PopTextWrapPos();
                    }

                    const float l = largeur_boutons(2);
                    ImGui::BeginDisabled(occupe);
                    if (petit_bouton(tr("Désactiver"), l))
                    {
                        action = {DESACTIVER, a_remplacer.paquet, a_remplacer.nom};
                        ImGui::CloseCurrentPopup();
                    }
                    ImGui::SameLine();
                    if (petit_bouton(tr("Désinstaller"), l, true))
                    {
                        action = {DESINSTALLER, a_remplacer.paquet, a_remplacer.nom}; // confirmation ci-dessous
                        ImGui::CloseCurrentPopup();
                    }
                    ImGui::EndDisabled();

                    ImGui::Dummy(ImVec2(0, 2));
                    if (petit_bouton(tr("Fermer"), -FLT_MIN))
                        ImGui::CloseCurrentPopup();
                    ImGui::EndPopup();
                }
            }
            if (!fenetre_remplacer && suivi_actif)
                suivi_actif = false; // fenêtre fermée : plus besoin de surveiller les installations

            // Logiciel espion détecté : le retirer peut prévenir la personne qui l'a installé.
            // Avertissement avant toute désactivation ou désinstallation, d'où que vienne le clic
            // (il remplace alors la confirmation de désinstallation ci-dessous).
            if (action.type == DESACTIVER || action.type == DESINSTALLER)
            {
                if (const Detection* d = espion::detection_de(vue.securite, action.paquet))
                {
                    avertissement_espion = espion::avertissement(*d, action.type == DESINSTALLER);
                    a_avertir = action;
                    action = Action();
                    ImGui::OpenPopup("Avertissement espion");
                }
            }
            if (debut_modale("Avertissement espion", 420))
            {
                texte_gras(police_grasse, avertissement_espion.titre, COULEUR_DANGER);
                ImGui::PushTextWrapPos(0.0f);
                ImGui::TextUnformatted(avertissement_espion.texte.c_str());
                ImGui::PopTextWrapPos();
                ImGui::Dummy(ImVec2(0, 2));
                for (const LienAide& lien : avertissement_espion.liens)
                {
                    ImGui::TextLinkOpenURL(lien.nom.c_str(), lien.url.c_str()); // navigateur du PC
                    ImGui::SetItemTooltip("%s", lien.url.c_str());
                }
                ImGui::Dummy(ImVec2(0, 4));

                const float l = largeur_boutons(2);
                if (petit_bouton(tr("Ne pas supprimer"), l))
                    ImGui::CloseCurrentPopup();
                ImGui::SameLine();
                if (petit_bouton(avertissement_espion.bouton.c_str(), l, true))
                {
                    action = a_avertir;
                    ImGui::CloseCurrentPopup();
                }
                ImGui::EndPopup();
            }

            // La désinstallation supprime les données : on demande confirmation
            if (action.type == DESINSTALLER && !espion::detection_de(vue.securite, action.paquet))
            {
                a_confirmer = action;
                action = Action();
                ImGui::OpenPopup("Confirmer");
            }
            if (debut_modale("Confirmer", 420))
            {
                texte_gras(police_grasse, tr("Désinstaller {} ?", {a_confirmer.nom}));
                ImGui::PushTextWrapPos(0.0f);
                ImGui::TextDisabled("%s", tr("Les données de l'application seront supprimées. "
                                          "Tu pourras la réinstaller depuis « Applications désinstallées »."));
                if (const AppTrouvee app = creer_app(a_confirmer.paquet); !app.requis_par.empty())
                    ImGui::TextColored(COULEUR_ALERTE, tr("Attention, nécessaire à : %s"), app.requis_par.c_str());
                ImGui::PopTextWrapPos();
                ImGui::Dummy(ImVec2(0, 4));

                const float l = largeur_boutons(2);
                if (petit_bouton(tr("Annuler"), l))
                    ImGui::CloseCurrentPopup();
                ImGui::SameLine();
                if (petit_bouton(tr("Désinstaller"), l, true))
                {
                    action = a_confirmer;
                    ImGui::CloseCurrentPopup();
                }
                ImGui::EndPopup();
            }

            // Exécution de l'action dans un thread, puis nouvelle détection
            if (action.type != AUCUNE && !occupe && paquet_valide(action.paquet))
            {
                std::string commande;
                const char* verbe = "";
                switch (action.type)
                {
                    case DESACTIVER:   commande = "shell pm disable-user --user 0 ";       verbe = a_traduire("désactivé");   break;
                    case DESINSTALLER: commande = "shell pm uninstall --user 0 ";          verbe = a_traduire("désinstallé"); break;
                    case REACTIVER:    commande = "shell pm enable --user 0 ";             verbe = a_traduire("réactivé");    break;
                    case REINSTALLER:  commande = "shell cmd package install-existing ";   verbe = a_traduire("réinstallé");  break;
                    default: break;
                }
                commande = "adb -s " + cible + " " + commande + action.paquet;

                if (travail.joinable())
                    travail.join();
                action_en_cours = true;
                travail = std::thread([&, commande, action, verbe, cible]()
                {
                    const ResultatCommande resultat = executer_resultat(commande);
                    std::string sortie = nettoyer(resultat.sortie);
                    if (resultat.delai_depasse)
                        sortie += (sortie.empty() ? "" : " ; ") + std::string(tr("le téléphone ne répond pas"));
                    std::clog << "[ACTION] " << commande << " -> " << sortie << std::endl;

                    // pm renvoie "Success", "Package ... new state: disabled-user", "installed for user: 0", ...
                    // Une commande interrompue (délai dépassé, téléphone perdu) n'est jamais un succès.
                    const bool ok = resultat.complete() &&
                                    sortie.find("Exception") == std::string::npos &&
                                    sortie.find("Failure")   == std::string::npos &&
                                    sortie.find("Error")     == std::string::npos &&
                                    sortie.find("error")     == std::string::npos;

                    InfosAppareil nouvelles = detection_info(cible);
                    {
                        std::lock_guard<std::mutex> garde(verrou);
                        if (nouvelles.erreur.empty())
                            infos = nouvelles;
                        message_action = ok ? tr("{} : {}", {action.nom, tr(verbe)})
                                            : tr("{} : échec ({})", {action.nom, sortie});
                        // Le rapport complet déclare chaque action qui a modifié le téléphone
                        const std::string heure = acquisition::heure_utc(std::chrono::system_clock::now()).substr(0, 19);
                        const std::string commande_shell = commande.substr(commande.find(" shell ") + 1);
                        actions_session.push_back(ok ? tr("{} UTC, {} {} : {}", {heure, action.paquet, tr(verbe), commande_shell})
                                                     : tr("{} UTC, {} {} (échec) : {}", {heure, action.paquet, tr(verbe), commande_shell}));
                    }
                    action_en_cours = false;
                });
            }
        }
        else
        {
            const float haut_entete = ImGui::GetCursorPosY();
            ImGui::SetWindowFontScale(1.35f);
            ImGui::TextUnformatted(tr("Connexion ADB"));
            ImGui::SetWindowFontScale(1.0f);
            ImGui::PushTextWrapPos(0.0f);
            ImGui::TextDisabled("%s", tr("Connecte ton téléphone via le débogage sans fil."));
            ImGui::PopTextWrapPos();

            // Bouton « Connexion USB » à droite de l'en-tête : remplacé par « Générer un rapport »
            // une fois connecté (même emplacement)
            ImGui::BeginDisabled(!adb_ok || etat == CONNEXION_EN_COURS || decouverte_en_cours);
            if (bouton_entete(tr("Connexion USB"), haut_entete))
            {
                demarrer_liste_usb();
                ImGui::OpenPopup("Choix USB");
            }
            ImGui::EndDisabled();
            ImGui::SetItemTooltip("%s", tr("Connecte un téléphone branché par câble."));
            {
                ListeUsb liste;
                bool prete;
                {
                    std::lock_guard<std::mutex> garde(verrou);
                    liste = liste_usb;
                    prete = liste_usb_prete;
                }
                if (fenetre_usb(police_grasse, liste, prete, usb_choisi))
                {
                    std::clog << "[USB] Connexion à " << usb_choisi << std::endl;
                    lancer_connexion(usb_choisi, true);
                }
                if (usb_actif && !ImGui::IsPopupOpen("Choix USB"))
                    usb_actif = false; // fenêtre fermée : plus besoin de relire la liste
            }

            ImGui::Dummy(ImVec2(0, 4));
            ImGui::Separator();
            ImGui::Dummy(ImVec2(0, 4));

            // Statut adb : affiché seulement en cas de problème
            if (!adb_ok)
            {
                ImGui::TextColored(COULEUR_DANGER, "%s", tr("adb introuvable"));
                ImGui::TextDisabled("%s", tr("Installe-le : sudo apt install adb"));
            }

            {
                std::string msg_maj;
                {
                    std::lock_guard<std::mutex> garde(verrou);
                    msg_maj = message_maj;
                }
                if (ligne_base_indicateurs(maj_en_cours, msg_maj))
                    lancer_mise_a_jour();
            }

            ImGui::Dummy(ImVec2(0, 8));

            // Champs reliés directement aux variables IP_Cible et Port. Figés pendant la découverte :
            // le port trouvé appartient à l'IP cherchée et remplace celui du champ.
            ImGui::BeginDisabled(decouverte_en_cours);
            ImGui::TextDisabled("%s", tr("Adresse IP"));
            ImGui::SetNextItemWidth(-FLT_MIN);
            ImGui::InputTextWithHint("##ip", "192.168.1.42", &IP_Cible,
                                     ImGuiInputTextFlags_CharsNoBlank);

            ImGui::TextDisabled("%s", tr("Port"));
            const char* texte_decouverte = tr("Découverte automatique");
            const float largeur_decouverte = ImGui::CalcTextSize(texte_decouverte).x + style.FramePadding.x * 2.0f;
            ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - largeur_decouverte - style.ItemSpacing.x);
            if (ImGui::InputInt("##port", &Port, 0, 0))
                Port = std::clamp(Port, 0, 65535);
            ImGui::EndDisabled();

            // Même règle pour la découverte, la connexion et l'association : une IPv4 seule, sans
            // port (sinon « IP:port » collé deviendrait « IP:port:port »). Sinon, fenêtre d'erreur.
            auto ip_saisie_valide = [&]()
            {
                if (decouverte::ipv4_valide(IP_Cible))
                    return true;
                titre_erreur_decouverte   = tr("Adresse IP invalide");
                message_erreur_decouverte = tr("« {} » n'est pas une adresse IP valide. "
                    "Écris l'adresse affichée dans Débogage sans fil, sans le port (exemple : 192.168.1.42).", {IP_Cible});
                ImGui::OpenPopup("Erreur découverte");
                return false;
            };

            ImGui::SameLine();
            ImGui::BeginDisabled(IP_Cible.empty() || decouverte_en_cours || etat == CONNEXION_EN_COURS);
            if (petit_bouton(decouverte_en_cours ? tr("Recherche...") : texte_decouverte, largeur_decouverte) &&
                ip_saisie_valide())
                lancer_decouverte(IP_Cible);
            ImGui::EndDisabled();
            ImGui::SetItemTooltip("%s", tr("Trouve le port du débogage sans fil à partir de l'adresse IP."));

            // Résultat de la découverte : port rempli (et connexion si elle suit une association),
            // ou fenêtre d'erreur
            {
                std::string connecter_a; // lancée hors du verrou : lancer_connexion le prend aussi
                {
                    std::lock_guard<std::mutex> garde(verrou);
                    if (decouverte_finie)
                    {
                        decouverte_finie = false;
                        if (resultat_decouverte.port > 0)
                        {
                            Port = resultat_decouverte.port;
                            if (!ip_connexion_auto.empty())
                                connecter_a = ip_connexion_auto + ":" + std::to_string(Port);
                        }
                        else
                        {
                            titre_erreur_decouverte   = tr("Port introuvable");
                            message_erreur_decouverte = resultat_decouverte.erreur;
                            ImGui::OpenPopup("Erreur découverte");
                        }
                        ip_connexion_auto.clear();
                    }
                }
                if (!connecter_a.empty())
                    lancer_connexion(connecter_a, false);
            }
            fenetre_erreur(police_grasse, "Erreur découverte", titre_erreur_decouverte, message_erreur_decouverte);

            ImGui::Dummy(ImVec2(0, 8));

            // Bouton de connexion : lance adb connect + detection_info dans un thread
            const bool en_connexion = (etat == CONNEXION_EN_COURS);
            ImGui::BeginDisabled(!adb_ok || IP_Cible.empty() || Port == 0 || en_connexion || decouverte_en_cours);
            if (ImGui::Button(en_connexion ? tr("Connexion...") : tr("Se connecter"), ImVec2(-FLT_MIN, 0)) &&
                ip_saisie_valide())
                lancer_connexion(IP_Cible + ":" + std::to_string(Port), false);
            ImGui::EndDisabled();

            // Ouvre la fenêtre « Association » pour l'IP saisie (vérifiée d'abord)
            const bool association_possible = adb_ok && !IP_Cible.empty() && !en_connexion &&
                                              !decouverte_en_cours && !association_en_cours;
            auto ouvrir_association = [&]()
            {
                if (!ip_saisie_valide())
                    return;
                association_ui = EtatAssociation();
                association_ui.ip = IP_Cible;
                demarrer_veille_association(IP_Cible);
                ImGui::OpenPopup("Association");
            };

            // Message d'erreur éventuel, et proposition d'association si c'est peut-être la cause
            {
                std::string erreur;
                bool proposer_association;
                {
                    std::lock_guard<std::mutex> garde(verrou);
                    erreur = message_erreur;
                    proposer_association = erreur_association;
                }
                if (!erreur.empty())
                {
                    ImGui::PushTextWrapPos(0.0f);
                    ImGui::TextColored(COULEUR_DANGER, "%s", erreur.c_str());
                    if (proposer_association && !en_connexion)
                    {
                        ImGui::TextDisabled("%s", tr("Première connexion depuis ce PC ? Il doit d'abord être "
                                                  "associé au téléphone."));
                        ImGui::BeginDisabled(!association_possible);
                        if (petit_bouton((std::string(tr("Associer ce PC")) + "##erreur").c_str(), -FLT_MIN)) // ID distinct du lien du même nom
                            ouvrir_association();
                        ImGui::EndDisabled();
                    }
                    ImGui::PopTextWrapPos();
                }
            }

            // Liens discrets centrés sous le bouton : association, tuto
            ImGui::Dummy(ImVec2(0, 2));
            const char* texte_association = tr("Associer ce PC");
            const char* texte_tuto = tr("Lancer le tuto");
            const float ecart_liens = style.ItemSpacing.x * 3.0f;
            const float largeur_liens = ImGui::CalcTextSize(texte_association).x + ecart_liens +
                                        ImGui::CalcTextSize(texte_tuto).x;
            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + (ImGui::GetContentRegionAvail().x - largeur_liens) * 0.5f);
            ImGui::PushStyleColor(ImGuiCol_TextLink, texte_sec);
            ImGui::BeginDisabled(!association_possible);
            if (ImGui::TextLink(texte_association))
                ouvrir_association();
            ImGui::EndDisabled();
            ImGui::SetItemTooltip("%s", tr("Première connexion : associe ce PC au téléphone avec un code à 6 chiffres."));
            ImGui::SameLine(0.0f, ecart_liens);
            if (ImGui::TextLink(texte_tuto))
            {
                if (!lecteur_tuto.charge)
                    charger_tuto(lecteur_tuto, dossier_tuto);
                tuto_ui = EtatTuto(); // toujours depuis le début, en mode sans fil
                ImGui::OpenPopup("Tutoriel");
            }
            ImGui::SetItemTooltip("%s", tr("Pas à pas, en vidéo : activer le débogage sans fil ou USB sur le téléphone."));
            ImGui::PopStyleColor();
            fenetre_tuto(police_grasse, tuto_ui, lecteur_tuto);

            // Fenêtre « Association » : port suivi en mDNS (sauf s'il a été saisi), puis résultat d'adb pair
            {
                ResultatAssociation r;
                bool finie = false;
                {
                    std::lock_guard<std::mutex> garde(verrou);
                    if (!association_ui.port_saisi)
                        association_ui.port = port_association_vu;
                    if (association_finie)
                    {
                        association_finie = false;
                        finie = true;
                        r = resultat_association;
                    }
                }
                if (finie && r.reussi)
                {
                    // Associé : on retrouve le port de connexion, puis on se connecte tout seul
                    std::clog << "[ASSOCIATION] recherche du port de connexion de " << association_ui.ip << std::endl;
                    association_ui.fermer = true;
                    veille_association = false;
                    lancer_decouverte(association_ui.ip, true);
                }
                else if (finie)
                {
                    association_ui.message = r.erreur;
                    association_ui.detail  = r.detail;
                }
                if (fenetre_association(police_grasse, association_ui, association_en_cours))
                    lancer_association(association_ui.ip, association_ui.port, association_ui.code);
                if (veille_association && !ImGui::IsPopupOpen("Association"))
                    veille_association = false; // fenêtre fermée : plus besoin de guetter le téléphone
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();

        ImGui::End();

        // --- Rendu ---
        ImGui::Render();
        glViewport(0, 0, (int)io.DisplaySize.x, (int)io.DisplaySize.y);
        glClearColor(fond.x, fond.y, fond.z, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        SDL_GL_SwapWindow(fenetre);
    }

    // --- Nettoyage ---
    // La fenêtre disparaît tout de suite : attendre les threads (jusqu'à 30 s pour un adb pair
    // bloqué) ne doit pas laisser une fenêtre figée à l'écran
    SDL_HideWindow(fenetre);
    if (travail.joinable())
        travail.join();
    if (choix_rapport.thread.joinable())
        choix_rapport.thread.join();
    if (thread_maj.joinable())
        thread_maj.join();
    if (thread_decouverte.joinable())
        thread_decouverte.join();
    suivi_actif = false;
    if (thread_suivi.joinable())
        thread_suivi.join();
    usb_actif = false;
    if (thread_usb.joinable())
        thread_usb.join();
    veille_association = false;
    if (thread_veille_association.joinable())
        thread_veille_association.join();
    if (thread_association.joinable())
        thread_association.join(); // 30 s au plus (délai de adb pair)
    if (thread_telephone.joinable())
        thread_telephone.join();
    for (std::thread& t : threads_recherche)
        if (t.joinable())
            t.join();
    if (lecteur_tuto.image.texture)
        glDeleteTextures(1, &lecteur_tuto.image.texture);
    for (Photo& photo : photos)
        if (photo.texture)
            glDeleteTextures(1, &photo.texture);
    for (auto& [paquet, logo] : logos)
        if (logo.texture)
            glDeleteTextures(1, &logo.texture);
    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplSDL2_Shutdown();
    ImGui::DestroyContext();
    SDL_GL_DeleteContext(gl_context);
    SDL_DestroyWindow(fenetre);
    IMG_Quit();
    SDL_Quit();

    return 0;
}
