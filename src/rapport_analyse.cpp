// Lache mon Android ! - Rapport d'analyse du téléphone
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "rapport_analyse.h"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <iterator>

#include "catalogue_apps.h" // nom_de
#include "langue.h"         // tr, a_traduire
#include "securite.h"       // RapportSecurite
#include "uad.h"            // uad::nombre
#include "version.h"        // VERSION

// Date et heure locales au format « 27/11/2026 à 10:52 » (`pour_fichier` : « 2026-11-27_10h52 »)
std::string date_heure(bool pour_fichier)
{
    const std::time_t maintenant = std::time(nullptr);
    std::tm local{};
    localtime_r(&maintenant, &local);
    char tampon[32];
    std::strftime(tampon, sizeof(tampon), pour_fichier ? "%Y-%m-%d_%Hh%M" : tr("%d/%m/%Y à %H:%M"), &local);
    return tampon;
}

// Nom du fichier de rapport : « Rapport_Ulefone_Armor_22_2026-11-27_10h52 » (caractères sûrs seulement)
std::string nom_fichier_rapport(const InfosAppareil& infos)
{
    std::string nom = "Rapport_" + infos.fabricant + "_" + infos.modele + "_" + date_heure(true);
    for (char& c : nom)
        if (!(std::isalnum((unsigned char)c) || c == '-' || c == '_'))
            c = '_';
    return nom;
}

namespace
{
// « Nom lisible (paquet) », ou seulement le paquet si l'appli n'a pas de nom connu
std::string nom_et_paquet(const std::string& paquet)
{
    const std::string nom = nom_de(paquet);
    return nom == paquet ? paquet : nom + " (" + paquet + ")";
}
}

namespace
{
// Section « Réglages de sécurité » du rapport : chaque point contrôlé par securite::analyser,
// avec son résultat. Un point est en défaut quand son texte d'alerte (securite.cpp) est présent,
// et non vérifié quand sa commande a échoué (il n'est alors ni « bon » ni « mauvais »).
void ajouter_reglages_securite(Rapport& r, const RapportSecurite& s)
{
    struct Point
    {
        const std::string& nom; // ce qui est contrôlé (libellé de securite::controle)
        const char* role;       // à quoi il sert (traduit à l'affichage)
        const char* alerte;     // texte exact de l'alerte française dans securite.cpp (comparé, jamais traduit)
        const char* bon;        // résultat quand tout va bien (traduit à l'affichage)
        const char* mauvais;    // résultat en défaut (traduit à l'affichage)
    };
    namespace c = securite::controle;
    const Point points[] = {
        {c::PLAY_PROTECT, a_traduire("analyse les applis installées à la recherche de logiciels malveillants"),
         "Google Play Protect est désactivé.", a_traduire("activé"), a_traduire("désactivé")},
        {c::APPLIS_INCONNUES, a_traduire("Play Protect envoie à Google les applis inconnues pour les examiner"),
         "Play Protect n'analyse plus les applis inconnues.", a_traduire("activée"), a_traduire("désactivée")},
        {c::VERIF_ADB, a_traduire("contrôle les applis installées depuis un ordinateur"),
         "Les applis installées par ADB ne sont plus vérifiées.", a_traduire("activée"), a_traduire("désactivée")},
        {c::ROOT, a_traduire("un accès root (su, Magisk) permet à une appli de contourner toutes les protections"),
         "Accès root détecté (su ou Magisk présent).", a_traduire("non détecté"), a_traduire("détecté")},
        {c::BOOTLOADER, a_traduire("un bootloader déverrouillé permet de modifier le système"),
         "Bootloader déverrouillé : le système a pu être modifié.", a_traduire("aucun déverrouillage détecté"),
         a_traduire("déverrouillé")},
    };

    auto en_defaut = [&](const char* alerte)
    { return std::find(s.alertes.begin(), s.alertes.end(), alerte) != s.alertes.end(); };

    size_t defauts = 0, non_verifies = 0;
    for (const Point& p : points)
    {
        defauts += en_defaut(p.alerte);
        non_verifies += s.non_verifie(p.nom);
    }
    const std::string total = std::to_string(std::size(points));
    if (defauts > 0)
        r.ajouter(TypeBloc::ALERTE, tr("{} réglage(s) affaibli(s) sur {} points contrôlés :", {std::to_string(defauts), total}));
    else if (non_verifies > 0)
        r.ajouter(TypeBloc::ALERTE, tr("{} point(s) sur {} n'ont pas pu être vérifiés (commande en échec sur le téléphone) :",
                                       {std::to_string(non_verifies), total}));
    else
        r.ajouter(TypeBloc::TEXTE, tr("Aucun réglage affaibli détecté. Les {} points suivants ont été contrôlés :", {total}));

    for (const Point& p : points)
    {
        const bool defaut = en_defaut(p.alerte);
        const std::string resultat = s.non_verifie(p.nom) ? std::string(tr("non vérifié (commande en échec)"))
                                   : defaut               ? tr("{} (à corriger)", {tr(p.mauvais)})
                                                          : std::string(tr(p.bon));
        r.ajouter(TypeBloc::PUCE, tr("{} : {}. Rôle : {}.", {tr(p.nom), resultat, tr(p.role)}));
    }

    // Alerte éventuelle qui ne correspondrait à aucun point ci-dessus : jamais perdue
    for (const std::string& alerte : s.alertes)
        if (std::none_of(std::begin(points), std::end(points), [&](const Point& p) { return alerte == p.alerte; }))
            r.ajouter(TypeBloc::ALERTE, tr(alerte));
}
}

// Rapport basique : résumé de l'analyse, suivi de ses limites.
// L'adresse IP n'y figure pas : le rapport peut être transmis à quelqu'un d'autre.
Rapport rapport_basique(const InfosAppareil& infos)
{
    const RapportSecurite& s = infos.securite;
    Rapport r;
    r.titre = tr("Rapport d'analyse {} {}", {infos.fabricant, infos.modele});

    r.ajouter(TypeBloc::TITRE, tr("Rapport d'analyse du téléphone"));
    r.ajouter(TypeBloc::DISCRET, tr("Généré le {} par Lâche mon Android ! version {} (rapport basique)",
                                    {date_heure(false), std::string(VERSION)}));

    r.ajouter(TypeBloc::SECTION, tr("Appareil"));
    r.ajouter(TypeBloc::PUCE, tr("Fabricant : {}", {infos.fabricant}));
    r.ajouter(TypeBloc::PUCE, tr("Modèle : {}", {infos.modele}));
    // Certains téléphones renvoient une valeur vide de sens (ex. ".") : on ne garde qu'un vrai nom
    if (std::any_of(infos.nom_commercial.begin(), infos.nom_commercial.end(),
                    [](char c) { return std::isalnum((unsigned char)c); }))
        r.ajouter(TypeBloc::PUCE, tr("Nom commercial : {}", {infos.nom_commercial}));
    r.ajouter(TypeBloc::PUCE, tr("Version d'Android : {}", {infos.version_android}));
    r.ajouter(TypeBloc::PUCE, tr("Correctif de sécurité Android : {}",
                                 {infos.correctif_securite.empty() ? std::string(tr("inconnu")) : infos.correctif_securite}));

    r.ajouter(TypeBloc::SECTION, tr("Déroulement de l'analyse"));
    if (infos.incomplet)
        r.ajouter(TypeBloc::ALERTE, tr("Analyse incomplète : {}. Les résultats ci-dessous peuvent être faux ou partiels.",
                                       {infos.raison_incomplet}));
    else
        r.ajouter(TypeBloc::OK, tr("Analyse complète : toutes les vérifications sont allées jusqu'au bout "
                                   "et le téléphone répondait encore à la fin."));

    r.ajouter(TypeBloc::SECTION, tr("Logiciels espions"));
    // Recherche faite en entier ? Sinon, « aucun » ne veut dire que « aucun parmi ce qui a été vérifié »
    std::string non_faites;
    for (const std::string& c : s.non_verifies)
        non_faites += (non_faites.empty() ? "" : ", ") + tr(c);
    if (s.indicateurs_verifies == 0)
        r.ajouter(TypeBloc::ALERTE, tr("Base anti-espions absente : la recherche de logiciels espions connus n'a pas été faite."));
    else if (s.detections.empty() && s.traces.empty() && !non_faites.empty())
        r.ajouter(TypeBloc::ALERTE, tr("Aucun logiciel espion connu détecté parmi ce qui a pu être vérifié, mais la recherche "
                                       "est incomplète (non vérifié : {}). Ce résultat ne permet pas de conclure.", {non_faites}));
    else if (s.detections.empty() && s.traces.empty())
        r.ajouter(TypeBloc::TEXTE, tr("Aucun logiciel espion connu détecté."));
    else
    {
        r.ajouter(TypeBloc::DANGER, tr("{} logiciel(s) espion(s) ou trace(s) détecté(s).",
                                       {std::to_string(s.detections.size() + s.traces.size())}));
        for (const Detection& d : s.detections)
            r.ajouter(TypeBloc::PUCE, tr("{} : appli {}, repérée par {}. Source : {}.",
                                         {d.menace, nom_et_paquet(d.paquet), tr(d.preuve), d.source}));
        for (const Trace& t : s.traces)
            r.ajouter(TypeBloc::PUCE, tr("{} : {} « {} ». Source : {}.", {t.menace, tr(t.preuve), t.element, t.source}));
        if (!non_faites.empty())
            r.ajouter(TypeBloc::ALERTE, tr("Recherche incomplète (non vérifié : {}) : il peut y avoir d'autres logiciels espions.",
                                           {non_faites}));
        if (!s.traces.empty())
            r.ajouter(TypeBloc::DISCRET, tr("Ces traces ne se suppriment pas depuis l'appli : fais analyser le téléphone "
                                            "(MVT, ligne d'aide Amnesty Tech ou Access Now)."));
    }

    r.ajouter(TypeBloc::SECTION, tr("Accès sensibles à vérifier"));
    namespace c = securite::controle;
    std::string acces_non_verifies;
    for (const std::string* controle : {&c::APPLIS_TIERCES, &c::ACCESSIBILITE, &c::NOTIFICATIONS, &c::ADMINISTRATEURS, &c::INSTALLEURS})
        if (s.non_verifie(*controle))
            acces_non_verifies += (acces_non_verifies.empty() ? "" : ", ") + tr(*controle);
    if (!acces_non_verifies.empty())
        r.ajouter(TypeBloc::ALERTE, tr("Vérification incomplète (non vérifié : {}) : la liste ci-dessous peut être incomplète.",
                                       {acces_non_verifies}));
    if (s.a_surveiller.empty())
        r.ajouter(TypeBloc::TEXTE, acces_non_verifies.empty()
                                   ? tr("Aucune appli installée par l'utilisateur ne dispose d'un accès sensible.")
                                   : tr("Aucune appli avec un accès sensible parmi ce qui a pu être vérifié."));
    else
    {
        r.ajouter(TypeBloc::DISCRET, tr("Pas forcément malveillantes : vérifie que chacune a été installée volontairement."));
        for (const AppSensible& a : s.a_surveiller)
        {
            std::string acces;
            auto ajouter = [&](bool actif, const char* texte)
            { if (actif) acces += (acces.empty() ? "" : ", ") + std::string(texte); };
            ajouter(a.accessibilite,  tr("accessibilité (lit l'écran, agit à la place de l'utilisateur)"));
            ajouter(a.administrateur, tr("administrateur de l'appareil"));
            ajouter(a.notifications,  tr("lecture de toutes les notifications"));
            ajouter(a.hors_magasin,   tr("installée hors magasin d'applis"));
            r.ajouter(TypeBloc::PUCE, tr("{} : {}.", {nom_et_paquet(a.paquet), acces}));
        }
    }

    r.ajouter(TypeBloc::SECTION, tr("Réglages de sécurité"));
    ajouter_reglages_securite(r, s);

    r.ajouter(TypeBloc::SECTION, tr("Applications"));
    // Liste nommée : « Titre : N », sa définition, puis une puce par appli
    auto liste_nommee = [&](const std::string& titre, const char* definition, const std::vector<AppTrouvee>& apps)
    {
        r.ajouter(TypeBloc::SOUS_SECTION, tr("{} : {}", {titre, std::to_string(apps.size())}));
        r.ajouter(TypeBloc::DISCRET, definition);
        for (const AppTrouvee& a : apps)
            r.ajouter(TypeBloc::PUCE, nom_et_paquet(a.paquet));
    };
    liste_nommee(tr("Bloatwares actifs"), tr("Applis préinstallées inutiles, désactivables sans risque pour le téléphone."),
                 infos.bloatwares);
    liste_nommee(tr("Applications problématiques"), tr("Applis connues pour porter atteinte à la vie privée : pistage, publicité, "
                 "collecte de données."), infos.problematiques);
    r.ajouter(TypeBloc::SOUS_SECTION, tr("Autres applications"));
    r.ajouter(TypeBloc::PUCE, tr("Suppression avancée possible : {}", {std::to_string(infos.avancees.size())}));
    r.ajouter(TypeBloc::PUCE, tr("Suppression experte possible : {}", {std::to_string(infos.expertes.size())}));
    r.ajouter(TypeBloc::PUCE, tr("Applications désactivées : {}", {std::to_string(infos.desactivees.size())}));
    r.ajouter(TypeBloc::PUCE, tr("Applications désinstallées pour l'utilisateur : {}", {std::to_string(infos.desinstallees.size())}));

    r.ajouter(TypeBloc::SECTION, tr("Bases utilisées"));
    r.ajouter(TypeBloc::PUCE, tr("Indicateurs de compromission (projet MVT) : {}", {std::to_string(s.indicateurs_verifies)}) +
                              (s.date_indicateurs.empty() ? "" : tr(", mis à jour le {}", {s.date_indicateurs})));
    for (const FichierIndicateurs& f : s.fichiers_indicateurs)
        r.ajouter(TypeBloc::PUCE, f.lisible ? tr("Collection « {} » : {} indicateurs", {f.collection, std::to_string(f.indicateurs)})
                                            : tr("Collection « {} » : fichier illisible, ignoré", {f.collection}));
    r.ajouter(TypeBloc::PUCE, tr("Liste de debloat UAD-ng : {} applis connues", {std::to_string(uad::nombre())}));

    r.ajouter(TypeBloc::SECTION, tr("Limites de l'analyse"));
    r.ajouter(TypeBloc::PUCE, tr("Pas d'accès root : seules les informations lisibles par le débogage ADB sont examinées. "
                                 "Les données privées des applis et une grande partie du système restent hors de portée."));
    r.ajouter(TypeBloc::PUCE, tr("Seuls les logiciels espions déjà connus sont détectés (indicateurs publiés par Amnesty "
                                 "International, Echap, Citizen Lab... et rassemblés par MVT). Un logiciel espion récent "
                                 "ou fait sur mesure peut passer inaperçu : « aucun logiciel espion connu détecté » ne "
                                 "prouve pas que le téléphone est sain."));
    r.ajouter(TypeBloc::PUCE, tr("Faux positifs possibles dans les accès sensibles : des applis légitimes (gestionnaire de "
                                 "mots de passe, lanceur, montre connectée, outil d'accessibilité) ont besoin de ces accès."));
    r.ajouter(TypeBloc::PUCE, tr("Noms de processus venant d'iOS écartés : beaucoup d'indicateurs de processus visent "
                                 "l'iPhone. Quand un nom correspond à un programme du système Android (par exemple "
                                 "gatekeeperd), il est écarté pour éviter une fausse alerte ; un logiciel espion qui "
                                 "prendrait ce nom ne serait pas signalé."));
    r.ajouter(TypeBloc::PUCE, tr("Android tronque les noms de processus à 15 caractères : la comparaison porte alors "
                                 "sur le début du nom."));
    r.ajouter(TypeBloc::PUCE, tr("Empreintes et certificats vérifiés seulement pour les applis installées par "
                                 "l'utilisateur, pas pour les applis système."));
    r.ajouter(TypeBloc::PUCE, tr("Fichiers suspects recherchés seulement dans les dossiers lisibles sans root "
                                 "(stockage partagé, /data/local/tmp)."));
    r.ajouter(TypeBloc::PUCE, tr("Résultat valable au moment de l'analyse uniquement."));
    return r;
}
