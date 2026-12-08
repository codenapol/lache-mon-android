// Lache mon Android ! - Contenu du rapport complet (rapport d'examen pour un expert ou une plainte)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "rapport_complet.h"

#include "chronologie.h"
#include "empreinte.h"
#include "langue.h"
#include "outils.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>

namespace rapport_complet
{
    const char* const REFERENCE_LIBERTE_PREUVE = a_traduire("article 427 du code de procédure pénale");
}

namespace
{
    using collecte::Resultat;

    std::string ou_inconnu(const std::string& s, const char* sinon = nullptr)
    {
        return !s.empty() ? s : sinon ? std::string(sinon) : std::string(tr("non relevé"));
    }

    // Phrases marquées a_traduire, « {} » remplacé par le nombre
    std::string nombre_de(size_t n, const char* singulier, const char* pluriel)
    {
        return tr(n > 1 ? pluriel : singulier, {std::to_string(n)});
    }

    std::vector<std::string> traduits(const std::vector<std::string>& l)
    {
        std::vector<std::string> t;
        for (const std::string& x : l)
            t.push_back(tr(x));
        return t;
    }

    std::string secondes(double s)
    {
        char t[32];
        std::snprintf(t, sizeof(t), "%+.1f s", s);
        return t;
    }

    std::string nom_installeur(const std::string& i)
    {
        if (i.empty() || i == "null")
            return tr("inconnu (fichier APK ou adb)");
        if (i == "com.android.vending")
            return "Play Store";
        if (i == "com.google.android.packageinstaller" || i == "com.android.packageinstaller")
            return tr("programme d'installation (fichier APK)");
        if (i == "com.android.shell")
            return tr("adb (ligne de commande)");
        return i;
    }

    // SHA-256 de l'APK (base.apk) d'un paquet, calculée pendant la collecte ("" si absente)
    std::string sha256_apk(const std::string& paquet, const Resultat& r)
    {
        for (const traces::PaquetListe& p : r.liste_paquets.paquets)
            if (p.nom == paquet && !p.chemin.empty())
                for (const auto& [sha, chemin] : r.sha256_apk)
                    if (chemin == p.chemin)
                        return sha;
        return "";
    }

    // Correspondances indépendantes d'une appli détectée : nom, empreinte de l'APK, certificat
    // (en français, comparées par confiance() : traduites à l'affichage)
    std::vector<std::string> correspondances(const Detection& d, const Resultat& r)
    {
        std::vector<std::string> c;
        Detection x;
        if (securite::menace_connue(d.paquet, x))
            c.push_back(a_traduire("nom du paquet"));
        if (const std::string sha = sha256_apk(d.paquet, r); !sha.empty() && securite::empreinte_connue(sha, x))
            c.push_back(a_traduire("empreinte SHA-256 de l'APK"));
        if (d.preuve.find("certificat") != std::string::npos)
            c.push_back(a_traduire("certificat de signature de l'APK"));
        if (c.empty())
            c.push_back(d.preuve);
        return c;
    }

    // Niveau en français (comparé), traduit à l'affichage
    std::string confiance(const std::vector<std::string>& c)
    {
        for (const std::string& x : c)
            if (x.find("empreinte") != std::string::npos || x.find("certificat") != std::string::npos)
                return a_traduire("élevé");
        return a_traduire("moyen");
    }

    std::string liste_texte(const std::vector<std::string>& l)
    {
        std::string t;
        for (size_t k = 0; k < l.size(); ++k)
            t += (k == 0 ? "" : k + 1 == l.size() ? tr(" et ") : ", ") + l[k];
        return t;
    }

    // Pourquoi la recherche de logiciels espions ne permet pas de conclure ("" si elle est complète).
    // Tant qu'elle est non concluante, le rapport ne dit jamais « aucun logiciel espion ».
    std::string recherche_non_concluante(const Resultat& r)
    {
        if (!r.recherche_faite)
            return r.interrompue ? tr("la collecte a été interrompue avant la recherche de logiciels espions connus")
                                 : tr("la recherche de logiciels espions connus n'a pas été lancée");
        if (r.securite.indicateurs_verifies == 0)
            return tr("aucune base d'indicateurs n'était chargée");
        if (!r.securite.non_verifies.empty())
            return tr("certaines vérifications n'ont pas pu être faites ({})", {liste_texte(traduits(r.securite.non_verifies))});
        return "";
    }

    struct Chiffres
    {
        size_t detections = 0, traces = 0, sensibles = 0, alertes = 0, desinstalles = 0;
    };

    // Logiciels espions connus retirés du téléphone (batterystats) : nom de paquet dans la base
    std::vector<std::pair<Detection, traces::ChangementPaquet>> espions_desinstalles(const Resultat& r)
    {
        std::vector<std::pair<Detection, traces::ChangementPaquet>> liste;
        std::set<std::string> vus;
        for (const traces::ChangementPaquet& c : r.batterie.changements)
        {
            Detection d;
            if (c.retrait && !r.installes.count(c.paquet) && vus.insert(c.paquet).second &&
                securite::menace_connue(c.paquet, d))
                liste.push_back({d, c});
        }
        return liste;
    }
}

namespace rapport_complet
{
    std::string date_lisible(const std::string& iso)
    {
        if (iso.size() < 19 || iso[4] != '-' || iso[7] != '-')
            return iso;
        // Français : « JJ/MM/AAAA HH:MM:SS » ; anglais : « AAAA-MM-JJ HH:MM:SS »
        std::string r = langue() == Langue::EN
                            ? iso.substr(0, 10) + " " + iso.substr(11, 8)
                            : iso.substr(8, 2) + "/" + iso.substr(5, 2) + "/" + iso.substr(0, 4) + " " + iso.substr(11, 8);
        return iso[10] == 'T' ? r + " UTC" : r;
    }

    bool saisie_valide(const Saisie& s, std::string& erreur)
    {
        if (!s.telephone_du_demandeur)
            erreur = tr("L'examen ne peut porter que sur le téléphone de la personne qui le demande.");
        else if (!s.consentement)
            erreur = tr("Le consentement écrit de la/du titulaire est nécessaire.");
        else if (nettoyer(s.examinateur).empty())
            erreur = tr("Indique le nom de l'examinateur.");
        else if (!dossier_preuve::reference_valide(s.reference))
            erreur = tr("Numéro de dossier invalide (lettres, chiffres, - _ . /, 40 caractères au plus).");
        else if (!s.imei_manuel.empty() && (s.imei_manuel.size() < 14 || s.imei_manuel.size() > 16 ||
                                            s.imei_manuel.find_first_not_of("0123456789") != std::string::npos))
            erreur = tr("L'IMEI relevé doit compter 14 à 16 chiffres (sans espace).");
        else if (nettoyer(s.version).empty() || s.version.size() > 10)
            erreur = tr("Indique la version du rapport (par exemple 1.0).");
        else
            return true;
        return false;
    }

    Rapport construire(const Contexte& c)
    {
        const Resultat& r = *c.collecte;
        const Saisie& s = c.saisie;
        const identification::Identite& id = r.identite;
        Rapport rp;
        rp.style    = StyleRapport::JUDICIAIRE;
        rp.titre    = tr("Rapport complet d'examen d'un téléphone Android");
        rp.surtitre = tr("Lâche mon Android ! · Rapport d'examen technique");
        rp.meta     = {tr("Référence : {}", {s.reference}), tr("Version : {}", {s.version}),
                       tr("Établi le {}", {date_lisible(c.date_redaction_utc)}), tr("Type : rapport complet")};
        rp.pied     = tr("Lâche mon Android ! · rapport {}, version {}", {s.reference, s.version});
        std::string date_pdf;
        for (char ch : c.date_redaction_utc.substr(0, 19))
            if (ch >= '0' && ch <= '9')
                date_pdf += ch;
        rp.date_creation = date_pdf;
        rp.ajouter(TypeBloc::TITRE, rp.titre);

        const auto desinstalles = espions_desinstalles(r);
        Chiffres n;
        n.detections   = r.securite.detections.size();
        n.traces       = r.securite.traces.size();
        n.sensibles    = r.securite.a_surveiller.size();
        n.alertes      = r.securite.alertes.size();
        n.desinstalles = desinstalles.size();
        const size_t incompletes = r.journal.incompletes();
        const bool complete = !r.interrompue && r.present_a_la_fin && incompletes == 0;
        const std::string non_concluante = recherche_non_concluante(r);

        // ---------- En bref ----------
        rp.ajouter(TypeBloc::SECTION, tr("En bref"));
        if (n.detections || n.traces)
            rp.ajouter(TypeBloc::TEXTE, tr("Des traces de logiciel espion connu ont été trouvées sur ce téléphone ({}, {}).",
                                           {nombre_de(n.detections, a_traduire("{} appli"), a_traduire("{} applis")),
                                            nombre_de(n.traces, a_traduire("{} autre trace"), a_traduire("{} autres traces"))}));
        else if (!non_concluante.empty())
            rp.ajouter(TypeBloc::TEXTE, tr("La recherche de logiciels espions connus n'a pas pu être menée à bien : {}. "
                                           "Ce rapport ne permet donc pas de conclure à l'absence de logiciel espion.", {non_concluante}));
        else
            rp.ajouter(TypeBloc::TEXTE, tr("Aucun logiciel espion connu n'a été trouvé sur ce téléphone au moment de l'examen. "
                                           "Cela ne prouve pas que le téléphone est sain : seuls les logiciels déjà connus sont reconnus."));
        if (n.desinstalles)
            rp.ajouter(TypeBloc::TEXTE, tr("Un logiciel espion connu semble avoir été désinstallé récemment (voir la chronologie)."));
        if (n.detections || n.traces || n.desinstalles)
            rp.ajouter(TypeBloc::TEXTE, tr("Il est conseillé de ne rien supprimer avant d'en parler à une association spécialisée : "
                                           "la personne qui a installé le logiciel pourrait s'en apercevoir, et les preuves seraient effacées."));
        else if (n.sensibles)
            rp.ajouter(TypeBloc::TEXTE, tr("Certaines applis ont des accès étendus (voir « Accès sensibles ») : la/le titulaire peut "
                                           "vérifier qu'elle/il les a bien installées et qu'elle/il s'en sert."));

        // ---------- Synthèse ----------
        rp.ajouter(TypeBloc::SECTION, tr("Synthèse des constatations"));
        if (n.detections)
            rp.ajouter(TypeBloc::DANGER, nombre_de(n.detections,
                                                   a_traduire("{} appli correspond à un logiciel espion connu (détail en partie « Constatations »)."),
                                                   a_traduire("{} applis correspondent à un logiciel espion connu (détail en partie « Constatations »).")));
        if (n.traces)
            rp.ajouter(TypeBloc::DANGER, nombre_de(n.traces,
                                                   a_traduire("{} trace d'un logiciel espion connu (processus, fichier ou propriété)."),
                                                   a_traduire("{} traces d'un logiciel espion connu (processus, fichier ou propriété).")));
        if (n.desinstalles)
            rp.ajouter(TypeBloc::DANGER, nombre_de(n.desinstalles,
                                                   a_traduire("{} logiciel espion connu retiré du téléphone, d'après l'historique de la batterie."),
                                                   a_traduire("{} logiciels espions connus retirés du téléphone, d'après l'historique de la batterie.")));
        if (n.sensibles)
            rp.ajouter(TypeBloc::ALERTE, nombre_de(n.sensibles,
                                                   a_traduire("{} appli tierce dispose d'accès sensibles, à vérifier avec la/le titulaire."),
                                                   a_traduire("{} applis tierces disposent d'accès sensibles, à vérifier avec la/le titulaire.")));
        if (n.alertes)
            rp.ajouter(TypeBloc::ALERTE, nombre_de(n.alertes, a_traduire("{} réglage de sécurité affaibli."),
                                                   a_traduire("{} réglages de sécurité affaiblis.")));
        if (!non_concluante.empty())
            rp.ajouter(TypeBloc::ALERTE, tr("Recherche de logiciels espions connus non concluante : {}.", {non_concluante}));
        else if (!n.detections && !n.traces && !n.desinstalles)
            rp.ajouter(TypeBloc::OK, tr("Aucun logiciel espion connu détecté ({} indicateurs vérifiés).",
                                        {std::to_string(r.securite.indicateurs_verifies)}));
        if (complete)
            rp.ajouter(TypeBloc::OK, tr("Collecte complète : toutes les commandes sont allées jusqu'au bout et le téléphone répondait encore à la fin."));
        else
        {
            std::vector<std::string> causes;
            if (incompletes > 0)
                causes.push_back(nombre_de(incompletes, a_traduire("{} commande n'est pas allée jusqu'au bout"),
                                           a_traduire("{} commandes ne sont pas allées jusqu'au bout")));
            if (r.interrompue)
                causes.push_back(tr("la collecte a été arrêtée en cours de route"));
            if (!r.present_a_la_fin)
                causes.push_back(tr("le téléphone ne répondait plus à la fin"));
            rp.ajouter(TypeBloc::ALERTE, tr("Collecte incomplète : {}. Les constatations ci-dessous peuvent être partielles.",
                                            {liste_texte(causes)}));
        }

        // ---------- Examinateur, demande et cadre ----------
        rp.ajouter(TypeBloc::SECTION, tr("Examinateur, demande et cadre"));
        rp.cle_valeur(tr("Examinateur"), s.examinateur + (s.qualite.empty() ? "" : ", " + s.qualite));
        rp.cle_valeur(tr("Demandeur"), ou_inconnu(s.demandeur, tr("la/le titulaire du téléphone")));
        rp.cle_valeur(tr("Objet"), ou_inconnu(s.objet, tr("rechercher la présence d'un logiciel espion et, le cas échéant, dater son installation")));
        rp.cle_valeur(tr("Lieu"), ou_inconnu(s.lieu, tr("non précisé")));
        rp.cle_valeur(tr("Cadre"), s.date_consentement.empty()
                                       ? std::string(tr("consentement écrit de la/du titulaire. Le téléphone examiné est celui de la personne qui demande l'examen."))
                                       : tr("consentement écrit de la/du titulaire, donné le {}. Le téléphone examiné est celui de la personne qui demande l'examen.",
                                            {s.date_consentement}));
        rp.cle_valeur(tr("Indépendance"), s.independance ? tr("l'examinateur déclare n'avoir aucun lien avec les parties")
                                                         : tr("aucune déclaration d'indépendance n'a été faite"));
        if (!s.remplace.empty())
            rp.cle_valeur(tr("Correction"), tr("ce rapport remplace {}", {s.remplace}));
        rp.ajouter(TypeBloc::DISCRET, tr("Ce programme ne permet pas d'examiner le téléphone d'une autre personne sans son accord : "
                                         "accéder au téléphone d'un tiers à son insu est une infraction."));

        // ---------- Appareil examiné ----------
        rp.ajouter(TypeBloc::SECTION, tr("Appareil examiné"));
        rp.cle_valeur(tr("Fabricant, modèle"), ou_inconnu(id.fabricant) + ", " + ou_inconnu(id.modele) +
                                               (id.appareil.empty() ? "" : tr(" (appareil {})", {id.appareil})));
        rp.cle_valeur(tr("Numéro de série"), ou_inconnu(id.numero_serie), true);
        std::string imei = r.imei.empty() ? "" : tr("{} (lu par service call iphonesubinfo)", {r.imei});
        if (imei.empty() && !s.imei_manuel.empty())
            imei = tr("{} (relevé manuellement par *#06#, non lu par le programme)", {s.imei_manuel});
        rp.cle_valeur("IMEI", ou_inconnu(imei, tr("non lisible sans root, non relevé")));
        rp.cle_valeur("Android", ou_inconnu(id.android) + (id.sdk.empty() ? "" : " (SDK " + id.sdk + ")") +
                                 tr(", correctif de sécurité du {}", {ou_inconnu(id.correctif)}));
        rp.cle_valeur(tr("Empreinte du build"), ou_inconnu(id.build_fingerprint), true);
        rp.cle_valeur("Build", ou_inconnu(id.build_affichage), true);
        std::string utilisateurs = nombre_de(r.utilisateurs.liste.size(), a_traduire("{} utilisateur ou profil"),
                                             a_traduire("{} utilisateurs ou profils"));
        for (const traces::Utilisateur& u : r.utilisateurs.liste)
            utilisateurs += u.actif ? tr(" ; n° {} (drapeaux {}, actif)", {std::to_string(u.id), u.drapeaux})
                                    : tr(" ; n° {} (drapeaux {})", {std::to_string(u.id), u.drapeaux});
        rp.cle_valeur(tr("Utilisateurs"), utilisateurs);
        rp.cle_valeur(tr("Fuseau horaire"), ou_inconnu(id.fuseau) +
                      (r.decalage_lu ? tr(" (UTC{} au moment de l'examen)",
                                          {std::string(r.decalage_min < 0 ? "-" : "+") +
                                           std::to_string(std::abs(r.decalage_min) / 60) + "h" +
                                           (std::abs(r.decalage_min) % 60 ? std::to_string(std::abs(r.decalage_min) % 60) : "")})
                                     : ""));
        if (r.horloge.mesure)
            rp.cle_valeur(tr("Horloge du téléphone"),
                          tr("écart avec le PC : {} (à ±{} près ; positif : le téléphone avance). L'horloge du PC n'est pas vérifiée par le programme.",
                             {secondes(r.horloge.ecart_s), secondes(r.horloge.incertitude_s).substr(1)}));
        else
            rp.cle_valeur(tr("Horloge du téléphone"), tr("écart non mesuré (commande date illisible)"));
        rp.cle_valeur(tr("État à la réception"), ou_inconnu(s.etat_reception, tr("non décrit")));

        // ---------- Chaîne de possession ----------
        rp.ajouter(TypeBloc::SECTION, tr("Chaîne de possession"));
        if (s.possession.empty())
            rp.ajouter(TypeBloc::TEXTE, tr("Aucune remise du téléphone n'a été déclarée."));
        else
        {
            std::vector<std::vector<std::string>> lignes;
            for (const Possession& p : s.possession)
                lignes.push_back({p.date, p.de, p.a, p.motif});
            rp.tableau({tr("Date et heure"), tr("De"), tr("À"), tr("Motif")}, lignes);
        }

        // ---------- Méthode et outils ----------
        rp.ajouter(TypeBloc::SECTION, tr("Méthode et outils"));
        rp.ajouter(TypeBloc::TEXTE, tr("Examen logique sans root, par le débogage Android (adb), depuis le PC de l'examinateur. "
                                       "Aucune application n'a été installée sur le téléphone. Seules des commandes de lecture, "
                                       "prises dans une liste fermée, ont été lancées ; chacune est enregistrée avec son heure UTC, "
                                       "son code de retour et l'empreinte SHA-256 de sa sortie (acquisition.json, command.log)."));
        rp.cle_valeur(tr("Logiciel"), tr("Lâche mon Android ! {} (licence GPL-3.0-or-later)", {c.version_programme}));
        rp.cle_valeur(tr("SHA-256 du logiciel"), ou_inconnu(r.sha256_programme), true);
        rp.cle_valeur("adb", ou_inconnu(r.adb.version) + (r.adb.paquet.empty() ? "" : " (" + r.adb.paquet + ")"));
        rp.cle_valeur(tr("SHA-256 d'adb"), ou_inconnu(r.sha256_adb), true);
        rp.cle_valeur(tr("Collecte"), tr("du {} au {}, {}", {date_lisible(r.debut_utc), date_lisible(r.fin_utc),
                                                             nombre_de(r.journal.entrees().size(), a_traduire("{} commande"),
                                                                       a_traduire("{} commandes"))}));
        rp.cle_valeur(tr("Dossier de preuve"), c.nom_dossier, true);
        rp.ajouter(TypeBloc::SOUS_SECTION, tr("Bases d'indicateurs utilisées"));
        if (!r.recherche_faite)
            rp.ajouter(TypeBloc::ALERTE, tr("La recherche de logiciels espions connus n'a pas été lancée : {}.", {non_concluante}));
        else if (r.securite.fichiers_indicateurs.empty())
            rp.ajouter(TypeBloc::ALERTE, tr("Aucune base d'indicateurs n'était chargée : la recherche de logiciels espions connus n'a pas pu être faite."));
        else
        {
            std::vector<std::vector<std::string>> lignes;
            for (const FichierIndicateurs& f : r.securite.fichiers_indicateurs)
                lignes.push_back({f.collection, f.nom, f.lisible ? std::to_string(f.indicateurs) : tr("fichier illisible, ignoré"),
                                  f.sha256});
            rp.tableau({tr("Collection"), tr("Fichier"), tr("Indicateurs"), tr("SHA-256 du fichier")}, lignes,
                       {Colonne::TEXTE, Colonne::MONO, Colonne::TEXTE, Colonne::MONO});
            rp.ajouter(TypeBloc::DISCRET, tr("Indicateurs du projet MVT (Amnesty International, Echap, Citizen Lab...), format STIX2. "
                                             "Dernière mise à jour : {} ; l'empreinte de chaque fichier permet de retrouver la version exacte utilisée.",
                                             {ou_inconnu(r.securite.date_indicateurs, tr("inconnue"))}));
        }
        rp.ajouter(TypeBloc::SOUS_SECTION, tr("Collectes sensibles"));
        const std::vector<std::string> sensibles = collecte::sensibles_cochees(r.options);
        if (sensibles.empty())
            rp.ajouter(TypeBloc::TEXTE, tr("Aucune. Les données qui exposent la vie privée (utilisation des applis, localisation, Wi-Fi, "
                                           "comptes, bases de données, journal système, rapport de bogue) n'ont pas été collectées."));
        else
        {
            rp.ajouter(TypeBloc::TEXTE, tr("Collectées avec le consentement explicite de la/du titulaire, case par case :"));
            for (const std::string& l : sensibles)
                rp.ajouter(TypeBloc::PUCE, tr(l));
        }

        // ---------- Constatations ----------
        rp.ajouter(TypeBloc::SECTION, tr("Constatations"));
        rp.ajouter(TypeBloc::DISCRET, tr("Faits relevés sur le téléphone, sans interprétation (voir la partie « Interprétation »)."));
        rp.ajouter(TypeBloc::SOUS_SECTION, tr("Logiciels espions connus"));
        if (!non_concluante.empty())
            rp.ajouter(TypeBloc::ALERTE, tr("Recherche non concluante : {}.", {non_concluante}));
        if (r.securite.detections.empty() && r.securite.traces.empty() && desinstalles.empty())
            rp.ajouter(TypeBloc::TEXTE, non_concluante.empty() ? tr("Aucune correspondance avec les indicateurs.")
                                                               : tr("Aucune correspondance parmi ce qui a pu être vérifié."));
        else
        {
            std::vector<std::vector<std::string>> lignes;
            for (const Detection& d : r.securite.detections)
            {
                std::string valeur = d.valeur;
                const std::vector<std::string> c = correspondances(d, r);
                Detection x; // empreinte de l'APK, si elle correspond aussi
                if (const std::string sha = sha256_apk(d.paquet, r); !sha.empty() && sha != valeur && securite::empreinte_connue(sha, x))
                    valeur += (valeur.empty() ? "" : " ; ") + std::string("SHA-256 APK ") + sha;
                lignes.push_back({tr("Critique"), d.menace, d.paquet, liste_texte(traduits(c)) + " (" + d.source + ")", valeur});
            }
            for (const Trace& t : r.securite.traces)
                lignes.push_back({tr("Critique"), t.menace, t.element, t.preuve + " (" + t.source + ")", t.element});
            for (const auto& [d, ch] : desinstalles)
                lignes.push_back({tr("Critique"), d.menace, d.paquet, tr("désinstallé : nom du paquet ({})", {d.source}),
                                  ch.fin.empty() ? tr("retrait entre le {}", {date_lisible(ch.debut)})
                                                 : tr("retrait entre le {} et le {}", {date_lisible(ch.debut), date_lisible(ch.fin)})});
            rp.tableau({tr("Gravité"), tr("Logiciel"), tr("Élément"), tr("Correspondance"), tr("Valeur relevée")}, lignes,
                       {Colonne::BADGE, Colonne::TEXTE, Colonne::MONO, Colonne::TEXTE, Colonne::MONO});
        }

        rp.ajouter(TypeBloc::SOUS_SECTION, tr("Accès sensibles des applis tierces"));
        std::map<std::string, std::string> installeur;
        for (const traces::PaquetListe& p : r.liste_paquets.paquets)
            installeur[p.nom] = p.installeur;
        namespace ctl = securite::controle;
        std::vector<std::string> acces_non_verifies;
        for (const std::string* controle : {&ctl::APPLIS_TIERCES, &ctl::ACCESSIBILITE, &ctl::NOTIFICATIONS,
                                            &ctl::ADMINISTRATEURS, &ctl::INSTALLEURS})
            if (r.securite.non_verifie(*controle))
                acces_non_verifies.push_back(*controle);
        if (r.recherche_faite && !acces_non_verifies.empty())
            rp.ajouter(TypeBloc::ALERTE, tr("Vérification incomplète (non vérifié : {}) : la liste ci-dessous peut être incomplète.",
                                            {liste_texte(traduits(acces_non_verifies))}));
        if (!r.recherche_faite)
            rp.ajouter(TypeBloc::ALERTE, tr("Non vérifié : la recherche n'a pas été lancée."));
        else if (r.securite.a_surveiller.empty())
            rp.ajouter(TypeBloc::TEXTE, acces_non_verifies.empty()
                ? tr("Aucune appli tierce n'a d'accès à l'accessibilité, aux notifications ou à l'administration de l'appareil.")
                : tr("Aucune appli tierce avec un accès sensible parmi ce qui a pu être vérifié."));
        else
        {
            std::vector<std::vector<std::string>> lignes;
            for (const AppSensible& a : r.securite.a_surveiller)
            {
                std::string acces;
                if (a.accessibilite)  acces += std::string(tr("accessibilité")) + ", ";
                if (a.notifications)  acces += std::string(tr("notifications")) + ", ";
                if (a.administrateur) acces += std::string(tr("administrateur")) + ", ";
                if (acces.size() > 2) acces.resize(acces.size() - 2);
                lignes.push_back({a.paquet, acces, nom_installeur(installeur[a.paquet]), a.hors_magasin ? tr("À vérifier") : tr("Information")});
            }
            rp.tableau({tr("Appli"), tr("Accès"), tr("Installée par"), tr("Avis")}, lignes,
                       {Colonne::MONO, Colonne::TEXTE, Colonne::TEXTE, Colonne::BADGE});
        }

        rp.ajouter(TypeBloc::SOUS_SECTION, tr("Réglages de sécurité"));
        for (const std::string& a : r.securite.alertes)
            rp.ajouter(TypeBloc::ALERTE, tr(a));
        {
            std::vector<std::vector<std::string>> lignes;
            for (const traces::Reglage& g : r.reglages.suivis)
                lignes.push_back({g.espace + " " + g.nom, g.valeur, g.paquet});
            lignes.push_back({"ro.boot.verifiedbootstate", ou_inconnu(id.demarrage_verifie), tr("(propriété système)")});
            lignes.push_back({"SELinux", ou_inconnu(r.selinux), "(getenforce)"});
            rp.tableau({tr("Réglage"), tr("Valeur relevée"), tr("Dernière modification par")}, lignes,
                       {Colonne::MONO, Colonne::MONO, Colonne::MONO});
            rp.ajouter(TypeBloc::DISCRET, std::string(tr("« Dernière modification par » : appli qui a écrit la valeur actuelle (dumpsys settings). "))
                                          + (r.reglages.historique_present ? tr("Un historique horodaté est présent dans l'annexe dumpsys_settings.txt.")
                                                                           : tr("Android n'en garde pas l'historique horodaté sur ce téléphone.")));
        }
        if (!r.montages.systeme_en_ecriture.empty())
        {
            std::string p;
            for (const std::string& m : r.montages.systeme_en_ecriture)
                p += (p.empty() ? "" : ", ") + m;
            rp.ajouter(TypeBloc::ALERTE, tr("Partitions système montées en écriture : {} (système probablement modifié).", {p}));
        }

        rp.ajouter(TypeBloc::SOUS_SECTION, tr("Services d'accessibilité"));
        if (r.accessibilite.actifs.empty() && r.accessibilite.non_lu.empty())
            rp.ajouter(TypeBloc::TEXTE, r.accessibilite.lecture.format_reconnu ? tr("Aucun service d'accessibilité actif.")
                                                                               : tr("Sortie de dumpsys accessibility non reconnue (voir l'annexe)."));
        for (const std::string& a : r.accessibilite.actifs)
            rp.ajouter(TypeBloc::PUCE, tr("Actif : {}", {a}));
        if (!r.accessibilite.non_lu.empty())
            rp.ajouter(TypeBloc::ALERTE, tr("Services actifs non lus automatiquement : {}", {r.accessibilite.non_lu}));

        rp.ajouter(TypeBloc::SOUS_SECTION, tr("Ordinateurs autorisés en adb"));
        if (r.etat_adb.cles.empty())
            rp.ajouter(TypeBloc::TEXTE, r.etat_adb.lecture.format_reconnu ? tr("Aucune clé lue.") : tr("Sortie de dumpsys adb non reconnue (voir l'annexe)."));
        else
        {
            std::vector<std::vector<std::string>> lignes;
            for (const traces::CleAdb& k : r.etat_adb.cles)
                lignes.push_back({ou_inconnu(k.commentaire, tr("(sans nom)")),
                                  !r.cle_poste.empty() && k.cle == r.cle_poste ? tr("PC d'examen") : tr("Autre ordinateur"),
                                  empreinte::sha256(k.cle)});
            rp.tableau({tr("Nom dans la clé"), tr("Ordinateur"), tr("SHA-256 de la clé publique")}, lignes,
                       {Colonne::MONO, Colonne::BADGE, Colonne::MONO});
            if (r.etat_adb.dernieres_connexions)
                rp.ajouter(TypeBloc::DISCRET, tr("Android garde aussi la date de dernière connexion de chaque ordinateur, dans un format "
                                                 "binaire que le programme ne décode pas (annexe dumpsys_adb.txt)."));
        }

        rp.ajouter(TypeBloc::SOUS_SECTION, tr("Applis tierces installées"));
        {
            std::map<std::string, const traces::InfosPaquet*> infos;
            for (const traces::InfosPaquet& p : r.paquets.paquets)
                infos[p.nom] = &p;
            std::map<std::string, std::string> sha_de;
            std::map<std::string, std::string> chemin_de;
            for (const traces::PaquetListe& p : r.liste_paquets.paquets)
                chemin_de[p.nom] = p.chemin;
            for (const auto& [sha, chemin] : r.sha256_apk)
                sha_de[chemin] = sha;
            std::vector<std::vector<std::string>> lignes;
            for (const std::string& t : r.tiers)
            {
                const traces::InfosPaquet* i = infos.count(t) ? infos[t] : nullptr;
                lignes.push_back({t, i ? date_lisible(i->premiere_installation) : "", nom_installeur(installeur[t]),
                                  ou_inconnu(sha_de[chemin_de[t]], "")});
            }
            if (lignes.empty())
                rp.ajouter(TypeBloc::TEXTE, tr("Aucune."));
            else
                rp.tableau({tr("Appli"), tr("Première installation"), tr("Installée par"), tr("SHA-256 de l'APK (base.apk)")}, lignes,
                           {Colonne::MONO, Colonne::TEXTE, Colonne::TEXTE, Colonne::MONO});
            rp.ajouter(TypeBloc::DISCRET, tr("Dates en heure locale du téléphone. Empreintes calculées sur le téléphone (sha256sum)."));
        }

        // ---------- Chronologie ----------
        rp.ajouter(TypeBloc::SECTION, tr("Chronologie"));
        {
            chronologie::Entrees e;
            e.paquets = &r.paquets;
            e.batterie = &r.batterie;
            e.appops = &r.appops;
            e.tiers = r.tiers;
            e.installes = r.installes;
            for (const Detection& d : r.securite.detections) e.suspects.insert(d.paquet);
            for (const AppSensible& a : r.securite.a_surveiller) e.suspects.insert(a.paquet);
            for (const auto& [d, ch] : desinstalles) e.suspects.insert(d.paquet);
            // Début et fin de l'examen sont pris sur l'horloge du PC : recalés sur celle du téléphone
            // (écart mesuré), sinon un accès fait pendant l'examen pourrait apparaître après sa fin.
            // Écart inconnu : pas de ligne (les heures du PC restent dans « Méthode et outils »).
            if (r.decalage_lu && r.horloge.mesure)
            {
                e.debut_examen = collecte::heure_locale(r.debut_utc, r.decalage_min, r.horloge.ecart_s);
                e.fin_examen   = collecte::heure_locale(r.fin_utc, r.decalage_min, r.horloge.ecart_s);
            }
            const std::vector<chronologie::Evenement> ev = chronologie::construire(e);
            std::vector<std::vector<std::string>> lignes;
            for (const chronologie::Evenement& x : ev)
                lignes.push_back({x.date_fin.empty() ? date_lisible(x.date)
                                                     : tr("{} au {}", {date_lisible(x.date), date_lisible(x.date_fin)}),
                                  x.description, x.source,
                                  x.importance == chronologie::Importance::NOTABLE ? tr("Notable")
                                  : x.importance == chronologie::Importance::A_VERIFIER ? tr("À vérifier") : ""});
            rp.ajouter(TypeBloc::DISCRET, tr("Dates en heure locale du téléphone ({}), telles qu'Android les écrit, sans conversion. "
                                             "L'heure d'été a pu changer pendant la période.", {ou_inconnu(id.fuseau, tr("fuseau inconnu"))}) +
                                          (e.debut_examen.empty() ? tr(" Début et fin de l'examen absents : l'écart entre l'horloge du PC et celle du téléphone n'a pas pu être mesuré.")
                                                                  : tr(" Début et fin de l'examen, pris sur le PC, sont recalés sur l'horloge du téléphone (écart mesuré).")));
            if (lignes.empty())
                rp.ajouter(TypeBloc::TEXTE, tr("Aucun événement daté n'a pu être lu."));
            else
                rp.tableau({tr("Date"), tr("Événement"), tr("Source"), tr("Avis")}, lignes,
                           {Colonne::TEXTE, Colonne::TEXTE, Colonne::TEXTE, Colonne::BADGE});
        }

        // ---------- Interprétation ----------
        rp.ajouter(TypeBloc::SECTION, tr("Interprétation"));
        rp.ajouter(TypeBloc::DISCRET, tr("Cette partie donne l'avis de l'examinateur sur les faits ci-dessus. Elle est distincte des constatations."));
        for (const Detection& d : r.securite.detections)
        {
            const std::vector<std::string> c = correspondances(d, r);
            const std::string niveau = confiance(c);
            rp.ajouter(TypeBloc::TEXTE, tr("L'appli {} correspond au logiciel espion « {} » par {}. Niveau de confiance : {}",
                                           {d.paquet, d.menace, liste_texte(traduits(c)), tr(niveau)}) +
                                        (niveau == "élevé"
                                             ? tr(" (une empreinte ou un certificat ne peut pas correspondre par hasard).")
                                             : tr(" (un nom de paquet peut être repris par une autre appli ; à confirmer par l'empreinte de l'APK).")));
        }
        for (const Trace& t : r.securite.traces)
            rp.ajouter(TypeBloc::TEXTE, tr("La trace « {} » ({}) est associée à « {} ». Niveau de confiance : moyen "
                                           "(un nom de processus ou de fichier peut être partagé).", {t.element, t.preuve, t.menace}));
        for (const auto& [d, ch] : desinstalles)
            rp.ajouter(TypeBloc::TEXTE, ch.fin.empty()
                ? tr("Le paquet {}, connu comme « {} », a été retiré du téléphone entre le {} et l'examen. Niveau de confiance : moyen "
                     "(nom de paquet seul ; la date n'est connue qu'à la journée près).", {d.paquet, d.menace, date_lisible(ch.debut)})
                : tr("Le paquet {}, connu comme « {} », a été retiré du téléphone entre le {} et le {}. Niveau de confiance : moyen "
                     "(nom de paquet seul ; la date n'est connue qu'à la journée près).",
                     {d.paquet, d.menace, date_lisible(ch.debut), date_lisible(ch.fin)}));
        for (const AppSensible& a : r.securite.a_surveiller)
            if (a.hors_magasin)
                rp.ajouter(TypeBloc::TEXTE, tr("L'appli {} a des accès sensibles et n'a pas été installée par un magasin d'applis. "
                                               "Ce n'est pas une preuve d'espionnage ; la/le titulaire peut dire si elle/il l'a installée. "
                                               "Niveau de confiance : faible.", {a.paquet}));
        if (!n.detections && !n.traces && !n.desinstalles && !non_concluante.empty())
            rp.ajouter(TypeBloc::TEXTE, tr("Aucune conclusion n'est possible sur la présence d'un logiciel espion connu : {}. "
                                           "Il faut refaire l'examen pour pouvoir conclure.", {non_concluante}));
        else if (!n.detections && !n.traces && !n.desinstalles)
            rp.ajouter(TypeBloc::TEXTE, tr("Aucun élément ne permet de conclure à la présence d'un logiciel espion connu. Un logiciel inconnu "
                                           "des bases, ou déjà supprimé avant la période couverte par les historiques, ne serait pas détecté."));

        // ---------- Limites ----------
        rp.ajouter(TypeBloc::SECTION, tr("Limites"));
        rp.ajouter(TypeBloc::PUCE, tr("Pas d'accès root : les données privées des applis et une partie du système restent hors de portée."));
        rp.ajouter(TypeBloc::PUCE, tr("Seuls les logiciels espions déjà connus des bases sont reconnus ; une absence de détection ne prouve pas que le téléphone est sain."));
        rp.ajouter(TypeBloc::PUCE, tr("Les historiques d'Android (batterie, accès sensibles) ne couvrent que quelques jours à quelques semaines."));
        rp.ajouter(TypeBloc::PUCE, tr("Les formats de sortie d'Android changent selon la version et le fabricant : les lignes non comprises "
                                      "sont signalées et laissées dans les annexes, jamais devinées."));
        rp.ajouter(TypeBloc::PUCE, tr("Résultat valable au moment de l'examen uniquement."));
        size_t ignorees = r.batterie.lecture.lignes_ignorees + r.reglages.lecture.lignes_ignorees + r.appops.lecture.lignes_ignorees +
                          r.paquets.lecture.lignes_ignorees + r.utilisateurs.lecture.lignes_ignorees + r.montages.lecture.lignes_ignorees +
                          r.liste_paquets.lecture.lignes_ignorees + r.etat_adb.lecture.lignes_ignorees;
        if (ignorees)
            rp.ajouter(TypeBloc::PUCE, nombre_de(ignorees,
                                                 a_traduire("{} ligne de sortie n'a pas pu être lue automatiquement (elles restent dans les annexes)."),
                                                 a_traduire("{} lignes de sortie n'ont pas pu être lues automatiquement (elles restent dans les annexes).")));
        for (const auto& [nom, lu] : std::vector<std::pair<std::string, bool>>{
                 {"dumpsys batterystats", r.batterie.lecture.format_reconnu}, {"dumpsys settings", r.reglages.lecture.format_reconnu},
                 {"dumpsys appops", r.appops.lecture.format_reconnu}, {"dumpsys package", r.paquets.lecture.format_reconnu},
                 {"dumpsys adb", r.etat_adb.lecture.format_reconnu}})
            if (!lu)
                rp.ajouter(TypeBloc::PUCE, tr("Sortie de {} non reconnue : elle n'a pas été analysée (voir l'annexe).", {nom}));
        if (!complete)
        {
            for (const acquisition::EntreeJournal& e : r.journal.entrees())
                if (!e.complete())
                    rp.ajouter(TypeBloc::PUCE, tr("Commande n° {} incomplète ({}) : {}",
                                                  {std::to_string(e.numero),
                                                   e.refusee ? tr("refusée") : e.delai_depasse ? tr("délai dépassé")
                                                   : e.coupure_adb ? tr("coupure d'adb") : tr("marqueur de fin absent"),
                                                   e.ligne}));
        }

        // ---------- Actions ayant modifié l'appareil ----------
        rp.ajouter(TypeBloc::SECTION, tr("Actions ayant modifié l'appareil"));
        rp.ajouter(TypeBloc::PUCE, s.debogage_active_pour_examen
                                       ? tr("Le débogage Android (options pour les développeurs) a été activé par la/le titulaire pour l'examen.")
                                       : tr("Le débogage Android était déjà activé avant l'examen (déclaration de l'examinateur)."));
        // N'affirmer que ce qui a été lu : clé du PC retrouvée, absente, ou impossible à vérifier
        const bool cle_trouvee = !r.cle_poste.empty() &&
                                 std::any_of(r.etat_adb.cles.begin(), r.etat_adb.cles.end(),
                                             [&](const traces::CleAdb& k) { return k.cle == r.cle_poste; });
        rp.ajouter(TypeBloc::PUCE,
                   cle_trouvee ? tr("Le PC d'examen a été autorisé en adb : sa clé publique est enregistrée sur le téléphone "
                                    "(voir « Ordinateurs autorisés en adb »).")
                   : !r.cle_poste.empty() && r.etat_adb.lecture.format_reconnu
                       ? tr("Le PC d'examen a été autorisé en adb pour la connexion ; sa clé publique ne figure pas parmi "
                            "les clés enregistrées sur le téléphone (autorisation non mémorisée).")
                       : tr("Le PC d'examen a été autorisé en adb ; l'enregistrement de sa clé publique sur le téléphone "
                            "n'a pas pu être vérifié."));
        rp.ajouter(TypeBloc::PUCE, tr("Les commandes de lecture sont enregistrées par Android dans ses propres historiques (accès de com.android.shell)."));
        if (r.options.bugreport)
            rp.ajouter(TypeBloc::PUCE, tr("Le rapport de bogue a fait travailler le téléphone plusieurs minutes et peut laisser une trace dans ses journaux."));
        if (c.actions_session.empty())
            rp.ajouter(TypeBloc::PUCE, tr("Aucune appli n'a été désactivée, désinstallée ou installée pendant la session."));
        else
            for (const std::string& a : c.actions_session)
                rp.ajouter(TypeBloc::PUCE, tr("Pendant la session, avant ce rapport : {}", {a}));

        // ---------- Intégrité ----------
        rp.ajouter(TypeBloc::SECTION, tr("Intégrité"));
        rp.ajouter(TypeBloc::TEXTE, tr("Chaque fichier du dossier de preuve a son empreinte SHA-256 dans hashes.csv (format d'androidqf), "
                                       "y compris ce rapport (HTML et PDF). Toute modification d'un fichier change son empreinte. "
                                       "Le dossier peut être analysé par un expert avec « mvt-android check-androidqf »."));
        rp.cle_valeur(tr("Horodatage de hashes.csv"), ou_inconnu(c.horodatage, tr("aucun")));
        if (!c.annexes.empty())
        {
            std::vector<std::vector<std::string>> lignes;
            for (size_t k = 0; k < c.annexes.size(); ++k)
            {
                const dossier_preuve::Fichier& f = c.annexes[k];
                lignes.push_back({"B" + std::to_string(k + 1), f.nom, f.description, f.sha256});
            }
            rp.ajouter(TypeBloc::SOUS_SECTION, tr("Annexes"));
            rp.tableau({tr("Pièce"), tr("Fichier"), tr("Contenu"), "SHA-256"}, lignes,
                       {Colonne::TEXTE, Colonne::MONO, Colonne::TEXTE, Colonne::MONO});
        }

        // ---------- Valeur et correction ----------
        rp.ajouter(TypeBloc::SECTION, tr("Valeur du document et correction"));
        rp.ajouter(TypeBloc::TEXTE, tr("En matière pénale, la preuve est libre ({}) : une preuve apportée par un particulier est recevable, "
                                       "et le juge en apprécie la valeur. Ce rapport n'est pas une expertise judiciaire ; "
                                       "il décrit un examen technique et ses limites.", {tr(REFERENCE_LIBERTE_PREUVE)}));
        rp.ajouter(TypeBloc::TEXTE, tr("Correction : ce document n'est jamais modifié. Une erreur donne lieu à une nouvelle version, "
                                       "avec la même référence, qui indique la version qu'elle remplace."));

        // ---------- Qui contacter ----------
        rp.ajouter(TypeBloc::SECTION, tr("Qui contacter"));
        rp.ajouter(TypeBloc::TEXTE, tr("Depuis un appareil sûr (pas le téléphone examiné) :"));
        rp.ajouter(TypeBloc::PUCE, tr("Echap (France) : echap.eu.org"));
        rp.ajouter(TypeBloc::PUCE, tr("Coalition Against Stalkerware : stopstalkerware.org"));
        rp.ajouter(TypeBloc::PUCE, tr("Violences conjugales : 3919 (gratuit, anonyme) ; danger immédiat : 17, ou 114 par SMS"));

        // ---------- Signatures ----------
        rp.ajouter(TypeBloc::SECTION, tr("Signatures"));
        rp.signatures(tr("Examinateur : {}\nFait à {}, le {}", {s.examinateur, ou_inconnu(s.lieu, "..............."),
                                                                date_lisible(c.date_redaction_utc).substr(0, 10)}),
                      tr("Titulaire du téléphone (facultatif)\nLu et reçu le ..............."));
        return rp;
    }
}
