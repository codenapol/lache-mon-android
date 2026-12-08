// Lache mon Android ! - Tests du contenu du rapport complet (rapport_complet.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test

#include "../src/rapport_complet.h"
#include "outils_test.h"

namespace
{
    rapport_complet::Saisie saisie_valide()
    {
        rapport_complet::Saisie s;
        s.telephone_du_demandeur = true;
        s.consentement = true;
        s.examinateur = "Camille Martin";
        s.reference = "LMA-2026-0042";
        return s;
    }

    void tests_saisie()
    {
        std::string erreur;
        verifier(rapport_complet::saisie_valide(saisie_valide(), erreur), "saisie complète");
        rapport_complet::Saisie s = saisie_valide();
        s.telephone_du_demandeur = false;
        verifier(!rapport_complet::saisie_valide(s, erreur) && contient(erreur, "personne qui le demande"),
                 "téléphone d'un tiers refusé");
        s = saisie_valide();
        s.consentement = false;
        verifier(!rapport_complet::saisie_valide(s, erreur) && contient(erreur, "la/du titulaire"), "consentement obligatoire");
        s = saisie_valide();
        s.examinateur = "  ";
        verifier(!rapport_complet::saisie_valide(s, erreur), "examinateur obligatoire");
        s = saisie_valide();
        s.reference = "a;b";
        verifier(!rapport_complet::saisie_valide(s, erreur), "référence invalide");
        s = saisie_valide();
        s.imei_manuel = "35 0000";
        verifier(!rapport_complet::saisie_valide(s, erreur), "IMEI saisi invalide");
        s.imei_manuel = "490154203237518";
        verifier(rapport_complet::saisie_valide(s, erreur), "IMEI saisi valide");

        egal(rapport_complet::date_lisible("2026-11-28T11:20:55.123Z"), "28/11/2026 11:20:55 UTC", "date UTC");
        egal(rapport_complet::date_lisible("2026-11-27 09:27:21"), "27/11/2026 09:27:21", "date locale du téléphone");
        egal(rapport_complet::date_lisible(""), "", "date vide");
    }

    void tests_contenu()
    {
        collecte::Resultat r;
        r.journal = acquisition::Journal("192.168.1.45:34411", [](const std::string&)
        {
            ResultatCommande c;
            c.sortie = "device\n";
            c.marqueur_recu = true;
            c.code_retour = 0;
            return c;
        });
        r.journal.executer("get-state");
        r.present_a_la_fin = true;
        r.debut_utc = "2026-11-28T11:20:55.123Z";
        r.fin_utc = "2026-11-28T11:21:06.000Z";
        r.identite.fabricant = "Ulefone";
        r.identite.modele = "Armor 22";
        r.identite.numero_serie = "SERIE0000000001";
        r.recherche_faite = true;
        r.securite.indicateurs_verifies = 1234;
        r.securite.detections.push_back({"com.exemple.espion", "EspionExemple", "Collection", "certificat de signature de l'APK", "ab12"});
        r.securite.a_surveiller.push_back({"com.autre", true, false, false, true});

        rapport_complet::Contexte c;
        c.collecte = &r;
        c.saisie = saisie_valide();
        c.saisie.possession = {{"28/11/2026 08:55", "Titulaire", "Examinateur", "Examen"}};
        c.version_programme = "0.1.6";
        c.date_redaction_utc = "2026-11-28T11:21:10.000Z";
        c.actions_session = {"2026-11-28T10:00:00 UTC, com.x désinstallé : shell pm uninstall --user 0 com.x"};
        const Rapport rp = rapport_complet::construire(c);

        verifier(rp.style == StyleRapport::JUDICIAIRE, "style judiciaire");
        egal(rp.date_creation, "20261128112110", "date de création du PDF");
        std::vector<std::string> sections;
        std::string tout;
        for (const BlocRapport& b : rp.blocs)
        {
            if (b.type == TypeBloc::SECTION)
                sections.push_back(b.texte);
            tout += b.texte + "\n" + b.valeur + "\n";
            for (const auto& l : b.lignes)
                for (const auto& cel : l)
                    tout += cel + "\n";
        }
        const std::vector<std::string> attendues = {
            "En bref", "Synthèse des constatations", "Examinateur, demande et cadre", "Appareil examiné",
            "Chaîne de possession", "Méthode et outils", "Constatations", "Chronologie", "Interprétation",
            "Limites", "Actions ayant modifié l'appareil", "Intégrité", "Valeur du document et correction",
            "Qui contacter", "Signatures"};
        verifier(sections == attendues, "sections dans l'ordre attendu");
        verifier(!contient(tout, "192.168"), "aucune adresse IP du téléphone");
        verifier(contient(tout, "la/du titulaire") || contient(tout, "la/le titulaire"), "écriture inclusive");
        verifier(!contient(tout, " la titulaire"), "jamais « la titulaire » seul");
        verifier(contient(tout, "Niveau de confiance : élevé"), "certificat : confiance élevée");
        verifier(contient(tout, "SERIE0000000001"), "numéro de série");
        verifier(contient(tout, "shell pm uninstall --user 0 com.x"), "désinstallation de la session déclarée");
        verifier(contient(tout, rapport_complet::REFERENCE_LIBERTE_PREUVE), "base légale citée");
        verifier(contient(tout, "consentement écrit"), "consentement rappelé");
        verifier(contient(tout, "Aucune. Les données qui exposent la vie privée"), "pas de collecte sensible par défaut");
    }

    // Rapport construit sur une collecte sans aucune détection ; `preparer` règle le scénario
    struct Rendu
    {
        std::string tout;  // tout le texte du rapport
        size_t      ok = 0; // encadrés « OK » (verts)
    };
    template <typename F>
    Rendu rendu_sans_detection(F preparer)
    {
        collecte::Resultat r;
        r.journal = acquisition::Journal("192.168.1.45:34411", [](const std::string&)
        {
            ResultatCommande c;
            c.sortie = "device\n";
            c.marqueur_recu = true;
            c.code_retour = 0;
            return c;
        });
        r.journal.executer("get-state");
        r.present_a_la_fin = true;
        r.recherche_faite = true;
        r.securite.indicateurs_verifies = 1234;
        r.securite.fichiers_indicateurs.push_back({"base.stix2", "Collection", std::string(64, 'a'), 1234});
        preparer(r);

        rapport_complet::Contexte c;
        c.collecte = &r;
        c.saisie = saisie_valide();
        c.version_programme = "0.1.6";
        c.date_redaction_utc = "2026-11-28T11:21:10.000Z";
        const Rapport rp = rapport_complet::construire(c);
        Rendu rendu;
        for (const BlocRapport& b : rp.blocs)
        {
            rendu.tout += b.texte + "\n" + b.valeur + "\n";
            for (const auto& l : b.lignes)
                for (const auto& cel : l)
                    rendu.tout += cel + "\n";
            if (b.type == TypeBloc::OK && contient(b.texte, "logiciel espion"))
                ++rendu.ok;
        }
        return rendu;
    }

    // Jamais de « aucun logiciel espion » ni d'encadré vert quand la recherche n'a pas abouti
    void tests_recherche_non_concluante()
    {
        const Rendu normal = rendu_sans_detection([](collecte::Resultat&) {});
        verifier(contient(normal.tout, "Aucun logiciel espion connu n'a été trouvé"), "recherche complète : conclusion négative");
        egal(normal.ok, (size_t)1, "recherche complète : encadré OK");
        verifier(!contient(normal.tout, "non concluante"), "recherche complète : pas d'alerte");

        const Rendu interrompue = rendu_sans_detection([](collecte::Resultat& r)
        {
            r.interrompue = true;
            r.recherche_faite = false;
            r.securite = RapportSecurite(); // analyse jamais lancée
        });
        verifier(!contient(interrompue.tout, "Aucun logiciel espion connu n'a été trouvé"), "interrompue : pas de conclusion négative");
        verifier(!contient(interrompue.tout, "Aucune correspondance avec les indicateurs"), "interrompue : pas d'« aucune correspondance »");
        verifier(!contient(interrompue.tout, "Aucun élément ne permet de conclure"), "interrompue : pas d'interprétation rassurante");
        egal(interrompue.ok, (size_t)0, "interrompue : aucun encadré OK");
        verifier(contient(interrompue.tout, "la collecte a été interrompue avant la recherche"), "interrompue : raison donnée");
        verifier(!contient(interrompue.tout, "Aucune base d'indicateurs n'était chargée"), "interrompue : la base n'est pas mise en cause");
        verifier(contient(interrompue.tout, "ne permet donc pas de conclure"), "interrompue : en bref explicite");

        const Rendu sans_base = rendu_sans_detection([](collecte::Resultat& r)
        {
            r.securite.indicateurs_verifies = 0;
            r.securite.fichiers_indicateurs.clear();
        });
        verifier(!contient(sans_base.tout, "Aucun logiciel espion connu n'a été trouvé"), "base vide : pas de conclusion négative");
        egal(sans_base.ok, (size_t)0, "base vide : aucun encadré OK");
        verifier(contient(sans_base.tout, "aucune base d'indicateurs n'était chargée"), "base vide : raison donnée");

        const Rendu partielle = rendu_sans_detection([](collecte::Resultat& r)
        {
            r.securite.non_verifies = {securite::controle::EMPREINTES, securite::controle::ACCESSIBILITE};
        });
        verifier(!contient(partielle.tout, "Aucun logiciel espion connu n'a été trouvé"), "vérifications manquantes : pas de conclusion négative");
        egal(partielle.ok, (size_t)0, "vérifications manquantes : aucun encadré OK");
        verifier(contient(partielle.tout, securite::controle::EMPREINTES), "vérifications manquantes : listées");
        verifier(contient(partielle.tout, "Aucune appli tierce avec un accès sensible parmi ce qui a pu être vérifié"),
                 "accès sensibles : prudence si l'accessibilité n'a pas été lue");

        const Rendu absent = rendu_sans_detection([](collecte::Resultat& r) { r.present_a_la_fin = false; });
        verifier(!contient(absent.tout, "0 commande"), "téléphone absent à la fin : pas de « 0 commande »");
        verifier(contient(absent.tout, "le téléphone ne répondait plus à la fin"), "téléphone absent à la fin : raison");
    }

    // La clé adb du PC n'est dite « enregistrée sur le téléphone » que si elle y a été lue
    void tests_cle_du_pc()
    {
        const std::string enregistree = "sa clé publique est enregistrée sur le téléphone";
        const Rendu trouvee = rendu_sans_detection([](collecte::Resultat& r)
        {
            r.cle_poste = "QUFBQQ==";
            r.etat_adb.lecture.format_reconnu = true;
            r.etat_adb.cles = {{"autre@pc", "QkJCQg=="}, {"examen@pc", "QUFBQQ=="}};
        });
        verifier(contient(trouvee.tout, enregistree), "clé du PC lue sur le téléphone : enregistrée");

        const Rendu absente = rendu_sans_detection([](collecte::Resultat& r)
        {
            r.cle_poste = "QUFBQQ==";
            r.etat_adb.lecture.format_reconnu = true;
            r.etat_adb.cles = {{"autre@pc", "QkJCQg=="}};
        });
        verifier(!contient(absente.tout, enregistree) && contient(absente.tout, "autorisation non mémorisée"),
                 "clé du PC absente des clés lues : non mémorisée");

        const Rendu illisible = rendu_sans_detection([](collecte::Resultat&) {});
        verifier(!contient(illisible.tout, enregistree) && contient(illisible.tout, "n'a pas pu être vérifié"),
                 "clés non lues : enregistrement non vérifié");
    }
}

namespace
{
    // Début et fin de l'examen sur l'horloge du téléphone (et non du PC) dans la chronologie
    void tests_chronologie_horloge()
    {
        // Téléphone en UTC+1 qui avance de 10 min. Collecte de 11:20:55 à 11:21:06 (UTC, heure du PC),
        // soit 12:30:55 à 12:31:06 à l'horloge du téléphone. La caméra est utilisée à 12:31:00 (téléphone).
        auto preparer = [](bool mesure)
        {
            return [mesure](collecte::Resultat& r)
            {
                r.debut_utc = "2026-11-28T11:20:55.123Z";
                r.fin_utc = "2026-11-28T11:21:06.000Z";
                r.decalage_lu = true;
                r.decalage_min = 60;
                r.horloge.mesure = mesure;
                r.horloge.ecart_s = 600;
                r.tiers = {"com.tierce"};
                r.installes = {"com.tierce"};
                traces::AccesAppOp a;
                a.paquet = "com.tierce";
                a.op = "CAMERA";
                a.dernier_acces = "2026-11-28 12:31:00";
                r.appops.acces.push_back(a);
            };
        };
        const std::string camera = "Dernier accès de com.tierce à la caméra";
        const std::string fin = "Fin de la collecte";

        const Rendu mesure = rendu_sans_detection(preparer(true));
        const size_t p_camera = mesure.tout.find(camera), p_fin = mesure.tout.find(fin);
        verifier(p_camera != std::string::npos && p_fin != std::string::npos && p_camera < p_fin,
                 "écart mesuré : accès pendant l'examen avant la fin de la collecte");
        verifier(contient(mesure.tout, "28/11/2026 12:31:06"),
                 "fin de la collecte à l'heure du téléphone (12:31:06)");

        const Rendu inconnu = rendu_sans_detection(preparer(false));
        verifier(contient(inconnu.tout, camera) && !contient(inconnu.tout, fin) &&
                 !contient(inconnu.tout, "Début de l'examen ("), "écart inconnu : pas de début ni de fin d'examen");
    }
}

int main()
{
    tests_chronologie_horloge();
    tests_saisie();
    tests_contenu();
    tests_recherche_non_concluante();
    tests_cle_du_pc();
    return bilan();
}
