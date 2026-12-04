// Lache mon Android ! - Tests du journal d'acquisition et des empreintes (acquisition.cpp, empreinte.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test
// Test manuel sur un vrai téléphone (lecture seule) : LACHE_TEST_CIBLE=<IP:port ou série> ./tests/test_acquisition

#include "../src/acquisition.h"
#include "../src/empreinte.h"
#include "../src/outils.h"

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace
{
    int tests = 0, echecs = 0;

    void verifier(bool condition, const std::string& description)
    {
        ++tests;
        if (!condition)
        {
            ++echecs;
            std::cerr << "ÉCHEC : " << description << std::endl;
        }
    }

    template <typename T>
    void egal(const T& obtenu, const T& attendu, const std::string& description)
    {
        ++tests;
        if (!(obtenu == attendu))
        {
            ++echecs;
            std::cerr << "ÉCHEC : " << description << "\n  obtenu  : " << obtenu
                      << "\n  attendu : " << attendu << std::endl;
        }
    }

    void egal(size_t obtenu, size_t attendu, const std::string& description)
    {
        egal<size_t>(obtenu, attendu, description);
    }

    void egal(const std::string& obtenu, const char* attendu, const std::string& description)
    {
        egal<std::string>(obtenu, attendu, description);
    }

    void tests_empreintes()
    {
        egal(empreinte::sha256(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256 vide");
        egal(empreinte::sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 abc");
        egal(empreinte::sha256(std::string("a\0b", 3)),
             "59b271ae1bbcb1d31d41929817f4b16fb439eb4f31520b5ad1d5ce98920a7138", "SHA-256 avec octet nul");
        egal(empreinte::sha1("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d", "SHA-1 abc");
    }

    void tests_heure_utc()
    {
        using namespace std::chrono;
        const system_clock::time_point base{seconds(1795000000)};
        egal(acquisition::heure_utc(base + milliseconds(123)), "2026-11-18T11:06:40.123Z", "millisecondes");
        egal(acquisition::heure_utc(base), "2026-11-18T11:06:40.000Z", "millisecondes à zéro");
        egal(acquisition::heure_utc(base + milliseconds(999)), "2026-11-18T11:06:40.999Z", "millisecondes à 999");
        egal(acquisition::heure_utc(system_clock::time_point{milliseconds(-1)}),
             "1969-12-31T23:59:59.999Z", "avant 1970");
    }

    void tests_cible_valide()
    {
        verifier(acquisition::cible_valide("192.168.1.20:5555"), "IP:port");
        verifier(acquisition::cible_valide("adb-XYZ123-abc._adb-tls-connect._tcp"), "annonce mDNS");
        verifier(acquisition::cible_valide("HT7A1234"), "numéro de série");
        verifier(!acquisition::cible_valide(""), "vide refusé");
        verifier(!acquisition::cible_valide("-s"), "option refusée");
        verifier(!acquisition::cible_valide("a b"), "espace refusé");
        verifier(!acquisition::cible_valide("a;rm"), "point-virgule refusé");
        verifier(!acquisition::cible_valide("a'b"), "quote refusée");
        verifier(!acquisition::cible_valide(std::string(129, 'a')), "trop long refusé");
        verifier(acquisition::cible_valide(std::string(128, 'a')), "128 caractères accepté");
    }

    void tests_lecture_seule()
    {
        using acquisition::lecture_seule;
        for (const char* ok : {"get-state", "get-serialno", "shell getprop", "shell getprop ro.build.version.release",
                               "shell date", "shell cat /proc/mounts", "shell settings get secure enabled_accessibility_services",
                               "shell settings list global", "shell pm list packages", "shell pm list packages -3 -f",
                               "shell pm list users", "shell pm list packages -3 -i", "version", "shell date +%s", "shell date +%z",
                               "shell dumpsys batterystats --daily", "shell dumpsys package", "shell dumpsys appops",
                               "shell mount", "shell ps -A",
                               "shell sha256sum /data/app/~~ab==/com.x-cd==/base.apk /data/app/~~ef==/com.y-gh==/base.apk",
                               "shell service call iphonesubinfo 1 s16 com.android.shell"})
            verifier(lecture_seule(ok), std::string("accepté : ") + ok);

        for (const char* non : {"", "shell", "shell ", "install x.apk", "reboot", "shell reboot",
                                "shell pm uninstall com.x", "shell pm disable-user com.x", "shell pm list packages com.x",
                                "shell settings put global adb_enabled 0", "shell settings get secure",
                                "shell settings get perso x", "shell settings list global x",
                                "shell getprop; reboot", "shell getprop ;reboot", "shell getprop && reboot",
                                "shell getprop | sh", "shell getprop `reboot`", "shell getprop $(reboot)",
                                "shell getprop > /sdcard/x", "shell getprop\nreboot", "shell getprop 'x'",
                                "shell getprop a b", "shell getprop -x", "shell getpropx", "shell  getprop",
                                "shell getprop ", "shell date -s 20260101", "shell cat /sdcard/x",
                                "shell cat /proc/mounts /sdcard/x", "shell dumpsys battery set level 5",
                                "shell dumpsys", "exec-out cat /proc/mounts", "shell dumpsys package com.x", "shell dumpsys batterystats --reset",
                                "shell dumpsys deviceidle force-idle", "shell date +%s -s 1", "shell mount -o remount,rw /",
                                "shell sha256sum /sdcard/x.apk", "shell sha256sum /data/app/../x.apk", "shell sha256sum /data/app/x.txt",
                                "shell sha256sum", "shell service call iphonesubinfo 2", "shell logcat -c", "shell logcat",
                                "exec-out bugreportz -s", "shell pm list packages --user 0", "-s autre shell getprop"})
            verifier(!lecture_seule(non), std::string("refusé : ") + non);
    }

    // Faux exécuteur : garde les lignes reçues et renvoie un résultat préparé
    struct Faux
    {
        std::vector<std::string> lignes;
        ResultatCommande reponse;
        acquisition::Executeur executeur()
        {
            return [this](const std::string& ligne) { lignes.push_back(ligne); return reponse; };
        }
    };

    void tests_journal()
    {
        Faux faux;
        faux.reponse.sortie = std::string("14\n\0x", 5);
        faux.reponse.marqueur_recu = true;
        faux.reponse.code_retour = 0;

        acquisition::Journal j("192.168.1.20:5555", faux.executeur());
        verifier(j.valide(), "journal valide");

        const acquisition::EntreeJournal& e1 = j.executer("shell getprop ro.build.version.release");
        egal(faux.lignes.size(), (size_t)1, "commande lancée");
        egal(faux.lignes[0], "timeout 300 adb -s 192.168.1.20:5555 shell getprop ro.build.version.release < /dev/null",
             "ligne réelle exacte, délai maximal, stdin fermé");
        egal(e1.ligne, "adb -s [appareil] shell getprop ro.build.version.release", "cible masquée");
        egal(e1.numero, (size_t)1, "numéro 1");
        egal(e1.sortie.size(), (size_t)5, "octet nul conservé");
        egal(e1.sha256, empreinte::sha256(std::string("14\n\0x", 5)).c_str(), "empreinte de la sortie");
        egal(e1.code_retour, 0, "code de retour");
        verifier(e1.complete(), "complète");
        egal(e1.debut_utc.size(), (size_t)24, "format de l'heure de début");
        verifier(e1.debut_utc <= e1.fin_utc, "début <= fin");

        const acquisition::EntreeJournal& e2 = j.executer("shell pm uninstall com.x");
        verifier(e2.refusee && !e2.complete(), "commande d'écriture refusée");
        egal(faux.lignes.size(), (size_t)1, "commande refusée jamais lancée");
        verifier(e2.sha256.empty() && e2.debut_utc.empty() && e2.fin_utc.empty(),
                 "commande refusée : ni empreinte ni heures");

        // Code ≠ 0 sans coupure : constatation, collecte complète
        faux.reponse.code_retour = 1;
        verifier(j.executer("shell settings get global x").complete(), "code 1 sans coupure : complète");

        faux.reponse.coupure_adb = true;
        const acquisition::EntreeJournal& e4 = j.executer("shell getprop");
        verifier(e4.coupure_adb && !e4.complete(), "coupure recopiée");
        egal(e4.numero, (size_t)4, "numéro 4");

        faux.reponse.coupure_adb = false;
        faux.reponse.marqueur_recu = false;
        verifier(!j.executer("shell date").complete(), "marqueur absent : incomplète");

        egal(j.entrees().size(), (size_t)5, "cinq entrées");
        egal(j.incompletes(), (size_t)3, "trois incomplètes (refus, coupure, marqueur)");

        Faux autre;
        acquisition::Journal invalide("1.2.3.4;reboot", autre.executeur());
        verifier(!invalide.valide(), "cible invalide");
        verifier(invalide.executer("shell getprop").refusee, "cible invalide : refus");
        verifier(autre.lignes.empty(), "cible invalide : rien lancé");
    }

    void tests_journal_suite()
    {
        Faux texte, binaire;
        texte.reponse.marqueur_recu = true;
        texte.reponse.code_retour = acquisition::CODE_DELAI_DEPASSE;
        binaire.reponse.marqueur_recu = true;
        binaire.reponse.code_retour = 0;
        binaire.reponse.sortie = std::string("PK\x03\x04\0", 5);
        acquisition::Journal j("SERIE01", texte.executeur(), binaire.executeur());

        verifier(!j.executer("shell dumpsys package").complete() && j.entrees().back().delai_depasse,
                 "code 124 : délai dépassé, incomplète");
        verifier(j.executer("shell getprop", false, 0).refusee, "délai nul refusé");
        verifier(j.executer("shell getprop", false, 4000).refusee, "délai trop long refusé");
        egal(texte.lignes.size(), (size_t)1, "délais invalides : rien lancé");

        const acquisition::EntreeJournal& b = j.executer("exec-out bugreportz -s", true, 1200);
        verifier(b.binaire && b.complete(), "bugreport en binaire");
        egal(binaire.lignes.back(), "timeout 1200 adb -s SERIE01 exec-out bugreportz -s < /dev/null", "bugreport : délai long");
        egal(b.sortie.size(), (size_t)5, "zip binaire conservé");
        verifier(j.executer("shell getprop", true).refusee, "commande texte refusée en binaire");
        verifier(j.executer("exec-out bugreportz -s").refusee, "bugreport refusé en texte");

        ResultatCommande r;
        r.sortie = "abc";
        r.marqueur_recu = true;
        r.code_retour = 0;
        const auto t = std::chrono::system_clock::time_point{std::chrono::seconds(1795000000)};
        const acquisition::EntreeJournal& x = j.enregistrer_externe("adb -s SERIE01 shell ps -A -o NAME", r, false, t, t);
        verifier(x.externe && x.complete(), "commande de l'analyse des indicateurs enregistrée");
        egal(x.ligne, "adb -s [appareil] shell ps -A -o NAME", "cible masquée");
        egal(x.debut_utc, "2026-11-18T11:06:40.000Z", "heure de la commande externe");
        egal(x.sha256, empreinte::sha256("abc"), "empreinte de la commande externe");
        egal(j.enregistrer_externe("curl SERIE01", r, false, t, t).ligne, "curl [appareil]", "autre commande : cible masquée");
    }

    void tests_ligne_journal()
    {
        using acquisition::ligne_journal;
        egal(ligne_journal("shell getprop", "10.0.0.5:4444"), "adb -s [appareil] shell getprop", "simple");
        egal(ligne_journal("connect 10.0.0.5:4444 puis 10.0.0.5:4444", "10.0.0.5:4444"),
             "adb -s [appareil] connect [appareil] puis [appareil]", "cible masquée partout");
        egal(ligne_journal("shell getprop\nreboot\t\x7f", "x"), "adb -s [appareil] shell getprop?reboot??",
             "caractères de contrôle remplacés");
        egal(ligne_journal("shell getprop", ""), "adb -s [appareil] shell getprop", "cible vide");
    }

    // Lecture réelle d'une commande locale (pas de téléphone) : octets nuls, code, fin de sortie
    void tests_executer_local()
    {
        ResultatCommande r = executer_avec_marqueur("printf 'a\\000b'");
        verifier(r.marqueur_recu, "marqueur reçu");
        egal(r.sortie.size(), (size_t)3, "octet nul conservé en lecture texte");
        egal(r.sortie, std::string("a\0b", 3), "sortie exacte");

        r = executer_avec_marqueur("sh -c 'exit 3'");
        egal(r.code_retour, 3, "code 3");
        verifier(r.sortie.empty(), "aucune sortie");

        r = executer_avec_marqueur("printf 'x\\n'");
        egal(r.sortie, "x\n", "saut de ligne final conservé, rien d'ajouté");

        r = executer_avec_marqueur("sh -c 'printf erreur >&2'");
        egal(r.sortie, "erreur", "stderr mêlé à la sortie");

        r = executer_avec_marqueur("head -c 200000 /dev/zero");
        egal(r.sortie.size(), (size_t)200000, "sortie de plus de 64 Kio (plusieurs fread)");
        verifier(r.sortie == std::string(200000, '\0'), "200 000 octets nuls exacts");

        // Le texte du marqueur dans la sortie elle-même : seul le dernier (le vrai) est retiré
        r = executer_avec_marqueur("printf '\\n@@LACHE_MON_ANDROID_FIN@@7\\nsuite'");
        egal(r.code_retour, 0, "faux marqueur ignoré : code 0");
        egal(r.sortie, "\n@@LACHE_MON_ANDROID_FIN@@7\nsuite", "faux marqueur gardé dans la sortie");
    }

    // Test manuel : deux commandes réelles en lecture seule sur le téléphone
    void test_telephone(const std::string& cible)
    {
        acquisition::Journal j(cible);
        verifier(j.valide(), "cible du test manuel valide");
        for (const char* commande : {"get-state", "shell getprop ro.build.version.release"})
        {
            const acquisition::EntreeJournal& e = j.executer(commande);
            std::cout << "#" << e.numero << " " << e.ligne << "\n  début " << e.debut_utc << "  fin " << e.fin_utc
                      << "\n  code " << e.code_retour << (e.complete() ? " (complète)" : " (INCOMPLÈTE)")
                      << "\n  sortie " << e.sortie.size() << " octets : " << e.sortie
                      << "  sha256 " << e.sha256 << std::endl;
            verifier(e.complete(), std::string("téléphone : ") + commande);
        }
    }
}

int main()
{
    tests_empreintes();
    tests_heure_utc();
    tests_cible_valide();
    tests_lecture_seule();
    tests_journal();
    tests_ligne_journal();
    tests_journal_suite();
    tests_executer_local();
    if (const char* cible = std::getenv("LACHE_TEST_CIBLE"))
        test_telephone(cible);

    std::cout << (tests - echecs) << "/" << tests << " tests réussis" << std::endl;
    return echecs == 0 ? 0 : 1;
}
