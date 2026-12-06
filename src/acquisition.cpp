// Lache mon Android ! - Journal d'acquisition (commandes adb horodatées et empreintées)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "acquisition.h"
#include "empreinte.h"

#include <cctype>
#include <cstdio>
#include <ctime>

namespace
{
    // Caractères permis dans les arguments : rien que le shell (local ou du téléphone)
    // puisse interpréter (pas de ; & | $ ` < > quotes, jokers ni saut de ligne). « ~ » n'est
    // développé qu'en début de mot, et seuls des mots commençant par une lettre ou « / » ou « - »
    // sont acceptés plus bas.
    bool caracteres_surs(const std::string& texte)
    {
        for (char ch : texte)
            if (!(std::isalnum((unsigned char)ch) || ch == ' ' || ch == '.' || ch == '_' ||
                  ch == '-' || ch == '/' || ch == ':' || ch == '=' || ch == ',' || ch == '@' || ch == '+' || ch == '~'))
                return false;
        return true;
    }

    // Découpe sur les espaces ; un espace en tête, en fin ou doublé donne un mot vide
    std::vector<std::string> mots(const std::string& texte)
    {
        std::vector<std::string> resultat;
        std::string mot;
        for (char ch : texte)
        {
            if (ch == ' ')
            {
                resultat.push_back(mot);
                mot.clear();
            }
            else
                mot += ch;
        }
        resultat.push_back(mot);
        return resultat;
    }

    // Nom de propriété (getprop) ou de réglage (settings get) : « ro.build.version.release »
    bool nom_valide(const std::string& nom)
    {
        if (nom.empty() || nom.size() > 128 || nom[0] == '-')
            return false;
        for (char ch : nom)
            if (!(std::isalnum((unsigned char)ch) || ch == '.' || ch == '_' || ch == '-'))
                return false;
        return true;
    }

    // Option courte ou longue sans valeur : « -3 », « -f », « --daily »
    bool option_valide(const std::string& mot)
    {
        if (mot.size() < 2 || mot[0] != '-')
            return false;
        for (size_t k = 1; k < mot.size(); ++k)
            if (!(std::isalnum((unsigned char)mot[k]) || mot[k] == '-'))
                return false;
        return true;
    }

    bool espace_de_noms(const std::string& mot)
    {
        return mot == "global" || mot == "secure" || mot == "system";
    }

    // Chemin d'un APK installé : « /data/app/~~xxx==/com.x-yyy==/base.apk »
    bool chemin_apk(const std::string& mot)
    {
        if (mot.rfind("/data/app/", 0) != 0 || mot.size() < 15 || mot.size() > 512 ||
            mot.compare(mot.size() - 4, 4, ".apk") != 0 || mot.find("..") != std::string::npos)
            return false;
        for (char ch : mot)
            if (!(std::isalnum((unsigned char)ch) || ch == '.' || ch == '_' || ch == '-' || ch == '/' ||
                  ch == '~' || ch == '=' || ch == '+'))
                return false;
        return true;
    }

    // Commandes acceptées telles quelles (aucun argument en plus). Chacune ne fait que lire :
    //  - dumpsys <service> : état du service, sans sous-commande (« set », « reset »... refusées) ;
    //  - date +%s / +%z : heure et fuseau du téléphone ;
    //  - mount sans argument : liste des montages ; which -a : recherche des binaires de root ;
    //  - service call iphonesubinfo 1 : lecture de l'IMEI (méthode de lecture d'IPhoneSubInfo) ;
    //  - logcat -d : copie du journal puis sortie (sans -c, qui l'effacerait).
    const char* const COMMANDES_EXACTES[] = {
        "shell date +%s", "shell date +%z", "shell ps -A", "shell getenforce", "shell mount",
        "shell which -a su busybox supersu Superuser.apk KingoUser.apk SuperSu.apk magisk magiskhide magiskinit magiskpolicy",
        "shell service call iphonesubinfo 1 s16 com.android.shell",
        "shell dumpsys batterystats --daily", "shell dumpsys settings", "shell dumpsys appops",
        "shell dumpsys adb", "shell dumpsys package", "shell dumpsys accessibility",
        "shell dumpsys netstats detail", "shell dumpsys device_policy",
        // Collectes sensibles (vie privée), seulement si la case correspondante est cochée
        "shell dumpsys usagestats", "shell dumpsys location", "shell dumpsys wifi",
        "shell dumpsys account", "shell dumpsys dbinfo", "shell logcat -d -b all",
    };

    // En binaire : rapport de bogue envoyé en flux (zip), sans fichier gardé sur le téléphone
    const char* const COMMANDES_BINAIRES[] = { "exec-out bugreportz -s" };
}

namespace acquisition
{
    bool cible_valide(const std::string& cible)
    {
        if (cible.empty() || cible.size() > 128 || cible[0] == '-')
            return false;
        for (char ch : cible)
            if (!(std::isalnum((unsigned char)ch) || ch == '.' || ch == '-' || ch == '_' || ch == ':'))
                return false;
        return true;
    }

    // Liste fermée, commande par commande. Elle n'accepte pas un préfixe suivi de n'importe quoi :
    // « dumpsys battery set level 5 » ou « date -s ... » modifient le téléphone sans root.
    // À compléter (avec justification) à chaque nouvelle collecte.
    bool lecture_seule(const std::string& arguments, bool binaire)
    {
        if (binaire)
        {
            for (const char* c : COMMANDES_BINAIRES)
                if (arguments == c)
                    return true;
            return false;
        }
        for (const char* c : COMMANDES_EXACTES)
            if (arguments == c)
                return true;

        if (arguments.empty() || arguments.size() > 16384 || !caracteres_surs(arguments))
            return false;
        const std::vector<std::string> m = mots(arguments);
        for (const std::string& mot : m)
            if (mot.empty())
                return false;
        const size_t n = m.size();

        // Commandes d'adb lui-même (rien n'est envoyé au shell du téléphone)
        if (n == 1)
            return m[0] == "get-state" || m[0] == "get-serialno" || m[0] == "version";

        if (m[0] != "shell")
            return false;

        // getprop, getprop <nom>
        if (m[1] == "getprop")
            return n == 2 || (n == 3 && nom_valide(m[2]));

        // date (sans argument : « date -s » change l'heure)
        if (m[1] == "date")
            return n == 2;

        // sha256sum <APK installés> (au plus 30 par commande)
        if (m[1] == "sha256sum")
        {
            if (n < 3 || n > 32)
                return false;
            for (size_t k = 2; k < n; ++k)
                if (!chemin_apk(m[k]))
                    return false;
            return true;
        }

        // cat /proc/mounts
        if (m[1] == "cat")
            return n == 3 && m[2] == "/proc/mounts";

        // settings get <espace> <nom>, settings list <espace>
        if (m[1] == "settings" && n >= 3)
        {
            if (m[2] == "get")
                return n == 5 && espace_de_noms(m[3]) && nom_valide(m[4]);
            if (m[2] == "list")
                return n == 4 && espace_de_noms(m[3]);
            return false;
        }

        // pm list packages|users [options]
        if (m[1] == "pm" && n >= 4 && m[2] == "list" && (m[3] == "packages" || m[3] == "users"))
        {
            for (size_t k = 4; k < n; ++k)
                if (!option_valide(m[k]))
                    return false;
            return true;
        }

        return false;
    }

    std::string heure_utc(std::chrono::system_clock::time_point t)
    {
        using namespace std::chrono;
        const auto ms = duration_cast<milliseconds>(t.time_since_epoch()).count();
        long long secondes = ms / 1000, reste = ms % 1000;
        if (reste < 0) // avant 1970 : division arrondie vers le bas
        {
            reste += 1000;
            --secondes;
        }
        const std::time_t brut = (std::time_t)secondes;
        std::tm tm{};
        if (!gmtime_r(&brut, &tm))
            return "";
        char date[32];
        if (!std::strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S", &tm))
            return "";
        char millis[8];
        std::snprintf(millis, sizeof(millis), ".%03lldZ", reste);
        return std::string(date) + millis;
    }

    std::string ligne_journal(const std::string& arguments, const std::string& cible)
    {
        std::string texte = arguments;
        if (!cible.empty())
            for (size_t pos = texte.find(cible); pos != std::string::npos; pos = texte.find(cible, pos))
            {
                texte.replace(pos, cible.size(), "[appareil]");
                pos += 10; // taille de "[appareil]"
            }
        for (char& ch : texte)
            if ((unsigned char)ch < 0x20 || ch == 0x7f)
                ch = '?';
        return "adb -s [appareil] " + texte;
    }

    Journal::Journal(const std::string& cible, Executeur texte, Executeur binaire)
        : cible_(cible), valide_(cible_valide(cible)),
          texte_(texte ? std::move(texte) : Executeur(executer_avec_marqueur)),
          binaire_(binaire ? std::move(binaire) : Executeur(executer_binaire_avec_marqueur))
    {
    }

    EntreeJournal& Journal::executer(const std::string& arguments, bool binaire, int delai_s)
    {
        EntreeJournal e;
        e.numero  = entrees_.size() + 1;
        e.ligne   = ligne_journal(arguments, cible_);
        e.binaire = binaire;

        if (!valide_ || !lecture_seule(arguments, binaire) || delai_s < 1 || delai_s > 3600)
            e.refusee = true; // ni heures ni empreinte : rien n'a été lancé
        else
        {
            // timeout : une commande bloquée ne fige pas la collecte.
            // stdin fermé : la sortie ne dépend pas du terminal d'où le programme est lancé.
            const std::string commande = "timeout " + std::to_string(delai_s) + " adb -s " + cible_ + " " +
                                         arguments + " < /dev/null";
            const auto debut = std::chrono::system_clock::now();
            ResultatCommande r = (binaire ? binaire_ : texte_)(commande);
            e.debut_utc = heure_utc(debut);
            e.fin_utc   = heure_utc(std::chrono::system_clock::now());
            e.marqueur_recu = r.marqueur_recu;
            e.code_retour   = r.code_retour;
            e.coupure_adb   = r.coupure_adb;
            e.delai_depasse = r.marqueur_recu && r.code_retour == CODE_DELAI_DEPASSE;
            e.sortie        = std::move(r.sortie);
            e.sha256        = empreinte::sha256(e.sortie);
        }

        entrees_.push_back(std::move(e));
        return entrees_.back();
    }

    EntreeJournal& Journal::enregistrer_externe(const std::string& commande, const ResultatCommande& r, bool binaire,
                                                std::chrono::system_clock::time_point debut,
                                                std::chrono::system_clock::time_point fin)
    {
        EntreeJournal e;
        e.numero  = entrees_.size() + 1;
        e.externe = true;
        e.binaire = binaire;
        const std::string prefixe = "adb -s " + cible_ + " ";
        if (commande.rfind(prefixe, 0) == 0)
            e.ligne = ligne_journal(commande.substr(prefixe.size()), cible_);
        else // pas une commande du téléphone : seule la cible est masquée
            e.ligne = ligne_journal(commande, cible_).substr(std::string("adb -s [appareil] ").size());
        e.debut_utc     = heure_utc(debut);
        e.fin_utc       = heure_utc(fin);
        e.marqueur_recu = r.marqueur_recu;
        e.code_retour   = r.code_retour;
        e.coupure_adb   = r.coupure_adb;
        e.delai_depasse = r.delai_depasse;
        e.sortie        = r.sortie;
        e.sha256        = empreinte::sha256(e.sortie);
        entrees_.push_back(std::move(e));
        return entrees_.back();
    }

    size_t Journal::incompletes() const
    {
        size_t total = 0;
        for (const EntreeJournal& e : entrees_)
            if (!e.complete())
                ++total;
        return total;
    }
}
