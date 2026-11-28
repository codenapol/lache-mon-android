// Lache mon Android ! - Identification du téléphone et des outils (rapport complet)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "identification.h"

#include "outils.h" // nettoyer

#include <cctype>
#include <cstdlib>
#include <sstream>
#include <vector>

namespace
{
    std::string valeur(const std::map<std::string, std::string>& p, std::initializer_list<const char*> cles)
    {
        for (const char* cle : cles)
            if (auto it = p.find(cle); it != p.end() && !it->second.empty())
                return it->second;
        return "";
    }

    bool que_des_chiffres(const std::string& s)
    {
        if (s.empty())
            return false;
        for (char c : s)
            if (!std::isdigit((unsigned char)c))
                return false;
        return true;
    }
}

namespace identification
{
    std::map<std::string, std::string> lire_getprop(const std::string& sortie, size_t* ignorees)
    {
        std::map<std::string, std::string> resultat;
        std::istringstream lignes(sortie);
        std::string ligne, cle, valeur_en_cours;
        bool dans_valeur = false; // valeur sur plusieurs lignes, pas encore fermée
        size_t illisibles = 0;
        while (std::getline(lignes, ligne))
        {
            if (!ligne.empty() && ligne.back() == '\r')
                ligne.pop_back();
            if (dans_valeur)
            {
                if (!ligne.empty() && ligne.back() == ']')
                {
                    resultat[cle] = valeur_en_cours + "\n" + ligne.substr(0, ligne.size() - 1);
                    dans_valeur = false;
                }
                else
                    valeur_en_cours += "\n" + ligne;
                continue;
            }
            if (nettoyer(ligne).empty())
                continue;
            const size_t fin_cle = ligne.find("]: [");
            if (ligne.size() < 6 || ligne[0] != '[' || fin_cle == std::string::npos)
            {
                ++illisibles;
                continue;
            }
            cle = ligne.substr(1, fin_cle - 1);
            const std::string reste = ligne.substr(fin_cle + 4);
            if (!reste.empty() && reste.back() == ']')
                resultat[cle] = reste.substr(0, reste.size() - 1);
            else
            {
                valeur_en_cours = reste;
                dans_valeur = true;
            }
        }
        if (dans_valeur) // valeur jamais fermée : sortie coupée
            ++illisibles;
        if (ignorees)
            *ignorees = illisibles;
        return resultat;
    }

    Identite identite(const std::map<std::string, std::string>& p)
    {
        Identite i;
        i.fabricant         = valeur(p, {"ro.product.manufacturer", "ro.product.vendor.manufacturer"});
        i.marque            = valeur(p, {"ro.product.brand", "ro.product.vendor.brand"});
        i.modele            = valeur(p, {"ro.product.model", "ro.product.vendor.model"});
        i.appareil          = valeur(p, {"ro.product.device", "ro.product.vendor.device"});
        i.nom_produit       = valeur(p, {"ro.product.name", "ro.product.vendor.name"});
        i.numero_serie      = valeur(p, {"ro.serialno", "ro.boot.serialno"});
        i.android           = valeur(p, {"ro.build.version.release"});
        i.sdk               = valeur(p, {"ro.build.version.sdk"});
        i.correctif         = valeur(p, {"ro.build.version.security_patch", "ro.vendor.build.security_patch"});
        i.build_id          = valeur(p, {"ro.build.id"});
        i.build_fingerprint = valeur(p, {"ro.build.fingerprint", "ro.system.build.fingerprint"});
        i.build_affichage   = valeur(p, {"ro.build.display.id"});
        i.build_type        = valeur(p, {"ro.build.type"});
        i.build_tags        = valeur(p, {"ro.build.tags"});
        i.fuseau            = valeur(p, {"persist.sys.timezone"});
        i.demarrage_verifie = valeur(p, {"ro.boot.verifiedbootstate"});
        return i;
    }

    EcartHorloge ecart_horloge(const std::string& sortie, long long avant_ms, long long apres_ms)
    {
        EcartHorloge e;
        const std::string texte = nettoyer(sortie);
        if (!que_des_chiffres(texte) || texte.size() > 12 || apres_ms < avant_ms)
            return e;
        e.mesure        = true;
        e.avant_ms      = avant_ms;
        e.apres_ms      = apres_ms;
        e.telephone_s   = std::atoll(texte.c_str());
        const double milieu_s = (double)(avant_ms + apres_ms) / 2000.0;
        // date +%s tronque : l'heure réelle du téléphone est dans [s, s + 1[
        e.ecart_s       = ((double)e.telephone_s + 0.5) - milieu_s;
        e.incertitude_s = (double)(apres_ms - avant_ms) / 2000.0 + 0.5;
        return e;
    }

    bool luhn_valide(const std::string& chiffres)
    {
        if (!que_des_chiffres(chiffres))
            return false;
        int somme = 0;
        bool doubler = false;
        for (size_t k = chiffres.size(); k-- > 0;)
        {
            int d = chiffres[k] - '0';
            if (doubler && (d *= 2) > 9)
                d -= 9;
            somme += d;
            doubler = !doubler;
        }
        return somme % 10 == 0;
    }

    std::string lire_imei(const std::string& sortie)
    {
        // Mots de 32 bits écrits en hexadécimal après « 0x00000000: », avant le texte entre quotes
        if (sortie.find("Result: Parcel(") == std::string::npos)
            return "";
        std::vector<unsigned long> mots;
        std::istringstream lignes(sortie);
        std::string ligne;
        while (std::getline(lignes, ligne))
        {
            const size_t deux_points = ligne.find(": ");
            if (ligne.find("0x") == std::string::npos || deux_points == std::string::npos)
                continue;
            std::string partie = ligne.substr(deux_points + 2);
            if (size_t quote = partie.find('\''); quote != std::string::npos)
                partie.erase(quote);
            std::istringstream m(partie);
            std::string mot;
            while (m >> mot)
            {
                if (mot.size() != 8 || mot.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
                    return "";
                mots.push_back(std::strtoul(mot.c_str(), nullptr, 16));
            }
        }
        if (mots.size() < 2 || mots[0] != 0) // statut ≠ 0 : exception (permission refusée...)
            return "";
        const unsigned long longueur = mots[1];
        if (longueur < 14 || longueur > 16)
            return "";
        std::string imei;
        for (size_t k = 2; k < mots.size() && imei.size() < longueur; ++k)
        {
            const unsigned long bas = mots[k] & 0xFFFF, haut = (mots[k] >> 16) & 0xFFFF;
            imei += (char)bas;
            if (imei.size() < longueur)
                imei += (char)haut;
        }
        if (imei.size() != longueur || !que_des_chiffres(imei))
            return "";
        if (imei.size() == 15 && !luhn_valide(imei))
            return "";
        return imei;
    }

    VersionAdb lire_version_adb(const std::string& sortie)
    {
        VersionAdb v;
        std::istringstream lignes(sortie);
        std::string ligne;
        while (std::getline(lignes, ligne))
        {
            ligne = nettoyer(ligne);
            const std::string protocole = "Android Debug Bridge version ";
            if (ligne.rfind(protocole, 0) == 0)
                v.version = ligne.substr(protocole.size());
            else if (ligne.rfind("Version ", 0) == 0)
                v.paquet = ligne.substr(8);
            else if (ligne.rfind("Installed as ", 0) == 0)
                v.chemin = ligne.substr(13);
        }
        return v;
    }

    bool lire_decalage(const std::string& sortie, int& minutes)
    {
        const std::string t = nettoyer(sortie);
        if (t.size() != 5 || (t[0] != '+' && t[0] != '-') || !que_des_chiffres(t.substr(1)))
            return false;
        const int h = std::atoi(t.substr(1, 2).c_str()), m = std::atoi(t.substr(3, 2).c_str());
        if (h > 14 || m > 59)
            return false;
        minutes = (t[0] == '-' ? -1 : 1) * (h * 60 + m);
        return true;
    }
}
