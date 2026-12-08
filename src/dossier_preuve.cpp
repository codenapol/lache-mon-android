// Lache mon Android ! - Dossier de preuve du rapport complet (format proche d'androidqf)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "dossier_preuve.h"

#include "empreinte.h"
#include "langue.h"
#include "outils.h"

#include <openssl/rand.h>

#include <cctype>
#include <cstdio>
#include <map>

namespace fs = std::filesystem;

namespace
{
    std::string texte(const std::string& s) { return "\"" + dossier_preuve::echapper_json(s) + "\""; }
    std::string booleen(bool b) { return b ? "true" : "false"; }

    std::string nombre(double v)
    {
        char t[32];
        std::snprintf(t, sizeof(t), "%.3f", v);
        return t;
    }

    // Secondes depuis 1970 → « 2026-11-28T10:00:00Z »
    std::string rfc3339(long long secondes)
    {
        return acquisition::heure_utc(std::chrono::system_clock::time_point{std::chrono::seconds(secondes)})
                   .substr(0, 19) + "Z";
    }

    std::string rfc3339_ms(long long ms)
    {
        return acquisition::heure_utc(std::chrono::system_clock::time_point{std::chrono::milliseconds(ms)});
    }
}

namespace dossier_preuve
{
    bool nom_valide(const std::string& nom)
    {
        if (nom.empty() || nom.size() > 120 || nom[0] == '.' || nom.find("..") != std::string::npos)
            return false;
        std::string reste = nom;
        if (reste.rfind("commandes/", 0) == 0)
            reste = reste.substr(10);
        if (reste.empty() || reste[0] == '.')
            return false;
        for (char c : reste)
            if (!(std::isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-'))
                return false;
        return true;
    }

    bool reference_valide(const std::string& reference)
    {
        if (reference.empty() || reference.size() > 40)
            return false;
        for (char c : reference)
            if (!(std::isalnum((unsigned char)c) || c == '-' || c == '_' || c == '.' || c == '/'))
                return false;
        return true;
    }

    std::string nom_dossier(const std::string& reference, const std::string& debut_utc)
    {
        std::string ref;
        for (char c : reference)
            ref += (std::isalnum((unsigned char)c) || c == '-' || c == '_') ? c : '-';
        std::string date; // « 2026-11-28T10:00:00.123Z » → « 20261128T100000Z »
        for (size_t k = 0; k < debut_utc.size() && k < 19; ++k)
            if (std::isdigit((unsigned char)debut_utc[k]) || debut_utc[k] == 'T')
                date += debut_utc[k];
        return "LMA_" + (ref.empty() ? std::string("sans-reference") : ref) + "_" + date + "Z";
    }

    std::string echapper_json(const std::string& s)
    {
        std::string r;
        for (unsigned char c : s)
            switch (c)
            {
                case '"':  r += "\\\""; break;
                case '\\': r += "\\\\"; break;
                case '\n': r += "\\n";  break;
                case '\r': r += "\\r";  break;
                case '\t': r += "\\t";  break;
                default:
                    if (c < 0x20 || c == 0x7f)
                    {
                        char t[8];
                        std::snprintf(t, sizeof(t), "\\u%04x", c);
                        r += t;
                    }
                    else
                        r += (char)c;
            }
        return r;
    }

    std::string hashes_csv(const std::vector<Fichier>& fichiers)
    {
        // Comme androidqf (encoding/csv de Go) : « nom,sha256 », guillemets seulement si nécessaire
        std::string csv;
        for (const Fichier& f : fichiers)
        {
            std::string nom = f.nom;
            if (nom.find_first_of(",\"\n") != std::string::npos)
            {
                std::string q = "\"";
                for (char c : nom)
                    q += c == '"' ? std::string("\"\"") : std::string(1, c);
                nom = q + "\"";
            }
            csv += nom + "," + f.sha256 + "\n";
        }
        return csv;
    }

    std::string liste_json(const std::vector<std::string>& lignes)
    {
        std::string j = "[";
        for (size_t k = 0; k < lignes.size(); ++k)
            j += std::string(k ? ",\n " : "\n ") + texte(lignes[k]);
        return j + (lignes.empty() ? "]\n" : "\n]\n");
    }

    std::string packages_json(const collecte::Resultat& r)
    {
        std::map<std::string, std::string> empreinte_de; // chemin → SHA-256
        for (const auto& [sha, chemin] : r.sha256_apk)
            empreinte_de[chemin] = sha;
        std::string j = "[";
        bool premier = true;
        for (const traces::PaquetListe& p : r.liste_paquets.paquets)
        {
            j += premier ? "\n" : ",\n";
            premier = false;
            std::string fichiers = "[]";
            if (!p.chemin.empty())
            {
                const auto it = empreinte_de.find(p.chemin);
                fichiers = "[{\"path\": " + texte(p.chemin) + ", \"sha256\": " +
                           texte(it != empreinte_de.end() ? it->second : "") + "}]";
            }
            j += "    {\"name\": " + texte(p.nom) + ", \"files\": " + fichiers +
                 ", \"installer\": " + texte(p.installeur.empty() ? "null" : p.installeur) +
                 ", \"uid\": " + std::to_string(p.uid) + ", \"user_id\": 0" +
                 ", \"disabled\": " + booleen(r.desactives.count(p.nom) > 0) +
                 ", \"system\": " + booleen(r.systeme.count(p.nom) > 0) +
                 ", \"third_party\": " + booleen(r.tiers.count(p.nom) > 0) + "}";
        }
        return j + (premier ? "]\n" : "\n]\n");
    }

    std::string fichier_entree(const acquisition::EntreeJournal& e)
    {
        if (!e.fichier.empty())
            return e.fichier;
        return "commandes/" + std::to_string(e.numero) + (e.binaire ? ".bin" : ".txt");
    }

    std::string acquisition_json(const collecte::Resultat& r, const std::string& uuid, const std::string& version)
    {
        std::string j = "{\n";
        j += " \"uuid\": " + texte(uuid) + ",\n";
        j += " \"tool\": \"Lache mon Android !\",\n";
        j += " \"tool_version\": " + texte(version) + ",\n";
        if (!r.cle_poste.empty())
            j += " \"adb_host_public_key\": " + texte(r.cle_poste) + ",\n";
        j += " \"started\": " + texte(r.debut_utc) + ",\n";
        j += " \"completed\": " + texte(r.fin_utc) + ",\n";
        if (r.horloge.mesure)
        {
            const double aller_retour = (double)(r.horloge.apres_ms - r.horloge.avant_ms) / 1000.0;
            j += " \"device_clock\": {\"device_time\": " + texte(rfc3339(r.horloge.telephone_s)) +
                 ", \"host_before\": " + texte(rfc3339_ms(r.horloge.avant_ms)) +
                 ", \"host_after\": " + texte(rfc3339_ms(r.horloge.apres_ms)) +
                 ", \"resolution_seconds\": 1.000, \"round_trip_seconds\": " + nombre(aller_retour) +
                 ", \"offset_seconds\": " + nombre(r.horloge.ecart_s) +
                 ", \"uncertainty_seconds\": " + nombre(r.horloge.incertitude_s) + "},\n";
        }
        j += " \"interrupted\": " + booleen(r.interrompue) + ",\n";
        j += " \"device_present_at_end\": " + booleen(r.present_a_la_fin) + ",\n";
        j += " \"sensitive_collections\": [";
        const std::vector<std::string> sensibles = collecte::sensibles_cochees(r.options);
        for (size_t k = 0; k < sensibles.size(); ++k)
            j += (k ? ", " : "") + texte(sensibles[k]);
        j += "],\n \"module_results\": [";
        for (size_t k = 0; k < r.modules.size(); ++k)
        {
            const auto& m = r.modules[k];
            j += std::string(k ? ",\n  " : "\n  ") + "{\"name\": " + texte(m.nom) + ", \"status\": " + texte(m.statut) +
                 ", \"started\": " + texte(m.debut) + ", \"completed\": " + texte(m.fin) + "}";
        }
        j += "\n ],\n \"commands\": [";
        const auto& entrees = r.journal.entrees();
        for (size_t k = 0; k < entrees.size(); ++k)
        {
            const acquisition::EntreeJournal& e = entrees[k];
            j += std::string(k ? ",\n  " : "\n  ") + "{\"number\": " + std::to_string(e.numero) +
                 ", \"command\": " + texte(e.ligne) + ", \"started\": " + texte(e.debut_utc) +
                 ", \"completed\": " + texte(e.fin_utc) +
                 ", \"exit_code\": " + (e.marqueur_recu ? std::to_string(e.code_retour) : std::string("null")) +
                 ", \"complete\": " + booleen(e.complete()) + ", \"refused\": " + booleen(e.refusee) +
                 ", \"external\": " + booleen(e.externe) + ", \"timeout\": " + booleen(e.delai_depasse) +
                 ", \"adb_disconnected\": " + booleen(e.coupure_adb) + ", \"binary\": " + booleen(e.binaire) +
                 ", \"size\": " + std::to_string(e.sortie.size()) + ", \"sha256\": " + texte(e.sha256) +
                 ", \"file\": " + (e.refusee ? std::string("null") : texte(fichier_entree(e))) + "}";
        }
        j += "\n ]\n}\n";
        return j;
    }

    std::string command_log(const collecte::Resultat& r)
    {
        // Journal lisible par un humain (traduit) ; les noms de fichiers et empreintes restent tels quels
        std::string l = tr("Journal d'acquisition - Lache mon Android !\n"
                           "Heures en UTC. La cible adb est masquee : [appareil].\n\n");
        for (const acquisition::EntreeJournal& e : r.journal.entrees())
        {
            l += "#" + std::to_string(e.numero) + " " + e.ligne + "\n";
            if (e.refusee)
            {
                l += tr("  REFUSEE : commande hors de la liste en lecture seule, non lancee\n\n");
                continue;
            }
            l += tr("  debut {}  fin {}\n", {e.debut_utc, e.fin_utc});
            l += "  code " + (e.marqueur_recu ? std::to_string(e.code_retour) : std::string(tr("inconnu (marqueur absent)"))) +
                 (e.coupure_adb ? tr("  COUPURE ADB") : "") + (e.delai_depasse ? tr("  DELAI DEPASSE") : "") +
                 (e.externe ? tr("  (analyse des indicateurs)") : "") + "\n";
            l += tr("  sortie {} octets -> {}\n", {std::to_string(e.sortie.size()), fichier_entree(e)});
            l += "  sha256 " + e.sha256 + "\n\n";
        }
        return l;
    }

    std::string nouvel_uuid()
    {
        unsigned char o[16];
        if (RAND_bytes(o, sizeof(o)) != 1)
            return "";
        o[6] = (o[6] & 0x0F) | 0x40; // version 4
        o[8] = (o[8] & 0x3F) | 0x80; // variante RFC 4122
        char t[40];
        std::snprintf(t, sizeof(t), "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                      o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7], o[8], o[9], o[10], o[11], o[12], o[13], o[14], o[15]);
        return t;
    }

    bool Dossier::creer(const fs::path& parent, const std::string& nom, std::string& erreur)
    {
        if (!nom_valide(nom) || nom.find('/') != std::string::npos)
        {
            erreur = tr("Nom de dossier invalide.");
            return false;
        }
        std::error_code ec;
        if (!fs::is_directory(parent, ec))
        {
            erreur = tr("Le dossier de destination n'existe pas : {}", {parent.string()});
            return false;
        }
        chemin_ = parent / nom;
        return creer_dossier_exclusif(chemin_, erreur) && creer_dossier_exclusif(chemin_ / "commandes", erreur);
    }

    bool Dossier::ajouter(const std::string& nom, const std::string& contenu, const std::string& description,
                          std::string& erreur)
    {
        if (ferme_ || chemin_.empty() || !nom_valide(nom) || nom == "hashes.csv")
        {
            erreur = tr("Fichier refusé dans le dossier de preuve : {}", {nom});
            return false;
        }
        if (!ecrire_fichier_exclusif(chemin_ / nom, contenu, erreur))
            return false;
        fichiers_.push_back({nom, empreinte::sha256(contenu), contenu.size(), description});
        return true;
    }

    bool Dossier::fermer(std::string& erreur)
    {
        if (ferme_ || chemin_.empty())
        {
            erreur = tr("Dossier de preuve déjà fermé.");
            return false;
        }
        const std::string csv = hashes_csv(fichiers_);
        if (!ecrire_fichier_exclusif(chemin_ / "hashes.csv", csv, erreur))
            return false;
        sha256_hashes_ = empreinte::sha256(csv);
        ferme_ = true;
        return true;
    }
}
