// Lache mon Android ! - Horodatage RFC 3161 du dossier de preuve (optionnel)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
// selon les termes de la GNU General Public License version 3 ou ultérieure.
// Il est distribué SANS AUCUNE GARANTIE. Voir le fichier LICENSE.

#include "horodatage.h"

#include "langue.h"
#include "outils.h"

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/rand.h>
#include <openssl/ts.h>
#include <openssl/x509v3.h>

#include <cctype>
#include <memory>

namespace fs = std::filesystem;

namespace
{
    std::string en_hex(const unsigned char* d, size_t n)
    {
        static const char* hexa = "0123456789abcdef";
        std::string r;
        for (size_t k = 0; k < n; ++k)
        {
            r += hexa[d[k] >> 4];
            r += hexa[d[k] & 0xF];
        }
        return r;
    }

    bool depuis_hex(const std::string& h, std::string& octets)
    {
        if (h.size() % 2 != 0)
            return false;
        octets.clear();
        for (size_t k = 0; k < h.size(); k += 2)
        {
            const std::string paire = h.substr(k, 2);
            if (paire.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
                return false;
            octets += (char)std::stoi(paire, nullptr, 16);
        }
        return true;
    }

    std::string entier_hex(const ASN1_INTEGER* i)
    {
        if (!i)
            return "";
        BIGNUM* bn = ASN1_INTEGER_to_BN(i, nullptr);
        if (!bn)
            return "";
        char* t = BN_bn2hex(bn);
        std::string r = t ? t : "";
        OPENSSL_free(t);
        BN_free(bn);
        return minuscules(r);
    }

    template <typename T, void (*F)(T*)>
    struct Liberer { void operator()(T* p) const { F(p); } };
    using Requete  = std::unique_ptr<TS_REQ, Liberer<TS_REQ, TS_REQ_free>>;
    using Reponse  = std::unique_ptr<TS_RESP, Liberer<TS_RESP, TS_RESP_free>>;
    using Empreint = std::unique_ptr<TS_MSG_IMPRINT, Liberer<TS_MSG_IMPRINT, TS_MSG_IMPRINT_free>>;
    using Algo     = std::unique_ptr<X509_ALGOR, Liberer<X509_ALGOR, X509_ALGOR_free>>;
    using Entier   = std::unique_ptr<ASN1_INTEGER, Liberer<ASN1_INTEGER, ASN1_INTEGER_free>>;
    using Nombre   = std::unique_ptr<BIGNUM, Liberer<BIGNUM, BN_free>>;
    using Magasin  = std::unique_ptr<X509_STORE, Liberer<X509_STORE, X509_STORE_free>>;
    using Verif    = std::unique_ptr<TS_VERIFY_CTX, Liberer<TS_VERIFY_CTX, TS_VERIFY_CTX_free>>;

    // Autorités reconnues par le système. Les chemins par défaut d'OpenSSL ne suffisent pas : l'AppImage
    // embarque un OpenSSL compilé avec un autre préfixe (/opt/openssl). On ajoute donc les fichiers
    // habituels des distributions (Debian/Ubuntu/Arch, Fedora/RHEL, openSUSE).
    void charger_autorites_systeme(X509_STORE* magasin)
    {
        X509_STORE_set_default_paths(magasin);
        for (const char* f : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                              "/etc/ssl/ca-bundle.pem"})
            if (fs::exists(f))
                X509_STORE_load_file(magasin, f);
        ERR_clear_error(); // fichiers absents ou illisibles : sans conséquence ici
    }
}

namespace horodatage
{
    bool url_valide(const std::string& url)
    {
        size_t debut;
        if (url.rfind("https://", 0) == 0)
            debut = 8;
        else if (url.rfind("http://", 0) == 0)
            debut = 7;
        else
            return false;
        if (url.size() > 300 || url.size() <= debut)
            return false;
        const size_t fin_hote = url.find_first_of(":/", debut);
        const std::string hote = url.substr(debut, fin_hote == std::string::npos ? std::string::npos : fin_hote - debut);
        if (hote.empty() || hote[0] == '-' || hote[0] == '.')
            return false;
        for (char c : hote)
            if (!(std::isalnum((unsigned char)c) || c == '.' || c == '-'))
                return false;
        for (size_t k = debut + hote.size(); k < url.size(); ++k)
        {
            const char c = url[k];
            if (!(std::isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_' || c == '/' || c == ':' || c == '~'))
                return false;
        }
        return true;
    }

    std::string requete(const std::string& sha256_hex, std::string& nonce_hex)
    {
        std::string empreinte;
        if (sha256_hex.size() != 64 || !depuis_hex(sha256_hex, empreinte))
            return "";
        Requete req(TS_REQ_new());
        Empreint mi(TS_MSG_IMPRINT_new());
        Algo algo(X509_ALGOR_new());
        if (!req || !mi || !algo || !TS_REQ_set_version(req.get(), 1) ||
            !X509_ALGOR_set0(algo.get(), OBJ_nid2obj(NID_sha256), V_ASN1_NULL, nullptr) ||
            !TS_MSG_IMPRINT_set_algo(mi.get(), algo.get()) ||
            !TS_MSG_IMPRINT_set_msg(mi.get(), (unsigned char*)empreinte.data(), (int)empreinte.size()) ||
            !TS_REQ_set_msg_imprint(req.get(), mi.get()) || !TS_REQ_set_cert_req(req.get(), 1))
            return "";

        unsigned char aleatoire[8];
        if (RAND_bytes(aleatoire, sizeof(aleatoire)) != 1)
            return "";
        aleatoire[0] &= 0x7F; // entier positif
        aleatoire[0] |= 0x01; // jamais nul en tête : longueur fixe
        Nombre bn(BN_bin2bn(aleatoire, sizeof(aleatoire), nullptr));
        Entier nonce(bn ? BN_to_ASN1_INTEGER(bn.get(), nullptr) : nullptr);
        if (!nonce || !TS_REQ_set_nonce(req.get(), nonce.get()))
            return "";
        nonce_hex = entier_hex(nonce.get());

        unsigned char* der = nullptr;
        const int taille = i2d_TS_REQ(req.get(), &der);
        if (taille <= 0)
            return "";
        std::string r((const char*)der, (size_t)taille);
        OPENSSL_free(der);
        return r;
    }

    Jeton lire_reponse(const std::string& der, const std::string& sha256_hex, const std::string& nonce_hex)
    {
        Jeton j;
        const unsigned char* p = (const unsigned char*)der.data();
        Reponse rep(d2i_TS_RESP(nullptr, &p, (long)der.size()));
        if (!rep)
        {
            j.erreur = tr("La réponse du serveur n'est pas une réponse d'horodatage RFC 3161.");
            return j;
        }
        j.lu = true;
        TS_STATUS_INFO* info = TS_RESP_get_status_info(rep.get());
        j.statut = info ? ASN1_INTEGER_get(TS_STATUS_INFO_get0_status(info)) : -1;
        TS_TST_INFO* tst = TS_RESP_get_tst_info(rep.get());
        if (j.statut > 1 || !tst)
        {
            j.erreur = tr("Le serveur a refusé l'horodatage (statut {}).", {std::to_string(j.statut)});
            return j;
        }
        if (const ASN1_GENERALIZEDTIME* t = TS_TST_INFO_get_time(tst))
            j.heure = std::string((const char*)ASN1_STRING_get0_data(t), (size_t)ASN1_STRING_length(t));
        j.numero_serie = entier_hex(TS_TST_INFO_get_serial(tst));
        if (ASN1_OBJECT* oid = TS_TST_INFO_get_policy_id(tst))
        {
            char t[128];
            if (OBJ_obj2txt(t, sizeof(t), oid, 1) > 0)
                j.politique = t;
        }
        if (GENERAL_NAME* nom = TS_TST_INFO_get_tsa(tst); nom && nom->type == GEN_DIRNAME)
        {
            char t[256];
            if (X509_NAME_oneline(nom->d.directoryName, t, sizeof(t)))
                j.autorite = t;
        }
        if (TS_MSG_IMPRINT* mi = TS_TST_INFO_get_msg_imprint(tst))
        {
            const ASN1_OCTET_STRING* m = TS_MSG_IMPRINT_get_msg(mi);
            const X509_ALGOR* a = TS_MSG_IMPRINT_get_algo(mi);
            const ASN1_OBJECT* oid = nullptr;
            X509_ALGOR_get0(&oid, nullptr, nullptr, a);
            j.empreinte_ok = m && oid && OBJ_obj2nid(oid) == NID_sha256 &&
                             en_hex(ASN1_STRING_get0_data(m), (size_t)ASN1_STRING_length(m)) == minuscules(sha256_hex);
        }
        j.nonce_ok = !nonce_hex.empty() && entier_hex(TS_TST_INFO_get_nonce(tst)) == minuscules(nonce_hex);
        if (!j.empreinte_ok)
            j.erreur = tr("Le jeton ne porte pas l'empreinte envoyée.");
        else if (!j.nonce_ok)
            j.erreur = tr("Le jeton ne reprend pas le nonce de la requête.");
        return j;
    }

    bool verifier_signature(const std::string& reponse_der, const std::string& requete_der,
                            const std::string& fichier_ca, std::string& erreur)
    {
        const unsigned char* p = (const unsigned char*)requete_der.data();
        Requete req(d2i_TS_REQ(nullptr, &p, (long)requete_der.size()));
        p = (const unsigned char*)reponse_der.data();
        Reponse rep(d2i_TS_RESP(nullptr, &p, (long)reponse_der.size()));
        Magasin magasin(X509_STORE_new());
        if (!req || !rep || !magasin)
        {
            erreur = tr("requête ou réponse d'horodatage illisible");
            return false;
        }
        charger_autorites_systeme(magasin.get());
        if (!fichier_ca.empty() && X509_STORE_load_file(magasin.get(), fichier_ca.c_str()) != 1)
        {
            ERR_clear_error();
            erreur = tr("certificats de l'autorité illisibles ({})", {fichier_ca});
            return false;
        }

        // Contexte tiré de la requête (empreinte, nonce), plus la signature
        Verif ctx(TS_REQ_to_TS_VERIFY_CTX(req.get(), nullptr));
        if (!ctx)
        {
            erreur = tr("vérification impossible à préparer");
            return false;
        }
        TS_VERIFY_CTX_add_flags(ctx.get(), TS_VFY_SIGNATURE);
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
        if (TS_VERIFY_CTX_set0_store(ctx.get(), magasin.get()) != 1)
        {
            erreur = tr("vérification impossible à préparer");
            return false;
        }
#else
        TS_VERIFY_CTX_set_store(ctx.get(), magasin.get());
#endif
        magasin.release(); // appartient désormais au contexte

        ERR_clear_error();
        if (TS_RESP_verify_response(ctx.get(), rep.get()) == 1)
            return true;
        const unsigned long code = ERR_peek_last_error();
        const char* raison = code ? ERR_reason_error_string(code) : nullptr;
        erreur = tr("signature non vérifiée : {} (l'autorité n'est peut-être pas reconnue par les certificats du système)",
                    {raison ? std::string(raison) : std::string(tr("autorité inconnue"))});
        ERR_clear_error();
        return false;
    }

    bool envoyer(const std::string& url, const fs::path& tsq, const fs::path& tsr, std::string& reponse,
                 std::string& erreur)
    {
        if (!url_valide(url))
        {
            erreur = tr("Adresse du serveur d'horodatage invalide.");
            return false;
        }
        // Réponse d'abord dans un fichier temporaire du même dossier, puis copiée en création exclusive
        const fs::path temporaire = tsr.string() + ".partiel";
        const ResultatCommande r = executer_avec_marqueur(
            "curl -sS --fail --max-time 30 --proto =http,https -H 'Content-Type: application/timestamp-query' "
            "--data-binary @" + entre_quotes(tsq.string()) + " -o " + entre_quotes(temporaire.string()) + " " +
            entre_quotes(url) + " < /dev/null");
        reponse = lire_fichier(temporaire);
        std::error_code ec;
        fs::remove(temporaire, ec);
        if (!r.marqueur_recu || r.code_retour != 0 || reponse.empty())
        {
            erreur = tr("Le serveur d'horodatage n'a pas répondu ({}).", {nettoyer(r.sortie)});
            return false;
        }
        return ecrire_fichier_exclusif(tsr, reponse, erreur);
    }
}
