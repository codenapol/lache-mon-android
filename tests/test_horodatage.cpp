// Lache mon Android ! - Tests de l'horodatage RFC 3161 (horodatage.cpp)
// Copyright (C) 2026 codenapol
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lancer : make test
// Aucun accès réseau : une autorité d'horodatage locale est créée pour le test (OpenSSL).

#include "../src/horodatage.h"
#include "../src/empreinte.h"
#include "outils_test.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ts.h>
#include <openssl/x509v3.h>

#include <cstdio>
#include <cstdlib>

namespace
{
    // Autorité locale : clé EC, certificat auto-signé avec l'usage « timeStamping »
    struct Autorite
    {
        EVP_PKEY* cle = nullptr;
        X509* cert = nullptr;
        Autorite()
        {
            cle = EVP_EC_gen("P-256");
            cert = X509_new();
            X509_set_version(cert, 2);
            ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
            X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
            X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
            X509_set_pubkey(cert, cle);
            X509_NAME* nom = X509_get_subject_name(cert);
            X509_NAME_add_entry_by_txt(nom, "CN", MBSTRING_ASC, (const unsigned char*)"TSA de test", -1, -1, 0);
            X509_set_issuer_name(cert, nom);
            X509V3_CTX ctx;
            X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
            X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, NID_ext_key_usage, "critical,timeStamping");
            X509_add_ext(cert, ext, -1);
            X509_EXTENSION_free(ext);
            X509_sign(cert, cle, EVP_sha256());
        }
        ~Autorite()
        {
            X509_free(cert);
            EVP_PKEY_free(cle);
        }

        // Réponse à une requête DER (ou réponse de refus si `refuser`)
        std::string repondre(const std::string& requete)
        {
            TS_RESP_CTX* ctx = TS_RESP_CTX_new();
            TS_RESP_CTX_set_signer_cert(ctx, cert);
            TS_RESP_CTX_set_signer_key(ctx, cle);
            TS_RESP_CTX_set_signer_digest(ctx, EVP_sha256());
            ASN1_OBJECT* politique = OBJ_txt2obj("1.2.3.4.1", 1);
            TS_RESP_CTX_set_def_policy(ctx, politique);
            TS_RESP_CTX_add_md(ctx, EVP_sha256());
            BIO* bio = BIO_new_mem_buf(requete.data(), (int)requete.size());
            TS_RESP* rep = TS_RESP_create_response(ctx, bio);
            unsigned char* der = nullptr;
            const int n = rep ? i2d_TS_RESP(rep, &der) : 0;
            std::string r = n > 0 ? std::string((const char*)der, (size_t)n) : "";
            OPENSSL_free(der);
            TS_RESP_free(rep);
            BIO_free(bio);
            ASN1_OBJECT_free(politique);
            TS_RESP_CTX_free(ctx);
            return r;
        }
    };

    void tests_url()
    {
        verifier(horodatage::url_valide("https://freetsa.org/tsr"), "https");
        verifier(horodatage::url_valide("http://timestamp.exemple.fr:8080/tsa"), "http avec port");
        verifier(!horodatage::url_valide("ftp://exemple.fr"), "autre protocole refusé");
        verifier(!horodatage::url_valide("https://"), "sans hôte");
        verifier(!horodatage::url_valide("https://a.fr/x?y=1"), "paramètres refusés");
        verifier(!horodatage::url_valide("https://a.fr/'$(reboot)'"), "caractères du shell refusés");
        verifier(!horodatage::url_valide("https://-a.fr"), "hôte qui commence par un tiret");
        verifier(!horodatage::url_valide("https://a fr"), "espace refusé");
        verifier(!horodatage::url_valide("file:///etc/passwd"), "fichier local refusé");
    }

    void tests_requete_et_reponse()
    {
        const std::string sha = empreinte::sha256("contenu de hashes.csv");
        std::string nonce;
        const std::string tsq = horodatage::requete(sha, nonce);
        verifier(!tsq.empty(), "requête créée");
        verifier(nonce.size() == 16, "nonce de 64 bits");
        std::string nonce2;
        horodatage::requete(sha, nonce2);
        verifier(nonce != nonce2, "nonce aléatoire");
        verifier(horodatage::requete("pas une empreinte", nonce2).empty(), "empreinte invalide refusée");

        // Relecture de la requête : bonne empreinte, SHA-256, certificat demandé
        const unsigned char* p = (const unsigned char*)tsq.data();
        TS_REQ* req = d2i_TS_REQ(nullptr, &p, (long)tsq.size());
        verifier(req != nullptr, "requête DER lisible");
        if (req)
        {
            TS_MSG_IMPRINT* mi = TS_REQ_get_msg_imprint(req);
            const ASN1_OCTET_STRING* m = TS_MSG_IMPRINT_get_msg(mi);
            verifier(ASN1_STRING_length(m) == 32, "empreinte de 32 octets");
            verifier(TS_REQ_get_cert_req(req) == 1, "certificat demandé");
            TS_REQ_free(req);
        }

        Autorite tsa;
        const std::string tsr = tsa.repondre(tsq);
        verifier(!tsr.empty(), "réponse de l'autorité locale");
        const horodatage::Jeton j = horodatage::lire_reponse(tsr, sha, nonce);
        verifier(j.lu && j.statut == 0, "jeton accordé");
        verifier(j.empreinte_ok && j.nonce_ok && j.valide(), "empreinte et nonce vérifiés");
        egal(j.politique, "1.2.3.4.1", "politique");
        verifier(j.heure.size() >= 15 && j.heure.back() == 'Z', "heure du jeton en UTC");

        const horodatage::Jeton autre = horodatage::lire_reponse(tsr, empreinte::sha256("autre"), nonce);
        verifier(!autre.valide() && !autre.empreinte_ok, "autre empreinte : refusé");
        const horodatage::Jeton mauvais_nonce = horodatage::lire_reponse(tsr, sha, "1234");
        verifier(!mauvais_nonce.valide() && !mauvais_nonce.nonce_ok, "autre nonce : refusé");
        const horodatage::Jeton illisible = horodatage::lire_reponse("<html>erreur</html>", sha, nonce);
        verifier(!illisible.lu && !illisible.erreur.empty(), "réponse illisible signalée");

        // Signature : vérifiée seulement avec le certificat de l'autorité (inconnue du système)
        char modele[] = "/tmp/test_lma_tsa_XXXXXX";
        const int fd = mkstemp(modele);
        verifier(fd >= 0, "fichier temporaire du certificat");
        if (fd < 0)
            return;
        FILE* f = fdopen(fd, "w");
        PEM_write_X509(f, tsa.cert);
        fclose(f);
        std::string erreur;
        verifier(horodatage::verifier_signature(tsr, tsq, modele, erreur), "signature vérifiée avec le certificat de l'autorité");
        erreur.clear();
        verifier(!horodatage::verifier_signature(tsr, tsq, "", erreur) && !erreur.empty(),
                 "autorité inconnue du système : signature non vérifiée");
        std::string modifie = tsr;
        modifie[modifie.size() - 5] ^= 0x01; // un octet de la signature
        verifier(!horodatage::verifier_signature(modifie, tsq, modele, erreur), "jeton modifié : refusé");
        verifier(!horodatage::verifier_signature(tsr, horodatage::requete(sha, nonce2), modele, erreur),
                 "jeton d'une autre requête (autre nonce) : refusé");
        verifier(!horodatage::verifier_signature(tsr, tsq, "/inexistant.pem", erreur), "certificats illisibles : refusé");
        std::remove(modele);
    }
}

int main()
{
    tests_url();
    tests_requete_et_reponse();
    return bilan();
}
