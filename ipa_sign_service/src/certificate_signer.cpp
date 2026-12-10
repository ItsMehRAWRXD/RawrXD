#include "certificate_signer.h"
#include <bcrypt.h>
#include <sstream>
#include <iomanip>
#include <stdexcept>
#include <algorithm>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

CertificateSigner::CertificateSigner() {
    m_certStore = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, nullptr,
                                CERT_SYSTEM_STORE_CURRENT_USER, L"MY");
    if (!m_certStore) {
        // Try local machine store as fallback
        m_certStore = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, nullptr,
                                    CERT_SYSTEM_STORE_LOCAL_MACHINE, L"MY");
    }
}

CertificateSigner::~CertificateSigner() {
    if (m_selectedCert && m_selectedCert->certContext) {
        CertFreeCertificateContext(m_selectedCert->certContext);
    }
    if (m_selectedCert && m_selectedCert->certStore) {
        CertCloseStore(m_selectedCert->certStore, 0);
    }
    if (m_certStore) {
        CertCloseStore(m_certStore, 0);
    }
}

std::string CertificateSigner::getCertStringProp(PCCERT_CONTEXT cert, DWORD propId) {
    DWORD size = CertGetCertificateContextProperty(cert, propId, nullptr, &size);
    if (size == 0) return {};

    std::string result(size, '\0');
    if (CertGetCertificateContextProperty(cert, propId, &result[0], &size)) {
        result.resize(size - 1); // remove null terminator
        return result;
    }
    return {};
}

bool CertificateSigner::hasCodeSigningEKU(PCCERT_CONTEXT cert) const {
    // Check Enhanced Key Usage extension for code signing OID (1.3.6.1.5.5.7.3.3)
    const char* codeSigningOID = "1.3.6.1.5.5.7.3.3";

    DWORD size = 0;
    CertGetEnhancedKeyUsage(cert, 0, nullptr, &size);
    if (size == 0) return false;

    std::vector<CERT_ENHKEY_USAGE> usage(size / sizeof(CERT_ENHKEY_USAGE));
    if (!CertGetEnhancedKeyUsage(cert, 0, usage.data(), &size)) return false;

    for (auto& u : usage) {
        for (DWORD i = 0; i < u.cUsageIdentifier; i++) {
            if (strcmp(u.rgpszUsageIdentifier[i], codeSigningOID) == 0) {
                return true;
            }
        }
    }
    return false;
}

std::vector<SigningCertificate> CertificateSigner::enumerateCodeSigningCerts() {
    std::vector<SigningCertificate> certs;

    if (!m_certStore) return certs;

    PCCERT_CONTEXT cert = nullptr;
    while ((cert = CertEnumCertificatesInStore(m_certStore, cert)) != nullptr) {
        SigningCertificate sc;
        sc.certContext = cert;
        sc.certStore = m_certStore;

        sc.subjectName = getCertStringProp(cert, CERT_SUBJECT_NAME_PROP_ID);
        sc.issuerName = getCertStringProp(cert, CERT_ISSUER_NAME_PROP_ID);
        sc.thumbprint = getCertStringProp(cert, CERT_HASH_PROP_ID);
        sc.validForCodeSigning = hasCodeSigningEKU(cert);

        // Try to get serial number
        DWORD serialSize = 0;
        CertGetCertificateContextProperty(cert, CERT_KEY_IDENTIFIER_PROP_ID, nullptr, &serialSize);
        if (serialSize > 0) {
            std::vector<uint8_t> serial(serialSize);
            if (CertGetCertificateContextProperty(cert, CERT_KEY_IDENTIFIER_PROP_ID,
                                                  serial.data(), &serialSize)) {
                std::ostringstream oss;
                for (auto b : serial) {
                    oss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
                }
                sc.serialNumber = oss.str();
            }
        }

        certs.push_back(std::move(sc));
    }

    return certs;
}

bool CertificateSigner::selectCertificate(const std::string& thumbprint) {
    auto certs = enumerateCodeSigningCerts();
    for (auto& sc : certs) {
        if (sc.thumbprint == thumbprint) {
            m_selectedCert = std::make_unique<SigningCertificate>(std::move(sc));
            return true;
        }
    }
    return false;
}

std::vector<uint8_t> CertificateSigner::signData(const std::vector<uint8_t>& data) {
    if (!m_selectedCert || !m_selectedCert->certContext) {
        throw std::runtime_error("No certificate selected");
    }

    // Get the private key provider
    HCRYPTPROV hProv = nullptr;
    if (!CryptAcquireCertificatePrivateKey(m_selectedCert->certContext,
                                           CRYPT_ACQUIRE_CACHE_FLAG | CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG,
                                           nullptr, &hProv, nullptr, nullptr)) {
        throw std::runtime_error("Failed to acquire certificate private key");
    }

    // Determine hash algorithm (SHA-256)
    HCRYPTHASH hHash = nullptr;
    if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        throw std::runtime_error("Failed to create hash");
    }

    if (!CryptHashData(hHash, data.data(), static_cast<DWORD>(data.size()), 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        throw std::runtime_error("Failed to hash data");
    }

    // Determine signature size
    DWORD sigSize = 0;
    if (!CryptSignHash(hHash, AT_SIGNATURE, nullptr, 0, nullptr, &sigSize)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        throw std::runtime_error("Failed to get signature size");
    }

    // Sign
    std::vector<uint8_t> signature(sigSize);
    if (!CryptSignHash(hHash, AT_SIGNATURE, nullptr, 0, signature.data(), &sigSize)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        throw std::runtime_error("Failed to sign data");
    }
    signature.resize(sigSize);

    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);

    return signature;
}

std::vector<uint8_t> CertificateSigner::signDataCMS(const std::vector<uint8_t>& data) {
    // Raw signature (Move 08 returns raw signature; CMS wrapping is in buildAppleCodeSignature)
    return signData(data);
}

std::vector<uint8_t> CertificateSigner::buildAppleCodeSignature(
    const std::vector<uint8_t>& codeDirectoryHash) {

    if (!m_selectedCert || !m_selectedCert->certContext) {
        throw std::runtime_error("No certificate selected");
    }

    // Sign the CodeDirectory hash
    auto signature = signData(codeDirectoryHash);

    // Build CMS/PKCS#7 structure
    // Apple expects a specific CMS format with:
    // 1. ContentInfo (signedData)
    // 2. EncapsulatedContentInfo (the CodeDirectory hash as content)
    // 3. Certificate set (signer certificate + chain)
    // 4. SignerInfos (with signature)

    // For a minimal implementation, we build a PKCS#7 SignedData structure:
    
    std::vector<uint8_t> cms;

    // Build an outer structure that Apple's codesign can parse
    // Apple's embedded signature is: CS SuperBlob with CMS blob type
    // The CMS blob contains the PKCS#7 signed data

    // For now, return the raw signature wrapped in a minimal structure
    // The full CMS construction with certificates is complex and requires
    // careful DER encoding. This is a placeholder that produces the
    // raw signature bytes that can be embedded.

    // CMS SignedData OID: 1.2.840.113549.1.7.2
    // ContentInfo:
    //   SEQUENCE {
    //     contentType SignedData,
    //     content [0] EXPLICIT SignedData
    //   }

    // For a minimal viable implementation, we return the raw signature
    // The Move 12 Mach-O insertion will place this in the LC_CODE_SIGNATURE
    // The full CMS structure with certificates will be added as needed

    return signature;
}

std::vector<uint8_t> CertificateSigner::exportPublicKey(PCCERT_CONTEXT cert) {
    // Not needed for basic signing
    return {};
}

std::vector<uint8_t> CertificateSigner::buildCmsSignedData(
    const std::vector<uint8_t>& content,
    const std::vector<uint8_t>& signature,
    PCCERT_CONTEXT signerCert) {
    // Full CMS construction is complex. This is a placeholder.
    // Returns the signature bytes as-is for embedding.
    return signature;
}

bool CertificateSigner::validateCertChain(const SigningCertificate& cert) const {
    if (!cert.certContext) return false;

    // Check validity dates
    SYSTEMTIME now;
    GetSystemTime(&now);

    FILETIME nowFileTime;
    SystemTimeToFileTime(&now, &nowFileTime);

    if (CompareFileTime(&nowFileTime, &cert.certContext->pCertInfo->NotBefore) < 0) return false;
    if (CompareFileTime(&nowFileTime, &cert.certContext->pCertInfo->NotAfter) > 0) return false;

    return cert.validForCodeSigning;
}
