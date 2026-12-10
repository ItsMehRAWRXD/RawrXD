#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <memory>
#include <windows.h>
#include <wincrypt.h>

/**
 * @struct SigningCertificate
 * @brief Information about a code-signing certificate found in the Windows certificate store.
 */
struct SigningCertificate {
    std::string subjectName;
    std::string issuerName;
    std::string serialNumber;
    std::string thumbprint;
    bool validForCodeSigning = false;
    PCCERT_CONTEXT certContext = nullptr; // owned by caller via certStore
    HCERTSTORE certStore = nullptr;
};

/**
 * @class CertificateSigner
 * @brief Certificate-backed CMS signing using Windows CNG/CryptoAPI.
 *
 * Finds code-signing certificates in the Windows certificate store,
 * signs data with the private key, and builds CMS/PKCS#7 structures
 * suitable for Apple code signing.
 */
class CertificateSigner {
public:
    CertificateSigner();
    ~CertificateSigner();

    // Enumerate code-signing certificates from the MY (Personal) store
    std::vector<SigningCertificate> enumerateCodeSigningCerts();

    // Select a certificate by thumbprint
    bool selectCertificate(const std::string& thumbprint);

    // Get the currently selected certificate info
    const SigningCertificate* selectedCertificate() const { return m_selectedCert.get(); }

    // Sign raw data with the selected certificate's private key
    // Returns the raw signature (RSA/ECDSA, raw bytes)
    std::vector<uint8_t> signData(const std::vector<uint8_t>& data);

    // Sign data and return a CMS/PKCS#7 encoded signature blob
    std::vector<uint8_t> signDataCMS(const std::vector<uint8_t>& data);

    // Build an Apple-compatible embedded CMS signature blob
    // Wraps the CodeDirectory hash in a CMS structure with certificate chain
    std::vector<uint8_t> buildAppleCodeSignature(
        const std::vector<uint8_t>& codeDirectoryHash);

    // Validate a certificate chain for code signing
    bool validateCertChain(const SigningCertificate& cert) const;

private:
    HCERTSTORE m_certStore = nullptr;
    std::unique_ptr<SigningCertificate> m_selectedCert;

    // Helper: get certificate property as string
    std::string getCertStringProp(PCCERT_CONTEXT cert, DWORD propId);

    // Helper: check if certificate has code signing EKU
    bool hasCodeSigningEKU(PCCERT_CONTEXT cert) const;

    // Helper: export public key from certificate
    std::vector<uint8_t> exportPublicKey(PCCERT_CONTEXT cert);

    // Build CMS/PKCS#7 signed data structure
    std::vector<uint8_t> buildCmsSignedData(
        const std::vector<uint8_t>& content,
        const std::vector<uint8_t>& signature,
        PCCERT_CONTEXT signerCert);
};
