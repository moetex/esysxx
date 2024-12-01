#pragma once 

#include <cstdlib>
#include <expected>
#include <print>
#include <tss2_common.h>
#include <tss2_tpm2_types.h>
#include <vector>
#include <cstdint>
#include <cassert>

#include <tss2/tss2_esys.h>
#include <tss2/tss2_rc.h>

#include <memory>


namespace esysxx {

    template<class T>
    using esysxx_pointer = std::unique_ptr<T, decltype(&Esys_Free)>;

    struct device final
    {
        enum class tpm_error
        {
            initialize_error,
            get_random_error,
            get_capability_error,
            device_uninitialized,
            authentication_error,
            attributes_error,
            create_primary_error
        };

        device() {
            if (const auto result = initialize(); !result)
                std::println(stderr, "TPM initialization failed!!");

            _max_digest = retrieve_max_digest().value();
            std::println("max digest: {}", _max_digest);
        };

        [[nodiscard]] auto initialize() -> std::expected<void, tpm_error> {
            if(Esys_Initialize(std::out_ptr(_context), nullptr, nullptr) != TSS2_RC_SUCCESS)
                return std::unexpected(tpm_error::initialize_error);
            _initialized = true;
            return {};
        }

        [[nodiscard]] auto create_primary_key() const -> std::expected<ESYS_TR, tpm_error> {
            auto in_sensitive = TPM2B_SENSITIVE_CREATE{};
            auto in_public = TPM2B_PUBLIC {
                .size = 0,
                .publicArea = {
                    .type = TPM2_ALG_ECC,
                    .nameAlg = TPM2_ALG_SHA256,
                    .objectAttributes = (TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT |
                            TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN),
                    .authPolicy = {},
                    .parameters = {
                        .eccDetail {
                            .symmetric = {
                                 .algorithm = TPM2_ALG_AES,
                                 .keyBits = { .aes = 128},
                                 .mode = { .aes = TPM2_ALG_CFB },
                            },
                            .scheme = {
                                  .scheme = TPM2_ALG_NULL,
                                  .details = {}
                            },
                            .curveID = TPM2_ECC_NIST_P256,
                            .kdf = {
                                .scheme = TPM2_ALG_NULL,
                                .details = {}
                            }
                        }
                     },
                    .unique {
                        .ecc = {
                            .x = {.size = 0,.buffer = {}},
                            .y = {.size = 0,.buffer = {}}
                        }
                    }
                }
            };
            
            const auto outside_info = TPM2B_DATA{};
            const auto creation_pcr = TPML_PCR_SELECTION{};
            
            auto object_handle = ESYS_TR{ ESYS_TR_NONE };

            if (Esys_CreatePrimary(_context.get(), ESYS_TR_RH_NULL, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,  
                    &in_sensitive, &in_public, 
                    &outside_info, &creation_pcr, &object_handle, nullptr, nullptr, nullptr, nullptr) != TSS2_RC_SUCCESS)
                return std::unexpected(tpm_error::create_primary_error);

            return object_handle;
        }

        [[nodiscard]] auto start_auth_session(const ESYS_TR key = ESYS_TR_NONE) const -> std::expected<ESYS_TR, tpm_error> {
            assert(this->_initialized);

            auto session =  ESYS_TR{ ESYS_TR_NONE };
            const auto symmetric = TPMT_SYM_DEF{
                .algorithm = TPM2_ALG_AES,
                .keyBits = { .aes = 128 }, 
                .mode = { .aes = TPM2_ALG_CFB }
            };

            const auto return_code = Esys_StartAuthSession(_context.get(), key, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                              ESYS_TR_NONE, nullptr, TPM2_SE_HMAC, &symmetric, TPM2_ALG_SHA256, &session);

            if(return_code != TSS2_RC_SUCCESS)
                return std::unexpected(tpm_error::authentication_error);

            if(Esys_TRSess_SetAttributes(_context.get(), session, TPMA_SESSION_ENCRYPT, TPMA_SESSION_ENCRYPT) != TSS2_RC_SUCCESS)
                return std::unexpected(tpm_error::attributes_error);
            return session;
        }

        [[nodiscard]] auto get_random(const std::size_t requested_bytes, const ESYS_TR session = ESYS_TR_NONE) const -> 
            std::expected<std::vector<std::uint8_t>, tpm_error> {
            assert(this->_initialized && requested_bytes > 0 && requested_bytes <= _max_digest);

            auto result = esysxx_pointer<TPM2B_DIGEST> { nullptr, &Esys_Free };
            const auto response_code = Esys_GetRandom(
                _context.get(), session, ESYS_TR_NONE, ESYS_TR_NONE, requested_bytes, std::out_ptr(result)
            );

            if(response_code != TSS2_RC_SUCCESS) {
                return std::unexpected(tpm_error::get_random_error);
            }
            return std::vector<std::uint8_t>{ result->buffer, result->buffer + result->size };
        }

        [[nodiscard]] auto retrieve_max_digest() const -> std::expected<std::uint32_t, tpm_error> {
            if (!_initialized) { return std::unexpected(tpm_error::device_uninitialized); }
            auto capability = esysxx_pointer<TPMS_CAPABILITY_DATA> { nullptr, &Esys_Free };
            const auto response_code = Esys_GetCapability(_context.get(), ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                TPM2_CAP_TPM_PROPERTIES , TPM2_PT_MAX_DIGEST, 1, nullptr, std::out_ptr(capability));

            if (response_code != TPM2_RC_SUCCESS) return std::unexpected(tpm_error::get_capability_error);
            return capability->data.tpmProperties.tpmProperty[0].value;
        }

    private:
       constexpr static auto _context_deleter = [](ESYS_CONTEXT* context) { if (context != nullptr) Esys_Finalize(&context); }; 
       std::unique_ptr<ESYS_CONTEXT, decltype(_context_deleter)> _context { nullptr, _context_deleter };

       bool _initialized = false;
       std::uint32_t _max_digest;
    };
}


