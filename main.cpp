#include <cstdlib>
#include <expected>
#include <print>
#include <vector>
#include <cstdint>
#include <cassert>
#include <iostream>

#include <tss2/tss2_esys.h>
#include <tss2/tss2_rc.h>

#include "parser.hpp"
#include <memory>

namespace esysxx {

    template<class T>
    using esysxx_pointer = std::unique_ptr<T, decltype(&Esys_Free)>;

    struct device final {
        enum class tpm_error { initialize_error, get_random_error, get_capability_error, device_uninitialized };

        device() {
            if (const auto result = initialize(); !result)
                std::println(stderr, "TPM initialization failed!!");

            _max_digest = retrieve_max_digest().value();
            std::println("max digest: {}", _max_digest);
        };

        [[nodiscard]] auto initialize() -> std::expected<void, tpm_error> {
            if(Esys_Initialize(std::out_ptr(_context), nullptr, nullptr) != TSS2_RC_SUCCESS)
                return std::unexpected(tpm_error::initialize_error);
            _initalized = true;
            return {};
        }


        // TODO: optional parameters: force (bool) and hex (bool)
        [[nodiscard]] auto get_random(const std::size_t requested_bytes) const -> std::expected<std::vector<std::uint8_t>, tpm_error> {
            assert(this->_initalized && requested_bytes > 0);

            auto result = esysxx_pointer<TPM2B_DIGEST> { nullptr, &Esys_Free };
            const auto response_code = Esys_GetRandom(
                _context.get(), ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, requested_bytes, std::out_ptr(result)
            );

            if(response_code != TSS2_RC_SUCCESS) {
                return std::unexpected(tpm_error::get_random_error);
            }
            return std::vector<std::uint8_t>{ result->buffer, result->buffer + result->size };
        }

        [[nodiscard]] auto retrieve_max_digest() const -> std::expected<std::uint32_t, tpm_error> {
            if (!_initalized) { return std::unexpected(tpm_error::device_uninitialized); }
            auto capability = esysxx_pointer<TPMS_CAPABILITY_DATA> { nullptr, &Esys_Free };
            const auto response_code = Esys_GetCapability(_context.get(), ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                TPM2_CAP_TPM_PROPERTIES , TPM2_PT_MAX_DIGEST, 1, nullptr, std::out_ptr(capability));

            if (response_code != TPM2_RC_SUCCESS) return std::unexpected(tpm_error::get_capability_error);
            return capability->data.tpmProperties.tpmProperty[0].value;
        }

    private:
       constexpr static auto _context_deleter = [](ESYS_CONTEXT* context) { if (context != nullptr) Esys_Finalize(&context); }; 
       std::unique_ptr<ESYS_CONTEXT, decltype(_context_deleter)> _context { nullptr, _context_deleter };

       bool _initalized = false;
       std::uint32_t _max_digest;
    };

}

auto parse_spi_communication(std::string_view path) -> void {
    
    const auto transactions = esysxx::parser::parse_transactions(path);
    auto frames = std::vector{ esysxx::parser::transaction::to_register_access_frames(transactions) };
    esysxx::parser::filter_frames(frames);

    // filtered frames
    for (auto& frame : frames){
        std::println("Frame: [Operation: {} address: {}, data: {}]",
            frame.read ? "read from" : "write to", 
            frame.register_address == 0xD40024 ? "FIFO" : std::format("{:X}", frame.register_address), 
            frame.data | std::views::drop(10)
        );

        auto tcg = frame.to_tcg();
        auto code_to_string = [](std::uint32_t code, bool read){
            if(read) return code == 0x00 ? "Success" : "Failure";
            switch(code){
                case 0x17B: return "GetRandom";
                default: return "Unknown code";
            }
        };

        std::println("TCG Header: [tag: {}, size: {}, code: {}]\n", 
            tcg.tag == 0x8001 ? "NO_SESSION" : std::format("{:X}", tcg.tag), 
            tcg.size, 
            code_to_string(tcg.code, frame.read)
        );
    }
}


auto main(int argc, char** argv) -> int {
    // auto esysxx = esysxx::device{};
    // if (auto random_bytes = esysxx.get_random(16); random_bytes.has_value())
    //     std::ranges::copy(*random_bytes , std::ostream_iterator<char>(std::cout, " "));

    parse_spi_communication(argv[1]);
}



