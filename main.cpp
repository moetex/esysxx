#include <expected>
#include <print>
#include <ranges>
#include <vector>
#include <cstdint>
#include <cassert>
#include "fmt/base.h"
#include "fmt/format.h"
#include "parser.hpp"

#include "device.hpp"

#include <fmt/ranges.h>



auto parse_spi_communication(std::string_view path) -> void {
    
    const auto transactions = esysxx::parser::parse_transactions(path);
    auto frames = std::vector{ esysxx::parser::transaction::to_register_access_frames(transactions) };

    // for (auto& frame : frames){
    //     fmt::println("Frame: [xxOperation: {} address: {}, data: {}]",
    //         frame.read ? "read from" : "write to",
    //         frame.register_address == 0xD40024 ? "FIFO" : std::format("{:X}", frame.register_address),
    //         frame.data | std::views::drop(10)
    //     );
    // }
    // fmt::println("--------- {}", frames.size());
    esysxx::parser::filter_frames(frames);

    // filtered frames
    for (auto& frame : frames){
        // fmt::println("Frame: [Operation: {} address: {}, data: {}]",
        //     frame.read ? "read from" : "write to",
        //     frame.register_address == 0xD40024 ? "FIFO" : std::format("{:X}", frame.register_address),
        //     frame.data | std::views::drop(10)
        // );

        fmt::println("frame: read {} - data (first 15): {} - addr {:#X}", 
            frame.read, frame.data | std::views::take(15) , frame.register_address
        );

        auto tcg = frame.to_tcg();
        auto code_to_string = [](std::uint32_t code, bool read) -> std::string {
            if(read) return code == 0x00 ? "Success" : "Failure";
            switch(code){
                case 0x17B: return "GetRandom";
                case 0x17A: return "GetCapability";
                case 0x131: return "CreatePrimary";
                case 0x162: return "ContextSave";
                case 0x165: return "FlushContext";
                case 0x176: return "StartAuthSession";
                case 0x161: return "ContextLoad";
                default:    return fmt::format("Unknown code: {:#X}", code);
            }
        };

        auto tag_to_string = [](std::uint16_t tag){
            switch (tag) {
                case 0x8001: return "NO_SESSION";
                case 0x8002: return "AUTH_SESSION";
                default: return "UNKNOWN TAG";
            }
        };
        
        fmt::println("TCG Header: [tag: {}, size: {}, code: {}]\n", 
            tag_to_string(tcg.tag), 
            tcg.size, 
            code_to_string(tcg.code, frame.read)
        );
    }
}


auto main(int argc, char** argv) -> int {
    auto device = esysxx::device{};

    try {
        const auto key = device.create_primary_key().value();
        const auto session = device.start_auth_session(key).value();

        if (auto random_bytes = device.get_random(8, session); random_bytes.has_value()) {
            fmt::println("random bytes: {}\n", *random_bytes | std::views::transform([](std::uint8_t byte){ 
                return std::format("{:#X}", byte); 
            }));
        }
    }
    catch (const std::exception& e) {
        fmt::println(stderr, "{}", e.what());
    }
   
    if (argc > 1)
        parse_spi_communication( argv[1]);
}



