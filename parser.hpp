#pragma once

#include <cstdint>
#include <print>
#include <string_view>
#include <vector>
#include <fstream>
#include <span>
#include <ranges>

namespace esysxx::parser {
    
    struct row {
        double time_stamp;
        std::uint32_t packet;
        std::uint8_t mosi;
        std::uint8_t miso;
    };
    
    struct tcg_header {
        std::uint16_t tag;
        std::uint32_t size;
        std::uint32_t code;
    };
    
    struct register_access_frame final {
        bool read;
        std::uint32_t register_address;
        std::vector<std::uint8_t> data;

        [[nodiscard]] auto to_tcg() const -> tcg_header;
    };
    
    struct transaction final {
        std::vector<std::uint8_t> mosi, miso;

        [[nodiscard]] auto to_register_access_frame() const -> register_access_frame;
        
        [[nodiscard]] static auto to_register_access_frames(const std::vector<transaction>& transaction) -> 
            std::vector<register_access_frame>;
    };

    [[nodiscard]] auto parse_transactions(std::string_view path) -> std::vector<transaction>;
    
    auto filter_frames(std::vector<register_access_frame>& frames) -> void;
}




