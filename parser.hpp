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

    struct register_access_frame final {
        bool read;
        std::uint32_t register_address;
        std::vector<std::uint8_t> data;
    };
    
    struct transaction {
        std::vector<std::uint8_t> mosi, miso;

        [[nodiscard]] auto to_register_access_frame() -> register_access_frame;
    };

    [[nodiscard]] auto analyse_transactions(std::string_view path) -> std::vector<transaction>;
    

}




