#pragma once

#include <cstdint>
#include <string_view>
#include <vector>
#include <fstream>
#include <ranges>

namespace esysxx::parser {
    struct row {
        double time_stamp;
        std::uint32_t packet;
        std::uint8_t mosi;
        std::uint8_t miso;
    };

    struct transaction {
        std::vector<std::uint8_t> mosi, miso;
    };

    auto to_hex = [](const std::string_view& value) {
        return std::stoi(std::string{ value }, nullptr, 16 );
    };

    [[nodiscard]] auto analyse_transactions(std::string_view path) -> std::vector<transaction> {
        auto current_index = std::size_t{ 0 }, current_paket = std::size_t{ 0 };
        auto entire_communication = std::vector{ transaction{} };

        auto file = std::ifstream{ std::string{path} };
        auto line = std::string{};
        while(getline(file, line)) {
            if (current_index == 0) {
                current_index++;
                continue;
            }

            // split by ','
            auto line_tokens = line | std::views::split(std::string_view{","}) | std::views::transform([](auto&& string) {
                return std::string_view{ string };
            }) | std::ranges::to<std::vector>();

            // tokens of current row
            auto [time_stamp, packet, current_mosi, current_miso] = row (
                std::stod( std::string{line_tokens[0]}),
                std::stoi( std::string{line_tokens[1]}),
                to_hex(line_tokens[2]),
                to_hex(line_tokens[3])
            );

            if (current_paket == packet) { // continuation of previous packet
                auto&[mosi, miso] = entire_communication.back();
                mosi.emplace_back(current_mosi);
                miso.emplace_back(current_miso);
            } else { // start of a new packet
                entire_communication.emplace_back(transaction{ { current_mosi }, { current_miso }});
                current_paket++;
            }
            current_index++;
        }
        return entire_communication;
    }

}




