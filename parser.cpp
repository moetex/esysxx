#include "parser.hpp"

#include <print>
#include <span>
#include <vector>
#include <string>
#include <ranges>

auto to_hex = [](const std::string_view& value) {
    return std::stoi(std::string{ value }, nullptr, 16 );
};

auto esysxx::parser::analyse_transactions(std::string_view path) -> std::vector<esysxx::parser::transaction> {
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


auto esysxx::parser::transaction::to_register_access_frame() -> register_access_frame {

    std::println("MOSI:[{}], MISO:[{}]", mosi, miso);
    
    auto front = mosi.front();
    bool read = (front & (1 << 7));
    std::uint32_t bytes_amount = (front & 0b00111111) + 1; // bits 0-5
    std::println("read: {}, bytes_amount: {}", read, bytes_amount);

    auto register_bytes = std::span{ mosi }.subspan(1, 3);
    auto register_address = static_cast<uint32_t>(register_bytes[0] << 16 | register_bytes[1] << 8 | register_bytes[2]);
    
    auto data = std::vector<std::uint8_t>{};
    auto get_latest_n_elements = [](const std::vector<std::uint8_t>& container, size_t n){
        return std::vector<std::uint8_t>{ container.end() - n, container.end() }; 
    };
    data = read ? 
        get_latest_n_elements(miso, bytes_amount):
        get_latest_n_elements(mosi, bytes_amount); 

    std::println("data: {}", data);
    return {
        .read = read, 
        .register_address = register_address,
        .data = data
    }; 
}



