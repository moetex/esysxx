#include "parser.hpp"

#include <print>
#include <span>
#include <vector>
#include <string>
#include <ranges>

namespace esysxx::parser{

    auto to_hex = [](const std::string_view& value) {
        return std::stoi(std::string{ value }, nullptr, 16 );
    };

    auto parse_transactions(std::string_view path) -> std::vector<transaction> {
        auto current_index = std::size_t{ 0 }, current_paket = std::size_t{ 0 };
        auto transactions = std::vector{ transaction{} };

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
                auto&[mosi, miso] = transactions.back();
                mosi.emplace_back(current_mosi);
                miso.emplace_back(current_miso);
            } else { // start of a new packet
                transactions.emplace_back(transaction{ { current_mosi }, { current_miso }});
                current_paket++;
            }
            current_index++;
        }
        return transactions;
    }


    auto transaction::to_register_access_frame() const -> register_access_frame {

        // std::println("MOSI:[{}], MISO:[{}]", mosi, miso);

        auto front = mosi.front();
        bool read = (front & (1 << 7));
        std::uint32_t bytes_amount = (front & 0b00111111) + 1; // bits 0-5
        // std::println("operation: {}, bytes_amount: {}", read ? "read" : "write", bytes_amount);

        auto register_bytes = std::span{ mosi }.subspan(1, 3);
        auto register_address = static_cast<uint32_t>(register_bytes[0] << 16 | register_bytes[1] << 8 | register_bytes[2]);

        auto data = std::vector<std::uint8_t>{};
        auto get_latest_n_elements = [](const std::vector<std::uint8_t>& container, size_t n){
            return std::vector<std::uint8_t>{ container.end() - n, container.end() };
        };
        data = get_latest_n_elements(read ? miso : mosi, bytes_amount);

        // std::println("data: {}", data);
        return {
            .read = read,
            .register_address = register_address,
            .data = data
        };
    }


    auto transaction::to_register_access_frames(const std::vector<transaction>& transactions) 
        -> std::vector<register_access_frame> {
        auto data = transactions | std::views::transform([](const auto& transaction){
            return transaction.to_register_access_frame(); 
        });
        return{ data.begin(), data.end() };
    }

    auto filter_frames(std::vector<register_access_frame>& frames) -> void {
        std::erase_if(frames, [](const auto& frame) {
            static constexpr auto FIFO_ADDR = 0xD40024;
            return frame.register_address != FIFO_ADDR;
        });

        if (frames.size() < 2) return;

        for (std::size_t i { 1 }; i < frames.size(); ) {
            if(frames.at(i - 1).read == frames.at(i).read) {
                frames.at(i - 1).data.insert(frames.at(i - 1).data.end(), frames.at(i).data.begin(), frames.at(i).data.end());
                frames.erase(frames.begin() + i);
            } else ++i;
        }

    }

    auto register_access_frame::to_tcg() const -> tcg_header {
        return {
            .tag = static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(data[1]) | 
                static_cast<std::uint16_t>(data[0]) << 8
            ),
                
            .size = static_cast<std::uint32_t>(
                static_cast<std::uint32_t>(data[5]) |
                static_cast<std::uint32_t>(data[4]) << 8 |
                static_cast<std::uint32_t>(data[3]) << 16 |
                static_cast<std::uint32_t>(data[2]) << 24
            ),

            .code = static_cast<std::uint32_t>(
                static_cast<std::uint32_t>(data[9]) |
                static_cast<std::uint32_t>(data[8]) << 8 |
                static_cast<std::uint32_t>(data[7]) << 16 |
                static_cast<std::uint32_t>(data[6]) << 24
            )
        };
    } 

}

