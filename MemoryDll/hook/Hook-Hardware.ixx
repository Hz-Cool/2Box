export module Hook:Hardware;

import "sys_defs.h";
import std;
import :Core;
import GlobalData;

namespace hook
{
	namespace
	{
		constexpr DWORD RSMB_SIGNATURE = 0x42534D52; // 'RSMB'

#pragma pack(push, 1)
		struct SmbiosHeader
		{
			std::uint8_t type;
			std::uint8_t length;
			std::uint16_t handle;
		};

		struct Smbios30Anchor
		{
			char anchor[5];        // "_SM3_"
			std::uint8_t checksum;
			std::uint8_t length;
			std::uint8_t major;
			std::uint8_t minor;
			std::uint8_t docrev;
			std::uint8_t entryPointRevision;
			std::uint8_t reserved;
			std::uint8_t tableLength[3];
			std::uint64_t tableAddress;
		};
#pragma pack(pop)

		static_assert(sizeof(SmbiosHeader) == 4);
		static_assert(sizeof(Smbios30Anchor) == 23);

		std::string_view get_env_serial()
		{
			static const std::string value = std::format("2Box-{}", global::Data::get().envFlagNameA());
			return value;
		}

		// 定位 SMBIOS 结构表起点与长度，兼容 EPS 头与裸结构表两种返回形式
		bool locate_smbios_table(std::uint8_t* buffer, std::size_t size, std::uint8_t*& table, std::size_t& tableSize)
		{
			if (size >= sizeof(Smbios30Anchor) && std::memcmp(buffer, "_SM3_", 5) == 0)
			{
				const auto* anchor = reinterpret_cast<const Smbios30Anchor*>(buffer);
				const std::size_t length = anchor->tableLength[0]
				                         | (static_cast<std::size_t>(anchor->tableLength[1]) << 8)
				                         | (static_cast<std::size_t>(anchor->tableLength[2]) << 16);
				const std::size_t offset = static_cast<std::size_t>(anchor->tableAddress);
				if (offset < size && length > 0 && length <= size - offset)
				{
					table = buffer + offset;
					tableSize = length;
					return true;
				}
			}
			if (size >= 0x1F && std::memcmp(buffer, "_SM_", 4) == 0)
			{
				std::uint16_t length = 0;
				std::uint32_t offset = 0;
				std::memcpy(&length, buffer + 0x16, sizeof(length));
				std::memcpy(&offset, buffer + 0x18, sizeof(offset));
				if (offset < size && length > 0 && length <= size - offset)
				{
					table = buffer + offset;
					tableSize = length;
					return true;
				}
			}
			table = buffer;
			tableSize = size;
			return true;
		}

		// 找到结构字符串表中第 index(1-based) 个字符串的范围（不含结尾 NUL）
		bool find_string(std::uint8_t* strings, std::size_t size, unsigned int index,
		                 std::size_t& start, std::size_t& end)
		{
			unsigned int current = 0;
			std::size_t pos = 0;
			while (pos < size && strings[pos] != 0)
			{
				++current;
				const std::size_t begin = pos;
				while (pos < size && strings[pos] != 0)
				{
					++pos;
				}
				if (current == index)
				{
					start = begin;
					end = pos;
					return true;
				}
				if (pos < size)
				{
					++pos; // 跳过 NUL
				}
			}
			return false;
		}

		std::vector<std::string_view> split_strings(const std::uint8_t* strings, std::size_t size)
		{
			std::vector<std::string_view> result;
			std::size_t pos = 0;
			while (pos < size && strings[pos] != 0)
			{
				const std::size_t begin = pos;
				while (pos < size && strings[pos] != 0)
				{
					++pos;
				}
				result.emplace_back(reinterpret_cast<const char*>(strings + begin), pos - begin);
				if (pos < size)
				{
					++pos;
				}
			}
			return result;
		}

		// 重建字符串表，保持原有长度不变（结构偏移保持稳定），目标索引写入 env 派生序列号
		void replace_string(std::uint8_t* strings, std::size_t size, unsigned int index, std::string_view replacement)
		{
			if (index == 0 || size < 2)
			{
				return;
			}
			std::vector<std::string_view> items = split_strings(strings, size);
			if (index > items.size())
			{
				return;
			}
			items[index - 1] = replacement;

			std::uint8_t* cursor = strings;
			std::size_t remaining = size;
			auto write = [&](std::string_view sv)
			{
				if (remaining == 0)
				{
					return;
				}
				const std::size_t count = std::min(sv.size(), remaining - 1);
				if (count)
				{
					std::memcpy(cursor, sv.data(), count);
				}
				cursor += count;
				remaining -= count;
				*cursor++ = 0;
				--remaining;
			};
			for (const std::string_view item : items)
			{
				write(item);
			}
			// 保证双 NUL 终止
			if (remaining > 0)
			{
				*cursor++ = 0;
				--remaining;
			}
			if (remaining > 0)
			{
				std::memset(cursor, 0, remaining);
			}
			else if (size >= 2)
			{
				strings[size - 1] = 0;
				strings[size - 2] = 0;
			}
		}

		void overwrite_uuid(std::uint8_t* uuid, std::uint64_t flag)
		{
			for (int i = 0; i < 16; ++i)
			{
				uuid[i] = static_cast<std::uint8_t>(flag >> ((i % 8) * 8)) ^ static_cast<std::uint8_t>(0x2B + i * 0x1D);
			}
			uuid[6] = static_cast<std::uint8_t>((uuid[6] & 0x0F) | 0x40); // version 4
			uuid[8] = static_cast<std::uint8_t>((uuid[8] & 0x3F) | 0x80); // RFC 4122 variant
		}

		void virtualize_smbios(std::uint8_t* buffer, std::size_t size)
		{
			std::uint8_t* table = nullptr;
			std::size_t tableSize = 0;
			locate_smbios_table(buffer, size, table, tableSize);

			const std::string_view serial = get_env_serial();
			const std::uint64_t flag = global::Data::get().envFlag();
			std::size_t offset = 0;

			while (offset + sizeof(SmbiosHeader) <= tableSize)
			{
				const auto* header = reinterpret_cast<const SmbiosHeader*>(table + offset);
				if (header->type == 127)
				{
					break;
				}
				const std::size_t formattedLength = header->length;
				if (formattedLength < sizeof(SmbiosHeader) || offset + formattedLength > tableSize)
				{
					break;
				}
				const std::size_t stringsStart = offset + formattedLength;
				std::size_t stringsEnd = stringsStart;
				while (stringsEnd + 1 < tableSize
				       && !(table[stringsEnd] == 0 && table[stringsEnd + 1] == 0))
				{
					++stringsEnd;
				}
				const std::size_t stringsSize = std::min(stringsEnd + 2, tableSize) - stringsStart;
				std::uint8_t* strings = table + stringsStart;

				auto patchField = [&](std::size_t fieldOffset)
				{
					if (fieldOffset >= formattedLength || stringsSize < 2)
					{
						return;
					}
					const unsigned int index = table[offset + fieldOffset];
					std::size_t strStart = 0;
					std::size_t strEnd = 0;
					if (find_string(strings, stringsSize, index, strStart, strEnd)
						&& strEnd - strStart >= serial.size())
					{
						std::memcpy(strings + strStart, serial.data(), serial.size());
						std::memset(strings + strStart + serial.size(), 0, strEnd - strStart - serial.size());
					}
					else
					{
						replace_string(strings, stringsSize, index, serial);
					}
				};

				if (header->type == 1) // System Information
				{
					patchField(0x07); // SerialNumber
					if (formattedLength >= 0x18)
					{
						overwrite_uuid(table + offset + 0x08, flag);
					}
					if (formattedLength >= 0x1A)
					{
						patchField(0x19); // SKUNumber
					}
				}
				else if (header->type == 2) // Baseboard Information
				{
					if (formattedLength >= 0x08)
					{
						patchField(0x07); // SerialNumber
					}
					if (formattedLength >= 0x09)
					{
						patchField(0x08); // AssetTag
					}
				}
				else if (header->type == 3) // Chassis Information
				{
					if (formattedLength >= 0x08)
					{
						patchField(0x07); // SerialNumber
					}
					if (formattedLength >= 0x09)
					{
						patchField(0x08); // AssetTag
					}
				}

				const std::size_t next = std::min(stringsEnd + 2, tableSize);
				if (next <= offset)
				{
					break;
				}
				offset = next;
			}
		}

		template <auto Trampoline>
		UINT WINAPI get_system_firmware_table(DWORD signature, DWORD tableId, PVOID buffer, DWORD bufferSize)
		{
			const UINT result = Trampoline(signature, tableId, buffer, bufferSize);
			if (signature == RSMB_SIGNATURE && buffer && result > 0
			    && result <= bufferSize && result >= sizeof(SmbiosHeader))
			{
				virtualize_smbios(static_cast<std::uint8_t*>(buffer), result);
			}
			return result;
		}
	}

	void hook_hardware()
	{
		constexpr auto KERNEL32_LIB_NAME = utils::make_literal_name<L"kernel32.dll">();
		// sysinfoapi.h 在 WIN32_LEAN_AND_MEAN 下未随 windows.h 引入，这里直接给出函数类型
		using GetSystemFirmwareTableProc = UINT(WINAPI)(DWORD, DWORD, PVOID, DWORD);

		create_hook_by_func_type<KERNEL32_LIB_NAME, utils::make_literal_name<"GetSystemFirmwareTableA">(),
		                         GetSystemFirmwareTableProc>().setHookFromGetter([&](auto trampolineConst)
		{
			return HookInfo{&get_system_firmware_table<trampolineConst.value>};
		});
		create_hook_by_func_type<KERNEL32_LIB_NAME, utils::make_literal_name<"GetSystemFirmwareTableW">(),
		                         GetSystemFirmwareTableProc>().setHookFromGetter([&](auto trampolineConst)
		{
			return HookInfo{&get_system_firmware_table<trampolineConst.value>};
		});
	}
}
