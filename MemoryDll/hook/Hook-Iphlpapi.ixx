export module Hook:Iphlpapi;

import "sys_defs.h";
import std;
import :Core;
import GlobalData;

namespace hook
{
	namespace
	{
		std::string derive_adapter_guid()
		{
			const std::uint64_t flag = global::Data::get().envFlag();
			const std::uint32_t d1 = static_cast<std::uint32_t>(flag ^ 0x9E3779B9u);
			const std::uint16_t d2 = static_cast<std::uint16_t>((flag >> 32) ^ 0x85EBu);
			const std::uint16_t d3 = static_cast<std::uint16_t>((flag >> 48) | 0x4000u);
			const std::uint16_t d4 = static_cast<std::uint16_t>(((flag >> 16) ^ (flag >> 40)) | 0x8000u);
			const std::uint32_t d5 = static_cast<std::uint32_t>(flag ^ (flag >> 29) ^ 0xC2B2AE35u);
			const std::uint16_t d6 = static_cast<std::uint16_t>((flag >> 8) ^ 0x27D4u);
			return std::format("{{{:08X}-{:04X}-{:04X}-{:04X}-{:08X}{:04X}}}", d1, d2, d3, d4, d5, d6);
		}

		// 在原字符串长度内前置环境标记，绝不越界破坏相邻字符串
		void tag_name_a(char* buffer, std::string_view prefix)
		{
			if (!buffer)
			{
				return;
			}
			const std::size_t length = std::strlen(buffer);
			if (length == 0)
			{
				return;
			}
			const std::string tagged = std::format("{} {}", prefix, std::string_view{buffer, length});
			const std::size_t keep = std::min(tagged.size(), length);
			std::memcpy(buffer, tagged.data(), keep);
			buffer[keep] = '\0';
		}

		void tag_name_w(wchar_t* buffer, std::wstring_view prefix)
		{
			if (!buffer)
			{
				return;
			}
			const std::size_t length = std::wcslen(buffer);
			if (length == 0)
			{
				return;
			}
			const std::wstring tagged = std::format(L"{} {}", prefix, std::wstring_view{buffer, length});
			const std::size_t keep = std::min(tagged.size(), length);
			std::memcpy(buffer, tagged.data(), keep * sizeof(wchar_t));
			buffer[keep] = L'\0';
		}

		void patch_adapter_name(char* buffer, std::string_view guid)
		{
			if (!buffer)
			{
				return;
			}
			const std::size_t length = std::strlen(buffer);
			if (length == 0)
			{
				return;
			}
			const std::size_t keep = std::min(guid.size(), length);
			std::memcpy(buffer, guid.data(), keep);
			buffer[keep] = '\0';
		}
	}

	template <auto Trampoline>
	ULONG WINAPI GetAdaptersInfo(_Out_writes_bytes_opt_(*SizePointer) PIP_ADAPTER_INFO AdapterInfo, _Inout_ PULONG SizePointer)
	{
		const ULONG result = Trampoline(AdapterInfo, SizePointer);
		if (result == ERROR_SUCCESS)
		{
			const bool patchNames = std::getenv("2BOX_DISABLE_NEW_HOOKS") == nullptr;
			const std::string guid = patchNames ? derive_adapter_guid() : std::string{};
			const std::string tag = patchNames ? std::format("2Box:{}", global::Data::get().envFlagNameA()) : std::string{};
			PIP_ADAPTER_INFO pCurrAddresses = AdapterInfo;
			while (pCurrAddresses)
			{
				if (pCurrAddresses->AddressLength != 0)
				{
					BYTE address[MAX_ADAPTER_ADDRESS_LENGTH]{};
					const std::uint64_t flag = global::Data::get().envFlag();
					static_assert(sizeof(address) == sizeof(flag));
					static_assert(sizeof(pCurrAddresses->Address) == sizeof(flag));
					const UINT length = std::min(pCurrAddresses->AddressLength, static_cast<UINT>(sizeof(address)));
					memcpy(address, &flag, length);

					for (UINT i = 0; i < length; ++i)
					{
						pCurrAddresses->Address[i] += address[i];
					}
				}
				if (patchNames)
				{
					patch_adapter_name(pCurrAddresses->AdapterName, guid);
					tag_name_a(pCurrAddresses->Description, tag);
				}

				pCurrAddresses = pCurrAddresses->Next;
			}
		}
		return result;
	}

	template <auto Trampoline>
	ULONG WINAPI GetAdaptersAddresses(_In_ ULONG Family, _In_ ULONG Flags, _Reserved_ PVOID Reserved,
	                                  _Out_writes_bytes_opt_(*SizePointer) PIP_ADAPTER_ADDRESSES AdapterAddresses, _Inout_ PULONG SizePointer)
	{
		const ULONG result = Trampoline(Family, Flags, Reserved, AdapterAddresses, SizePointer);
		if (result == ERROR_SUCCESS)
		{
			const bool patchNames = std::getenv("2BOX_DISABLE_NEW_HOOKS") == nullptr;
			const std::string guid = patchNames ? derive_adapter_guid() : std::string{};
			const std::wstring tagW = patchNames ? std::format(L"2Box:{}", global::Data::get().envFlagName()) : std::wstring{};
			PIP_ADAPTER_ADDRESSES pCurrAddresses = AdapterAddresses;
			while (pCurrAddresses)
			{
				if (pCurrAddresses->PhysicalAddressLength != 0)
				{
					BYTE physicalAddress[MAX_ADAPTER_ADDRESS_LENGTH]{};
					const std::uint64_t flag = global::Data::get().envFlag();
					static_assert(sizeof(physicalAddress) == sizeof(flag));
					static_assert(sizeof(pCurrAddresses->PhysicalAddress) == sizeof(flag));
					const ULONG length = std::min(pCurrAddresses->PhysicalAddressLength, static_cast<ULONG>(sizeof(physicalAddress)));
					memcpy(physicalAddress, &flag, length);

					for (UINT i = 0; i < length; ++i)
					{
						pCurrAddresses->PhysicalAddress[i] += physicalAddress[i];
					}
				}
				if (patchNames)
				{
					patch_adapter_name(pCurrAddresses->AdapterName, guid);
					tag_name_w(pCurrAddresses->FriendlyName, tagW);
					tag_name_w(pCurrAddresses->Description, tagW);
				}

				pCurrAddresses = pCurrAddresses->Next;
			}
		}
		return result;
	}

	void hook_iphlpapi()
	{
		constexpr auto IPHLPAPI_LIB_NAME = utils::make_literal_name<L"iphlpapi.dll">();

		create_hook_by_func_type<IPHLPAPI_LIB_NAME, utils::make_literal_name<"GetAdaptersInfo">(), decltype(::GetAdaptersInfo)>().setHookFromGetter([&](auto trampolineConst)
		{
			return HookInfo{&GetAdaptersInfo<trampolineConst.value>};
		});
		create_hook_by_func_type<IPHLPAPI_LIB_NAME, utils::make_literal_name<"GetAdaptersAddresses">(), decltype(::GetAdaptersAddresses)>().setHookFromGetter([&](auto trampolineConst)
		{
			return HookInfo{&GetAdaptersAddresses<trampolineConst.value>};
		});
	}
}
