module;
#include <intrin.h>
export module Hook:Cpuid;

import "sys_defs.h";
import std;
import :Core;
import GlobalData;

namespace hook
{
	namespace
	{
		constexpr std::uint8_t CPUID_OP1 = 0x0F;
		constexpr std::uint8_t CPUID_OP2 = 0xA2;
		constexpr std::uint8_t INT3_OP = 0xCC;
		constexpr std::uint8_t NOP_OP = 0x90;
		constexpr ULONG LDR_DLL_NOTIFICATION_REASON_LOADED = 1;
		constexpr const char* DISABLE_ENV_NAME = "2BOX_DISABLE_CPUID";

		void log_diag(std::string_view message)
		{
			const std::wstring path = std::format(L"{}\\2box_cpuid.log", global::Data::get().rootPath());
			const HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA,
			                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
			                                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
			if (file == INVALID_HANDLE_VALUE)
			{
				return;
			}
			DWORD written = 0;
			WriteFile(file, message.data(), static_cast<DWORD>(message.size()), &written, nullptr);
			CloseHandle(file);
		}

		struct LdrDllNotificationData
		{
			ULONG Flags;
			struct
			{
				UNICODE_STRING* FullDllName;
				UNICODE_STRING* BaseDllName;
				PVOID DllBase;
				ULONG SizeOfImage;
			} Loaded;
		};

		// winternl.h 中的 _PEB / _LDR_DATA_TABLE_ENTRY 是精简版，缺少 InLoadOrderLinks 与 SizeOfImage，
		// 这里按 Windows 实际布局定义最小结构，字段对齐由 std::uintptr_t 在 x86/x64 下自动保证
		struct MyPebLdrData;
		struct MyPeb
		{
			std::uint8_t reserved1[2];
			std::uint8_t beingDebugged;
			std::uint8_t reserved2[1];
			std::uintptr_t reserved3[2];
			MyPebLdrData* ldr;
		};

		struct MyPebLdrData
		{
			ULONG length;
			BOOLEAN initialized;
			std::uintptr_t ssHandle;
			LIST_ENTRY inLoadOrderModuleList;
			LIST_ENTRY inMemoryOrderModuleList;
			LIST_ENTRY inInitializationOrderModuleList;
		};

		struct MyLdrDataTableEntry
		{
			LIST_ENTRY inLoadOrderLinks;
			LIST_ENTRY inMemoryOrderLinks;
			LIST_ENTRY inInitializationOrderLinks;
			PVOID dllBase;
			PVOID entryPoint;
			ULONG sizeOfImage;
		};

		class CpuidHookManager
		{
		public:
			static CpuidHookManager& instance()
			{
				static CpuidHookManager manager;
				return manager;
			}

			void install()
			{
				if (std::getenv(DISABLE_ENV_NAME) != nullptr)
				{
					log_diag("CPUID hook disabled by env\n");
					return;
				}
				const global::Data& data = global::Data::get();
				m_envFlag = data.envFlag();

				HMODULE hSelf = nullptr;
				if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
				                       reinterpret_cast<LPCSTR>(&CpuidHookManager::selfAnchor), &hSelf))
				{
					getModuleRange(hSelf, m_selfBase, m_selfSize);
				}
				// ntdll 是 VEH 内部锁等运行时代码的所在地，跳过以避免异常处理期间重入
				getModuleRange(GetModuleHandleW(L"ntdll.dll"), m_ntdllBase, m_ntdllSize);

				initializeBrand();

				m_vehHandle = AddVectoredExceptionHandler(1, &CpuidHookManager::vectoredHandler);
				if (!m_vehHandle)
				{
					return;
				}

				registerDllNotification();
				safePatchAllLoadedModules(*this);
				log_diag(std::format("CPUID hook installed, envFlag={:016X}, patched={}\n", m_envFlag, m_patched.size()));
			}

		private:
			CpuidHookManager() = default;
			static void selfAnchor() noexcept {}

			CpuidHookManager(const CpuidHookManager&) = delete;
			CpuidHookManager& operator=(const CpuidHookManager&) = delete;

			static void getModuleRange(HMODULE hModule, std::uintptr_t& base, std::size_t& size) noexcept
			{
				base = 0;
				size = 0;
				if (!hModule)
				{
					return;
				}
				const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hModule);
				if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
				{
					return;
				}
				const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const char*>(hModule) + dos->e_lfanew);
				if (nt->Signature != IMAGE_NT_SIGNATURE)
				{
					return;
				}
				base = reinterpret_cast<std::uintptr_t>(hModule);
				size = nt->OptionalHeader.SizeOfImage;
			}

			void initializeBrand()
			{
				int regs[4]{};
				__cpuidex(regs, 0x80000000, 0);
				if (static_cast<std::uint32_t>(regs[0]) < 0x80000004)
				{
					return;
				}

				char realBrand[49]{};
				for (unsigned int leaf = 0x80000002; leaf <= 0x80000004; ++leaf)
				{
					__cpuidex(regs, static_cast<int>(leaf), 0);
					std::memcpy(realBrand + (leaf - 0x80000002) * 16, regs, 16);
				}
				realBrand[48] = '\0';
				const std::string_view real{realBrand};

				char newBrand[48];
				std::memset(newBrand, ' ', sizeof(newBrand));

				const std::string prefix = std::format("2Box-{}", global::Data::get().envFlagNameA());
				const std::size_t prefixLen = std::min(prefix.size(), sizeof(newBrand));
				std::memcpy(newBrand, prefix.data(), prefixLen);

				std::size_t start = 0;
				while (start < real.size() && real[start] == ' ')
				{
					++start;
				}
				if (prefixLen < sizeof(newBrand) && start < real.size())
				{
					const std::size_t copyLen = std::min(real.size() - start, sizeof(newBrand) - prefixLen - 1);
					std::memcpy(newBrand + prefixLen, real.data() + start, copyLen);
				}
				if (prefixLen < sizeof(newBrand))
				{
					newBrand[prefixLen] = '\0';
				}

				for (std::size_t i = 0; i < 12; ++i)
				{
					std::uint32_t value = 0;
					std::memcpy(&value, newBrand + i * 4, 4);
					m_brandRegs[i] = value;
				}
				m_hasBrand = true;
			}

			void registerDllNotification()
			{
				using Fn = NTSTATUS (NTAPI*)(ULONG, PVOID, PVOID, PVOID*);
				const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
				if (!ntdll)
				{
					return;
				}
				const auto fn = reinterpret_cast<Fn>(GetProcAddress(ntdll, "LdrRegisterDllNotification"));
				if (fn)
				{
					fn(0, &CpuidHookManager::dllNotificationCallback, this, &m_dllNotifyCookie);
				}
			}

			static void CALLBACK dllNotificationCallback(ULONG reason, PVOID notificationData, PVOID context)
			{
				if (reason != LDR_DLL_NOTIFICATION_REASON_LOADED || !notificationData)
				{
					return;
				}
				const auto* info = static_cast<const LdrDllNotificationData*>(notificationData);
				if (!info->Loaded.DllBase || !info->Loaded.SizeOfImage)
				{
					return;
				}
				safePatchModule(*static_cast<CpuidHookManager*>(context),
				                static_cast<const std::uint8_t*>(info->Loaded.DllBase), info->Loaded.SizeOfImage);
			}

			static LONG CALLBACK vectoredHandler(PEXCEPTION_POINTERS exceptionInfo)
			{
				return instance().handleException(exceptionInfo);
			}

			LONG handleException(PEXCEPTION_POINTERS exceptionInfo) noexcept
			{
				if (!exceptionInfo || !exceptionInfo->ExceptionRecord || !exceptionInfo->ContextRecord
					|| exceptionInfo->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT)
				{
					return EXCEPTION_CONTINUE_SEARCH;
				}

				const auto address = reinterpret_cast<std::uintptr_t>(exceptionInfo->ExceptionRecord->ExceptionAddress);
				CONTEXT* ctx = exceptionInfo->ContextRecord;
				try
				{
					AcquireSRWLockShared(&m_lock);
					const bool isPatched = m_patched.contains(address);
					ReleaseSRWLockShared(&m_lock);
					if (!isPatched)
					{
						return EXCEPTION_CONTINUE_SEARCH;
					}

#ifdef _WIN64
					const unsigned int leaf = static_cast<unsigned int>(ctx->Rax);
					const unsigned int subleaf = static_cast<unsigned int>(ctx->Rcx);
#else
					const unsigned int leaf = static_cast<unsigned int>(ctx->Eax);
					const unsigned int subleaf = static_cast<unsigned int>(ctx->Ecx);
#endif

					int regs[4]{};
					__cpuidex(regs, static_cast<int>(leaf), static_cast<int>(subleaf));
					applyEnv(leaf, subleaf, regs);

#ifdef _WIN64
					// CPUID 只写低 32 位，x64 下写入 64 位寄存器会自动零扩展高位
					ctx->Rax = static_cast<DWORD64>(static_cast<DWORD>(regs[0]));
					ctx->Rbx = static_cast<DWORD64>(static_cast<DWORD>(regs[1]));
					ctx->Rcx = static_cast<DWORD64>(static_cast<DWORD>(regs[2]));
					ctx->Rdx = static_cast<DWORD64>(static_cast<DWORD>(regs[3]));
#else
					ctx->Eax = static_cast<DWORD>(regs[0]);
					ctx->Ebx = static_cast<DWORD>(regs[1]);
					ctx->Ecx = static_cast<DWORD>(regs[2]);
					ctx->Edx = static_cast<DWORD>(regs[3]);
#endif
					const unsigned int count = m_emulateCount.fetch_add(1, std::memory_order_relaxed);
					if (count < 3)
					{
						log_diag(std::format("CPUID emulated leaf=0x{:08X} subleaf=0x{:08X} at 0x{:X}\n",
						                     leaf, subleaf, address));
					}
				}
				catch (...)
				{
					// 绝不因 VEH 内部异常导致目标进程 terminate
				}
#ifdef _WIN64
				ctx->Rip = address + 2;
#else
				ctx->Eip = static_cast<DWORD>(address + 2);
#endif
				return EXCEPTION_CONTINUE_EXECUTION;
			}

			void applyEnv(unsigned int leaf, unsigned int /*subleaf*/, int (&regs)[4]) const noexcept
			{
				std::uint32_t a = static_cast<std::uint32_t>(regs[0]);
				std::uint32_t b = static_cast<std::uint32_t>(regs[1]);
				std::uint32_t c = static_cast<std::uint32_t>(regs[2]);
				std::uint32_t d = static_cast<std::uint32_t>(regs[3]);

				if (leaf >= 0x80000002 && leaf <= 0x80000004)
				{
					if (m_hasBrand)
					{
						const std::size_t index = static_cast<std::size_t>(leaf - 0x80000002) * 4;
						a = m_brandRegs[index];
						b = m_brandRegs[index + 1];
						c = m_brandRegs[index + 2];
						d = m_brandRegs[index + 3];
					}
				}
				else if (leaf == 1)
				{
					// 只扰动 stepping 与 Initial APIC ID，不动特性位，避免影响 CPU 特性检测
					a ^= static_cast<std::uint32_t>(m_envFlag & 0xF);
					b ^= static_cast<std::uint32_t>(m_envFlag & 0xFF) << 24;
				}
				else if (leaf == 0xB)
				{
					// x2APIC ID
					d ^= static_cast<std::uint32_t>(m_envFlag & 0xFFFF);
				}

				regs[0] = static_cast<int>(a);
				regs[1] = static_cast<int>(b);
				regs[2] = static_cast<int>(c);
				regs[3] = static_cast<int>(d);
			}

			static void safePatchAllLoadedModules(CpuidHookManager& self) noexcept
			{
				__try
				{
					self.patchAllLoadedModules();
				}
				__except (EXCEPTION_EXECUTE_HANDLER)
				{
					log_diag("SEH in patchAllLoadedModules\n");
				}
			}

			static void safePatchModule(CpuidHookManager& self, const std::uint8_t* base, std::size_t imageSize) noexcept
			{
				__try
				{
					self.patchModule(base, imageSize);
				}
				__except (EXCEPTION_EXECUTE_HANDLER)
				{
					log_diag("SEH in patchModule\n");
				}
			}

			void patchAllLoadedModules()
			{
#ifdef _WIN64
				const auto* peb = reinterpret_cast<const MyPeb*>(__readgsqword(0x60));
#else
				const auto* peb = reinterpret_cast<const MyPeb*>(__readfsdword(0x30));
#endif
				if (!peb || !peb->ldr)
				{
					return;
				}

				const LIST_ENTRY* head = &peb->ldr->inLoadOrderModuleList;
				for (const LIST_ENTRY* entry = head->Flink; entry != head; entry = entry->Flink)
				{
					const auto* ldr = CONTAINING_RECORD(entry, MyLdrDataTableEntry, inLoadOrderLinks);
					if (!ldr->dllBase || !ldr->sizeOfImage)
					{
						continue;
					}
					patchModule(static_cast<const std::uint8_t*>(ldr->dllBase), ldr->sizeOfImage);
				}
			}

			void patchModule(const std::uint8_t* base, std::size_t imageSize)
			{
				if (!base || imageSize < sizeof(IMAGE_DOS_HEADER))
				{
					return;
				}
				const auto moduleBase = reinterpret_cast<std::uintptr_t>(base);
				if ((m_selfSize != 0 && moduleBase >= m_selfBase && moduleBase < m_selfBase + m_selfSize)
					|| (m_ntdllSize != 0 && moduleBase >= m_ntdllBase && moduleBase < m_ntdllBase + m_ntdllSize))
				{
					return;
				}
				const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
				if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0
					|| static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > imageSize)
				{
					return;
				}
				const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
				if (nt->Signature != IMAGE_NT_SIGNATURE)
				{
					return;
				}
				const WORD sectionCount = nt->FileHeader.NumberOfSections;
				const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
					reinterpret_cast<const std::uint8_t*>(&nt->OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader);
				if (reinterpret_cast<const std::uint8_t*>(sections + sectionCount) > base + imageSize)
				{
					return;
				}

				for (WORD i = 0; i < sectionCount; ++i)
				{
					const IMAGE_SECTION_HEADER& section = sections[i];
					if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0
						|| section.VirtualAddress >= imageSize)
					{
						continue;
					}
					const std::size_t limit = imageSize - section.VirtualAddress;
					const std::size_t virtualSize = section.Misc.VirtualSize ? section.Misc.VirtualSize : section.SizeOfRawData;
					const std::size_t sectionSize = std::min(virtualSize, limit);
					if (sectionSize < 2)
					{
						continue;
					}
					patchSection(base + section.VirtualAddress, sectionSize);
				}
			}

			void patchSection(const std::uint8_t* begin, std::size_t size)
			{
				const std::uint8_t* end = begin + size;
				const std::uint8_t* cursor = begin;
				// 在局部零填充缓冲区中反汇编，避免 DetourCopyInstruction 读取越过节尾
				std::uint8_t scratch[16]{};
				while (cursor < end)
				{
					const std::size_t avail = static_cast<std::size_t>(end - cursor);
					const std::size_t copyLen = std::min(avail, sizeof(scratch));
					std::memcpy(scratch, cursor, copyLen);
					if (copyLen < sizeof(scratch))
					{
						std::memset(scratch + copyLen, 0, sizeof(scratch) - copyLen);
					}
					const std::uint8_t* next = static_cast<const std::uint8_t*>(
						DetourCopyInstruction(nullptr, nullptr, scratch, nullptr, nullptr));
					const std::size_t instrLen = next ? static_cast<std::size_t>(next - scratch) : 0;
					if (instrLen == 0 || instrLen > sizeof(scratch) || instrLen > avail)
					{
						break;
					}
					if (instrLen == 2 && cursor[0] == CPUID_OP1 && cursor[1] == CPUID_OP2)
					{
						patchSite(const_cast<std::uint8_t*>(cursor));
					}
					cursor += instrLen;
				}
			}

			void patchSite(std::uint8_t* site) noexcept
			{
				const auto address = reinterpret_cast<std::uintptr_t>(site);
				AcquireSRWLockExclusive(&m_lock);
				bool inserted = false;
				try
				{
					inserted = m_patched.insert(address).second;
				}
				catch (...)
				{
					ReleaseSRWLockExclusive(&m_lock);
					return;
				}
				if (!inserted)
				{
					ReleaseSRWLockExclusive(&m_lock);
					return;
				}

				DWORD oldProtect = 0;
				if (VirtualProtect(site, 2, PAGE_EXECUTE_READWRITE, &oldProtect))
				{
					site[0] = INT3_OP;
					site[1] = NOP_OP;
					DWORD tempProtect = 0;
					VirtualProtect(site, 2, oldProtect, &tempProtect);
					FlushInstructionCache(GetCurrentProcess(), site, 2);
				}
				else
				{
					m_patched.erase(address);
				}
				ReleaseSRWLockExclusive(&m_lock);
			}

			SRWLOCK m_lock{};
			std::unordered_set<std::uintptr_t> m_patched;
			std::atomic<unsigned int> m_emulateCount{0};
			std::array<std::uint32_t, 12> m_brandRegs{};
			std::uint64_t m_envFlag{0};
			std::uintptr_t m_selfBase{0};
			std::size_t m_selfSize{0};
			std::uintptr_t m_ntdllBase{0};
			std::size_t m_ntdllSize{0};
			bool m_hasBrand{false};
			PVOID m_vehHandle{nullptr};
			PVOID m_dllNotifyCookie{nullptr};
		};
	}

	export void hook_cpuid()
	{
		CpuidHookManager::instance().install();
	}
}
