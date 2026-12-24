export module Hook:All;

import :Core;
import :Ntdll;
import :Kernel32;
import :Advapi32;
import :Shell32;
import :User32;
import :Ole32;
import :Iphlpapi;
import :Netapi32;
import :Cpuid;
import :Hardware;
import std;

namespace hook
{
	export void hook_all()
	{
		const bool disableNewHooks = std::getenv("2BOX_DISABLE_NEW_HOOKS") != nullptr;
		hook_ntdll();
		hook_kernel32();
		hook_advapi32();
		hook_shell32();
		hook_user32();
		hook_ole32();
		hook_iphlpapi();
		hook_netapi32();
		if (!disableNewHooks)
		{
			hook_hardware();
		}
		
		HookManager::instance().installAll();
		if (!disableNewHooks)
		{
			// 必须在 Detours 生成跳板之后打补丁，避免跳板复制进已改写的 INT3 字节
			hook_cpuid();
		}
	}
}
