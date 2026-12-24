<#
.SYNOPSIS
    2Box 环境硬件标识验证脚本。

.DESCRIPTION
    直接调用各硬件指纹读取 API，输出当前进程所在环境看到的值，并给出一份
    组合指纹（SHA256）。在两个不同环境中各运行一次，对比输出即可确认隔离是否生效。

    必须在被 2Box 注入的进程内运行，例如：
      2Box-cli.exe powershell.exe -NoProfile -ExecutionPolicy Bypass -File "D:\...\DevTools\verify_env.ps1"

    或在某个环境里启动 PowerShell 后执行：
      .\verify_env.ps1 | Tee-Object -FilePath env_A.txt

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\verify_env.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File .\verify_env.ps1 -Json
#>
param(
    [switch]$Json
)

$ErrorActionPreference = 'Stop'

$csharp = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class TwoBoxEnvProbe
{
    private const uint RSMB = 0x42534D52; // 'RSMB'
    private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;
    private const uint PropertyStandardQuery = 0;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetSystemFirmwareTable(uint provider, uint tableId, IntPtr buffer, uint bufferSize);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool GetVolumeInformationW(string root, StringBuilder volumeName, uint volumeNameSize,
        out uint serial, out uint maxComponent, out uint flags, StringBuilder fsName, uint fsNameSize);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool GetVolumeNameForVolumeMountPointW(string mount, StringBuilder volumeName, uint length);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetFileInformationByHandle(IntPtr hFile, out ByHandleFileInformation info);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(IntPtr hDevice, uint code, IntPtr inBuffer, uint inSize,
        IntPtr outBuffer, uint outSize, out uint bytesReturned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);

    [StructLayout(LayoutKind.Sequential)]
    public struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public uint CreationTimeLow, CreationTimeHigh;
        public uint LastAccessTimeLow, LastAccessTimeHigh;
        public uint LastWriteTimeLow, LastWriteTimeHigh;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh, FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh, FileIndexLow;
    }

    private static string ReadAsciiZ(byte[] data, int offset)
    {
        if (offset < 0 || offset >= data.Length) return "";
        int end = offset;
        while (end < data.Length && data[end] != 0) end++;
        return Encoding.ASCII.GetString(data, offset, end - offset);
    }

    private static string SmbiosString(byte[] data, int start, int end, int index)
    {
        if (index <= 0) return "";
        int current = 0;
        int pos = start;
        while (pos < end && data[pos] != 0)
        {
            current++;
            int begin = pos;
            while (pos < end && data[pos] != 0) pos++;
            if (current == index) return Encoding.ASCII.GetString(data, begin, pos - begin);
            pos++;
        }
        return "";
    }

    public static Dictionary<string, string> Smbios()
    {
        var result = new Dictionary<string, string>();
        uint size = GetSystemFirmwareTable(RSMB, 0, IntPtr.Zero, 0);
        if (size == 0 || size > 32 * 1024 * 1024)
        {
            result["SMBIOS"] = "<unavailable>";
            return result;
        }
        IntPtr mem = Marshal.AllocHGlobal((int)size);
        byte[] data;
        try
        {
            uint written = GetSystemFirmwareTable(RSMB, 0, mem, size);
            if (written == 0 || written > size)
            {
                result["SMBIOS"] = "<failed>";
                return result;
            }
            data = new byte[written];
            Marshal.Copy(mem, data, 0, (int)written);
        }
        finally
        {
            Marshal.FreeHGlobal(mem);
        }

        int tableStart = 0;
        int tableEnd = data.Length;
        if (data.Length >= 23 && Encoding.ASCII.GetString(data, 0, 5) == "_SM3_")
        {
            int len = data[12] | (data[13] << 8) | (data[14] << 16);
            ulong addr = BitConverter.ToUInt64(data, 15);
            if (addr <= (ulong)data.Length && len > 0 && len <= data.Length - (int)addr)
            {
                tableStart = (int)addr;
                tableEnd = tableStart + len;
            }
        }
        else if (data.Length >= 31 && Encoding.ASCII.GetString(data, 0, 4) == "_SM_")
        {
            int len = BitConverter.ToUInt16(data, 22);
            uint addr = BitConverter.ToUInt32(data, 24);
            if (addr <= (ulong)data.Length && len > 0 && len <= data.Length - (int)addr)
            {
                tableStart = (int)addr;
                tableEnd = tableStart + len;
            }
        }

        int offset = tableStart;
        while (offset + 4 <= tableEnd)
        {
            byte type = data[offset];
            int formattedLength = data[offset + 1];
            if (type == 127 || formattedLength < 4 || offset + formattedLength > tableEnd) break;

            int stringsStart = offset + formattedLength;
            int stringsEnd = stringsStart;
            while (stringsEnd + 1 < tableEnd && !(data[stringsEnd] == 0 && data[stringsEnd + 1] == 0)) stringsEnd++;
            int stringsLimit = Math.Min(stringsEnd + 2, tableEnd);

            if (type == 0 && formattedLength >= 6)
                result["BIOS Version"] = SmbiosString(data, stringsStart, stringsLimit, data[offset + 5]);
            else if (type == 1 && formattedLength >= 8)
            {
                result["System SerialNumber"] = SmbiosString(data, stringsStart, stringsLimit, data[offset + 7]);
                if (formattedLength >= 24)
                {
                    byte[] uuid = new byte[16];
                    Array.Copy(data, offset + 8, uuid, 0, 16);
                    result["System UUID"] = BitConverter.ToString(uuid).Replace("-", "");
                }
                if (formattedLength >= 26)
                    result["System SKU"] = SmbiosString(data, stringsStart, stringsLimit, data[offset + 25]);
            }
            else if (type == 2 && formattedLength >= 8)
            {
                result["BaseBoard SerialNumber"] = SmbiosString(data, stringsStart, stringsLimit, data[offset + 7]);
                if (formattedLength >= 9)
                    result["BaseBoard AssetTag"] = SmbiosString(data, stringsStart, stringsLimit, data[offset + 8]);
            }
            else if (type == 3 && formattedLength >= 8)
            {
                result["Chassis SerialNumber"] = SmbiosString(data, stringsStart, stringsLimit, data[offset + 7]);
            }

            int next = Math.Min(stringsEnd + 2, tableEnd);
            if (next <= offset) break;
            offset = next;
        }
        return result;
    }

    public static string DiskSerial(string devicePath)
    {
        IntPtr h = CreateFileW(devicePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return "<unavailable>";
        try
        {
            byte[] inBuf = new byte[12]; // sizeof(STORAGE_PROPERTY_QUERY)
            BitConverter.GetBytes((uint)0).CopyTo(inBuf, 0);   // StorageDeviceProperty
            BitConverter.GetBytes(PropertyStandardQuery).CopyTo(inBuf, 4);
            byte[] outBuf = new byte[4096];
            IntPtr pIn = Marshal.AllocHGlobal(inBuf.Length);
            IntPtr pOut = Marshal.AllocHGlobal(outBuf.Length);
            try
            {
                Marshal.Copy(inBuf, 0, pIn, inBuf.Length);
                uint returned;
                if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, pIn, (uint)inBuf.Length,
                        pOut, (uint)outBuf.Length, out returned, IntPtr.Zero) || returned < 40)
                    return "<unavailable>";
                Marshal.Copy(pOut, outBuf, 0, (int)returned);
                int productOffset = BitConverter.ToInt32(outBuf, 20);
                int serialOffset = BitConverter.ToInt32(outBuf, 28);
                string product = productOffset > 0 ? ReadAsciiZ(outBuf, productOffset >= 40 ? productOffset : 40 + productOffset) : "";
                string serial = serialOffset > 0 ? ReadAsciiZ(outBuf, serialOffset >= 40 ? serialOffset : 40 + serialOffset) : "";
                return "Product=" + product + " | Serial=" + serial;
            }
            finally
            {
                Marshal.FreeHGlobal(pIn);
                Marshal.FreeHGlobal(pOut);
            }
        }
        finally
        {
            CloseHandle(h);
        }
    }

    public static string VolumeInfo(string root)
    {
        StringBuilder name = new StringBuilder(260);
        StringBuilder fs = new StringBuilder(260);
        uint serial, maxComp, flags;
        if (!GetVolumeInformationW(root, name, (uint)name.Capacity, out serial,
                out maxComp, out flags, fs, (uint)fs.Capacity))
            return "<unavailable>";
        return string.Format("Serial={0:X8} | Label={1} | FS={2}", serial, name, fs);
    }

    public static string VolumeGuid(string mount)
    {
        StringBuilder volume = new StringBuilder(260);
        if (!GetVolumeNameForVolumeMountPointW(mount, volume, (uint)volume.Capacity))
            return "<unavailable>";
        return volume.ToString();
    }

    public static string FileVolumeSerial(string filePath)
    {
        IntPtr h = CreateFileW(filePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return "<unavailable>";
        try
        {
            ByHandleFileInformation info;
            if (!GetFileInformationByHandle(h, out info)) return "<unavailable>";
            return string.Format("{0:X8}", info.VolumeSerialNumber);
        }
        finally
        {
            CloseHandle(h);
        }
    }
}
'@

Add-Type -TypeDefinition $csharp -Language CSharp

$results = [System.Collections.Generic.List[object]]::new()
function Add-Item([string]$Name, [string]$Value) {
    $results.Add([pscustomobject]@{ Item = $Name; Value = $Value })
}

Add-Item 'ProcessId' "$PID"
Add-Item 'ProcessName' ((Get-Process -Id $PID).ProcessName)

# 1. MachineGuid
try {
    $guid = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid' -ErrorAction Stop).MachineGuid
    Add-Item 'MachineGuid' "$guid"
} catch {
    Add-Item 'MachineGuid' "<unavailable: $($_.Exception.Message)>"
}

# 2. SMBIOS / 主板 BIOS
foreach ($kv in [TwoBoxEnvProbe]::Smbios().GetEnumerator() | Sort-Object Key) {
    Add-Item $kv.Key "$($kv.Value)"
}

# 3. WMI 通道（2Box 会阻断 CLSID_WbemLocator，此项应显示失败）
try {
    $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
    Add-Item 'WMI Win32_BIOS.SerialNumber' "$($bios.SerialNumber)"
} catch {
    Add-Item 'WMI Win32_BIOS.SerialNumber' '<BLOCKED>'
}

# 4. 硬盘序列号 / 型号
Add-Item 'Disk PhysicalDrive0' ([TwoBoxEnvProbe]::DiskSerial('\\.\PhysicalDrive0'))

# 5. 卷序列号 / 卷 GUID
$systemDrive = $env:SystemDrive
if (-not $systemDrive) { $systemDrive = 'C:' }
$root = "$systemDrive\"
Add-Item "Volume $root Info" ([TwoBoxEnvProbe]::VolumeInfo($root))
Add-Item "Volume $root GUID" ([TwoBoxEnvProbe]::VolumeGuid($root))
$sampleFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
if (-not (Test-Path $sampleFile)) { $sampleFile = $PSCommandPath }
Add-Item 'Volume Serial By FileHandle' ([TwoBoxEnvProbe]::FileVolumeSerial($sampleFile))

# 6. 网卡 GUID / 名称 / 描述 / MAC（.NET 内部调用 GetAdaptersAddresses）
try {
    $adapters = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    $i = 0
    foreach ($adapter in $adapters) {
        if ($adapter.NetworkInterfaceType -eq 'Loopback') { continue }
        $mac = ($adapter.GetPhysicalAddress().ToString())
        Add-Item "Adapter[$i].Id" "$($adapter.Id)"
        Add-Item "Adapter[$i].Name" "$($adapter.Name)"
        Add-Item "Adapter[$i].Description" "$($adapter.Description)"
        Add-Item "Adapter[$i].MAC" "$mac"
        $i++
    }
} catch {
    Add-Item 'Adapters' "<unavailable: $($_.Exception.Message)>"
}

# 7. CPUID 品牌串（系统启动时缓存值，仅作真实硬件对照；实时 CPUID 请用 CPU-Z 等工具验证）
try {
    $cpu = (Get-ItemProperty -Path 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -Name 'ProcessorNameString' -ErrorAction Stop).ProcessorNameString
    Add-Item 'CPU Registry ProcessorNameString (raw)' "$($cpu.Trim())"
} catch {
    Add-Item 'CPU Registry ProcessorNameString (raw)' '<unavailable>'
}

# 组合指纹（排除与进程相关的行，便于跨环境比对）
$fingerprintSource = ($results | Where-Object { $_.Item -notin @('ProcessId', 'ProcessName') } |
    ForEach-Object { "$($_.Item)=$($_.Value)" }) -join "`n"
$sha = [System.Security.Cryptography.SHA256]::Create()
$hash = -join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($fingerprintSource)) | ForEach-Object { $_.ToString('x2') })
Add-Item 'Fingerprint(SHA256)' $hash

if ($Json) {
    $results | ConvertTo-Json -Depth 3
} else {
    $width = ($results | Measure-Object -Property Item -Maximum).Maximum.Length
    $format = '{0,-' + $width + '} : {1}'
    foreach ($row in $results) {
        $format -f $row.Item, $row.Value
    }
}
