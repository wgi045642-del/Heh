// ============================================================================
//  Venice HWID — ملف واحد: درايفر (kernel) + مُحمِّل (user) في TU واحدة.
//  -DKERNEL_MODE -> spoofer_drv.sys  |  بدون التعريف -> venice.exe (الدرايفر مُضمَّن)
//
//  venice.exe              تثبيت (يشمل preflight)
//  venice.exe --force      تثبيت رغم تحذيرات preflight
//  venice.exe preflight    فحص البيئة فقط
//  venice.exe status       حالة الدرايفر + البصمة الحالية
//  venice.exe restore      إزالة درايفر الثغرة (reboot للرجوع)
// ============================================================================

// ===========================================================================
//                            جزء النواة
// ===========================================================================
#ifdef KERNEL_MODE

#include <ntddk.h>
#include <ntstrsafe.h>

#define TAG      'pSVS'
#define CFG_KEY  L"\\Registry\\Machine\\SOFTWARE\\VeniceSpoof"
#define DEV_NAME L"\\Device\\VeniceSpoof"
#define SYM_NAME L"\\??\\VeniceSpoof"

#define IOCTL_QUERY_PROP     0x2D1400
#define IOCTL_ATA_PT         0x4D004
#define IOCTL_ATA_PT_DIRECT  0x4D014
#define IOCTL_PROTO_CMD      0x2DC140
#define PROP_DEVICE          0
#define PROP_SERIAL          54
#define PROTO_NVME           3
#define SYS_FIRMWARE_TABLE   76
#define IOCTL_REAPPLY        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _CFG {
    WCHAR SystemSerial[64], BoardSerial[64], DiskSerial[64];
    UCHAR SmbiosUuid[16];
    ULONG VolumeSerial;
} CFG;

typedef struct _SDD {
    ULONG Version, Size;
    UCHAR DeviceType, DeviceTypeModifier;
    BOOLEAN RemovableMedia, CommandQueueing;
    ULONG VendorIdOffset, ProductIdOffset, ProductRevisionOffset, SerialNumberOffset;
    ULONG BusType, RawPropertiesLength;
    UCHAR RawDeviceProperties[1];
} SDD, *PSDD;

// ATA_PASS_THROUGH_EX — الحقول حتى AtaFlags تكفي، الحجم 48 بايت
typedef struct _ATA_PT {
    USHORT Length, PathId, TargetId, Lun;
    UCHAR  ReservedAsUchar;
    ULONG  ReservedAsUlong;
    ULONG  DataBufferOffset, DataTransferLength;
    UCHAR  TimeOutValue, Reserved2[3];
    UCHAR  CurrentTaskFile[8], PreviousTaskFile[8];
    UCHAR  AtaFlags, Reserved3[3];
} ATA_PT, *PATA_PT;

typedef struct _PROTO_CMD {
    ULONG Version, Length, ProtocolType, Flags, ReturnStatus, ErrorCode, Info;
    ULONG CommandLength, ErrorInfoLength;
    ULONG DataToDeviceTransferLength, DataFromDeviceTransferLength, TimeOutValue;
    ULONG ErrorInfoOffset, DataToDeviceBufferOffset, DataFromDeviceBufferOffset;
    ULONG CommandSpecific, Reserved0, FixedProtocolReturnData, Reserved1[3];
    ULONG Command[16];
} PROTO_CMD, *PPROTO_CMD;

static CFG            g_Cfg;
static PVOID          g_Base;
static PDEVICE_OBJECT g_Dev;
static PVOID          g_OrigIoctl;
static UINT8          g_SaveQsi[24];  static UINT32 g_LenQsi;  static PVOID g_Qsi, g_TrampQsi;
static UINT8          g_SaveQvif[24]; static UINT32 g_LenQvif; static PVOID g_Qvif, g_TrampQvif;

// ---- فك أطوال التعليمات ----
static UINT32 InsnLen(const UINT8* p)
{
    UINT32 i = 0; BOOLEAN rex = FALSE;
    for (;;) {
        UINT8 b = p[i];
        if (b==0x66||b==0x67||b==0xF0||b==0xF2||b==0xF3||b==0x2E||b==0x36||b==0x3E||b==0x26||b==0x64||b==0x65){i++;continue;}
        if (b >= 0x40 && b <= 0x4F) { i++; rex = TRUE; continue; }
        break;
    }
    UINT8 op = p[i++];
    if (op>=0x50&&op<=0x5F) return i;
    if (op>=0x90&&op<=0x9F) return i;
    if (op>=0x70&&op<=0x7F) return i+1;
    if (op==0xEB) return i+1;
    if (op==0xE8||op==0xE9) return i+4;
    if (op==0x68) return i+4;
    if (op==0x6A) return i+1;
    if (op==0xC2||op==0xCA) return i+2;
    if (op==0xCC||op==0xC3) return i;
    if (op>=0xB0&&op<=0xB7) return i+1;
    if (op>=0xB8&&op<=0xBF) return i+(rex?8:4);

    BOOLEAN modrm = (op<=0x3F)||(op>=0x80&&op<=0x8F)||(op>=0xC0&&op<=0xC1)||
                    (op>=0xD0&&op<=0xD3)||(op>=0xD8&&op<=0xDF)||(op>=0xF6&&op<=0xFF)||
                    op==0x62||op==0x63||(op>=0x69&&op<=0x6B)||(op>=0xC4&&op<=0xC7);
    if (op == 0x0F) {
        UINT8 s = p[i++];
        if (s==0x38||s==0x3A) { i++; modrm = TRUE; }
        else if (s>=0x80&&s<=0x8F) return i+4;
        else modrm = TRUE;
    }
    if (!modrm) return 0;

    UINT8 m = p[i++], mod = m>>6, rm = m&7, reg = (m>>3)&7;
    if (mod != 3) {
        if (rm == 4) { UINT8 sib = p[i++]; if (!mod && (sib&7)==5) i += 4; }
        if (!mod && rm==5) i += 4;
        else if (mod==1) i += 1;
        else if (mod==2) i += 4;
    }
    if (op==0x83||op==0xC6) i += 1;
    else if (op==0x81||op==0xC7||op==0x69||op==0x6B) i += 4;
    else if (op==0xF6&&reg<2) i += 1;
    else if (op==0xF7&&reg<2) i += 4;
    return i;
}

static KIRQL WpOff(VOID){KIRQL i=KeRaiseIrqlToDpcLevel();UINT64 c=__readcr0();__writecr0(c&~0x10000ULL);return i;}
static VOID  WpOn(KIRQL i,UINT64 c){__writecr0(c);KeLowerIrql(i);}

static NTSTATUS BuildTramp(PVOID tgt, UINT8* save, UINT32* len, PVOID* out)
{
    UINT32 need = 0;
    while (need < 14) {
        UINT32 l = InsnLen((UINT8*)tgt + need);
        if (!l || (need += l) > 24) return STATUS_UNSUCCESSFUL;
    }
    RtlCopyMemory(save, tgt, need); *len = need;
    UINT8* t = ExAllocatePoolWithTag(NonPagedPool, need + 16, TAG);
    if (!t) return STATUS_INSUFFICIENT_RESOURCES;
    RtlCopyMemory(t, tgt, need);
    UINT8* p = t + need;
    *p++ = 0xFF; *p++ = 0x25; *(UINT32*)p = 0; p += 4;
    *(UINT64*)p = (UINT64)((UINT8*)tgt + need);
    *out = t;
    return STATUS_SUCCESS;
}

static VOID PatchJump(PVOID tgt, UINT32 len, PVOID dst)
{
    KIRQL i = WpOff(); UINT64 c = __readcr0();
    UINT8* p = tgt;
    *p++ = 0xFF; *p++ = 0x25; *(UINT32*)p = 0; p += 4;
    *(UINT64*)p = (UINT64)dst;
    for (UINT32 k = 14; k < len; k++) ((UINT8*)tgt)[k] = 0x90;
    WpOn(i, c);
}

// ---- SMBIOS ----
static UINT8* NthStr(UINT8* s, UINT8* end, UINT8 idx)
{
    while (s < end && *s) s++;
    while (s < end && !*s) s++;
    for (UINT8 n = 1; n <= idx && s < end; n++) {
        if (n == idx) return s;
        while (s < end && *s) s++;
        while (s < end && !*s) s++;
    }
    return NULL;
}

static VOID PutStr(UINT8* s, UINT8* end, const WCHAR* v)
{
    if (!s || s >= end) return;
    UINT8* e = s; while (e < end && *e) e++;
    SIZE_T avail = (SIZE_T)(e - s); if (!avail) return;
    CHAR tmp[64] = {0};
    ANSI_STRING a = {0}; UNICODE_STRING u;
    a.Buffer = tmp; a.MaximumLength = sizeof(tmp);
    RtlInitUnicodeString(&u, v);
    RtlUnicodeStringToAnsiString(&a, &u, FALSE);
    SIZE_T n = a.Length < avail ? a.Length : avail;
    RtlCopyMemory(s, tmp, n);
    for (SIZE_T k = n; k < avail; k++) s[k] = ' ';
}

static VOID PatchSmbios(PVOID raw, ULONG len)
{
    if (len < 12) return;
    UINT8* b = (UINT8*)raw;
    if (b[0]) return;
    ULONG tlen; RtlCopyMemory(&tlen, b + 4, 4);
    if (tlen < 16 || 8 + tlen > len) return;

    UINT8* p = b + 8, *end = b + 8 + tlen;
    while (p + 4 < end) {
        UINT8 type = p[0], sl = p[1];
        if (sl < 4) break;
        if (type == 1 && sl >= 0x19) {
            RtlCopyMemory(p + 8, g_Cfg.SmbiosUuid, 16);
            PutStr(NthStr(p + sl, end, p[7]), end, g_Cfg.SystemSerial);
        } else if (type == 2 && sl >= 0x0F) {
            PutStr(NthStr(p + sl, end, p[7]), end, g_Cfg.BoardSerial);
        } else if (type == 127) break;
        p += sl;
        while (p < end && !(*p && *(p+1))) p++;
        p += 2;
    }
}

static NTSTATUS HookQsi(ULONG cls, PVOID buf, ULONG len, PULONG ret)
{
    NTSTATUS st = ((NTSTATUS(*)(ULONG,PVOID,ULONG,PULONG))g_TrampQsi)(cls, buf, len, ret);
    if (NT_SUCCESS(st) && cls == SYS_FIRMWARE_TABLE && buf && len >= 12) {
        UINT32 sig; RtlCopyMemory(&sig, buf, 4);
        if (sig == 'BMRS') PatchSmbios(buf, len);
    }
    return st;
}

static NTSTATUS HookQvif(HANDLE f, PIO_STATUS_BLOCK io, PVOID buf, ULONG len, ULONG cls)
{
    NTSTATUS st = ((NTSTATUS(*)(HANDLE,PIO_STATUS_BLOCK,PVOID,ULONG,ULONG))g_TrampQvif)(f, io, buf, len, cls);
    if (NT_SUCCESS(st) && cls == 1 && buf && len >= 0x10)
        *(ULONG*)((UINT8*)buf + 0x0C) = g_Cfg.VolumeSerial;
    return st;
}

// ---- سيريالات التخزين ----
static VOID FillAscii(UCHAR* s, SIZE_T n)
{
    for (SIZE_T k = 0; k < n; k++) s[k] = ' ';
    SIZE_T c = wcslen(g_Cfg.DiskSerial);
    if (c > n) c = n;
    for (SIZE_T k = 0; k < c; k++) s[k] = (UCHAR)g_Cfg.DiskSerial[k];
}

static VOID PatchStorage(PIRP irp, PIO_STACK_LOCATION st)
{
    ULONG code = st->Parameters.DeviceIoControl.IoControlCode;
    ULONG outLen = st->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID sb = irp->AssociatedIrp.SystemBuffer;

    if (code == IOCTL_QUERY_PROP) {
        if (!sb || outLen < 8) return;
        ULONG prop; RtlCopyMemory(&prop, sb, 4);
        if (prop == PROP_DEVICE) {
            PSDD d = (PSDD)sb;
            if (d->SerialNumberOffset && d->SerialNumberOffset < outLen) {
                CHAR* s = (CHAR*)sb + d->SerialNumberOffset;
                SIZE_T m = outLen - d->SerialNumberOffset, n = 0;
                while (n < m && s[n]) n++;
                FillAscii((UCHAR*)s, n);
            }
        } else if (prop == PROP_SERIAL && outLen >= 16) {
            ULONG off; RtlCopyMemory(&off, (UINT8*)sb + 8, 4);
            if (off && off < outLen) {
                CHAR* s = (CHAR*)sb + off;
                SIZE_T m = outLen - off, n = 0;
                while (n < m && s[n]) n++;
                FillAscii((UCHAR*)s, n);
            }
        }
        return;
    }

    // ATA IDENTIFY DEVICE — السيريال في كلمة 10 (الإزاحة 20) داخل بلوك 512
    if (code == IOCTL_ATA_PT || code == IOCTL_ATA_PT_DIRECT) {
        PATA_PT a = (PATA_PT)sb;
        if (!a || a->Length < sizeof(ATA_PT)) return;
        if (!(a->AtaFlags & 0x02)) return;                       // ATA_FLAGS_DATA_IN
        UCHAR cmd = a->CurrentTaskFile[6];
        if (cmd != 0xEC && cmd != 0xA1) return;                  // IDENTIFY DEVICE / PACKET

        UCHAR* data = NULL;
        if (code == IOCTL_ATA_PT_DIRECT) {
            if (!irp->MdlAddress) return;
            data = (UCHAR*)MmGetSystemAddressForMdlSafe(irp->MdlAddress, NormalPagePriority);
        } else {
            if (!a->DataBufferOffset || a->DataBufferOffset + 512 > outLen) return;
            data = (UCHAR*)sb + a->DataBufferOffset;
        }
        if (!data) return;
        FillAscii(data + 20, 20);
        return;
    }

    // NVMe Identify Controller — السيريال في الإزاحة 4 (20 بايت)
    if (code == IOCTL_PROTO_CMD) {
        PPROTO_CMD c = (PPROTO_CMD)sb;
        if (!c || c->ProtocolType != PROTO_NVME) return;
        if (c->Command[0] != 0x06 || c->Command[10] != 1) return;
        if (!c->DataFromDeviceBufferOffset) return;
        if (c->DataFromDeviceBufferOffset + 24 > outLen) return;
        FillAscii((UCHAR*)sb + c->DataFromDeviceBufferOffset + 4, 20);
    }
}

static NTSTATUS HookIoctl(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION st = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS s = ((NTSTATUS(*)(PDEVICE_OBJECT,PIRP))g_OrigIoctl)(dev, irp);
    if (NT_SUCCESS(s)) PatchStorage(irp, st);
    return s;
}

static VOID ReadCfg(VOID)
{
    UNICODE_STRING p; RtlInitUnicodeString(&p, CFG_KEY);
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE h; if (!NT_SUCCESS(ZwOpenKey(&h, KEY_READ, &oa))) return;

    struct { const WCHAR* n; PWSTR dst; PVOID raw; ULONG bytes; ULONG type; } it[] = {
        { L"SystemSerial", g_Cfg.SystemSerial, NULL, sizeof(g_Cfg.SystemSerial), REG_SZ },
        { L"BoardSerial",  g_Cfg.BoardSerial,  NULL, sizeof(g_Cfg.BoardSerial),  REG_SZ },
        { L"DiskSerial",   g_Cfg.DiskSerial,   NULL, sizeof(g_Cfg.DiskSerial),   REG_SZ },
        { L"SmbiosUuid",   NULL, g_Cfg.SmbiosUuid, 16, REG_BINARY },
        { L"VolumeSerial", NULL, &g_Cfg.VolumeSerial, 4, REG_DWORD },
    };
    for (ULONG i = 0; i < RTL_NUMBER_OF(it); i++) {
        UNICODE_STRING n; RtlInitUnicodeString(&n, it[i].n);
        UCHAR buf[128]; ULONG sz = sizeof(buf);
        if (NT_SUCCESS(ZwQueryValueKey(h, &n, KeyValuePartialInformation, buf, sizeof(buf), &sz))) {
            PKEY_VALUE_PARTIAL_INFORMATION k = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
            if (k->Type == it[i].type && k->DataLength)
                RtlCopyMemory(it[i].dst ? it[i].dst : it[i].raw, k->Data, min(k->DataLength, it[i].bytes));
        }
    }
    ZwClose(h);
}

static VOID HideSelf(VOID)
{
    for (PLIST_ENTRY e = PsLoadedModuleList.Flink; e != &PsLoadedModuleList; e = e->Flink) {
        PKLDR_DATA_TABLE_ENTRY m = CONTAINING_RECORD(e, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        if (m->DllBase == g_Base) {
            RemoveEntryList(&m->InLoadOrderLinks);
            RemoveEntryList(&m->InMemoryOrderLinks);
            RemoveEntryList(&m->InInitializationOrderLinks);
            return;
        }
    }
}

static NTSTATUS Dispatch(PDEVICE_OBJECT d, PIRP irp)
{
    UNREFERENCED_PARAMETER(d);
    PIO_STACK_LOCATION st = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS s = STATUS_SUCCESS;
    if (st->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        st->Parameters.DeviceIoControl.IoControlCode == IOCTL_REAPPLY) ReadCfg();
    irp->IoStatus.Status = s;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return s;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg)
{
    UNREFERENCED_PARAMETER(reg);
    g_Base = drv->DriverStart ? drv->DriverStart : (PVOID)DriverEntry;
    RtlZeroMemory(&g_Cfg, sizeof(g_Cfg));
    ReadCfg();

    UNICODE_STRING dn, sn;
    RtlInitUnicodeString(&dn, DEV_NAME);
    RtlInitUnicodeString(&sn, SYM_NAME);
    if (!NT_SUCCESS(IoCreateDevice(drv, 0, &dn, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_Dev)))
        return STATUS_UNSUCCESSFUL;
    g_Dev->Flags |= DO_BUFFERED_IO;
    IoCreateSymbolicLink(&sn, &dn);
    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) drv->MajorFunction[i] = Dispatch;

    UNICODE_STRING q;
    RtlInitUnicodeString(&q, L"NtQuerySystemInformation");
    g_Qsi = MmGetSystemRoutineAddress(&q);
    if (g_Qsi && NT_SUCCESS(BuildTramp(g_Qsi, g_SaveQsi, &g_LenQsi, &g_TrampQsi)))
        PatchJump(g_Qsi, g_LenQsi, HookQsi);

    RtlInitUnicodeString(&q, L"NtQueryVolumeInformationFile");
    g_Qvif = MmGetSystemRoutineAddress(&q);
    if (g_Qvif && NT_SUCCESS(BuildTramp(g_Qvif, g_SaveQvif, &g_LenQvif, &g_TrampQvif)))
        PatchJump(g_Qvif, g_LenQvif, HookQvif);

    UNICODE_STRING d0s; RtlInitUnicodeString(&d0s, L"\\Device\\Harddisk0\\DR0");
    PFILE_OBJECT fo = NULL; PDEVICE_OBJECT d0 = NULL;
    if (NT_SUCCESS(IoGetDeviceObjectPointer(&d0s, FILE_READ_ATTRIBUTES, &fo, &d0))) {
        if (d0->DriverObject)
            g_OrigIoctl = InterlockedExchangePointer(
                (PVOID*)&d0->DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL], HookIoctl);
        ObDereferenceObject(fo);
    }

    HideSelf();
    return STATUS_SUCCESS;
}

// ===========================================================================
//                            جزء المستخدم
// ===========================================================================
#else

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <iostream>
#include <random>
#include <fstream>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "psapi.lib")

#include "drv_blob.h"

#define VULN_OP_ALLOC 0x37
#define VULN_OP_COPY  0x13
#define VULN_IOCTL    0x80862007

struct REQ { ULONGLONG cmd, dst, src, size, dir; };
typedef struct _MODS {
    ULONG count;
    struct { PVOID base; ULONG size; ULONG flags; USHORT idx; USHORT len; USHORT maxlen; PWSTR path; } m[1];
} MODS;

static HANDLE g_Nal = INVALID_HANDLE_VALUE;

static void Die(const wchar_t* m) { std::wcout << L"[X] " << m << L"\n"; ExitProcess(1); }
static bool Io(REQ& r) { DWORD b = 0; return DeviceIoControl(g_Nal, VULN_IOCTL, &r, sizeof(r), &r, sizeof(r), &b, nullptr) != 0; }
static ULONGLONG KAlloc(SIZE_T n) { REQ r{VULN_OP_ALLOC,0,0,n,0}; return Io(r) ? r.dst : 0; }
static bool KWrite(ULONGLONG d, const void* s, SIZE_T n) { REQ r{VULN_OP_COPY,d,(ULONGLONG)s,n,0}; return Io(r); }
static bool KRead(ULONGLONG s, void* d, SIZE_T n) { REQ r{VULN_OP_COPY,(ULONGLONG)d,s,n,1}; return Io(r); }

// ---------------------------------------------------------------------------
//  preflight
// ---------------------------------------------------------------------------
static bool RegDword(HKEY root, const wchar_t* path, const wchar_t* name, DWORD& out)
{
    HKEY h; DWORD sz = sizeof(DWORD), t = 0;
    if (RegOpenKeyExW(root, path, 0, KEY_QUERY_VALUE, &h) != ERROR_SUCCESS) return false;
    bool ok = RegQueryValueExW(h, name, nullptr, &t, (BYTE*)&out, &sz) == ERROR_SUCCESS && t == REG_DWORD;
    RegCloseKey(h);
    return ok;
}

static bool IsElevated()
{
    HANDLE t; TOKEN_ELEVATION e{}; DWORD sz = sizeof(e);
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return false;
    bool r = GetTokenInformation(t, TokenElevation, &e, sz, &sz) && e.TokenIsElevated;
    CloseHandle(t);
    return r;
}

static std::wstring ExeDir()
{
    wchar_t p[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s = p;
    return s.substr(0, s.find_last_of(L'\\'));
}

static const wchar_t* kAcDrivers[] = {
    L"EasyAntiCheat", L"BEDaisy", L"vgk", L"vgkbootstatus", L"mhyprot",
    L"faceitac", L"ESEADriver2", L"GLCKIO2", L"atvi-randgrid"
};

static bool RunPreflight(bool verbose)
{
    int err = 0, warn = 0;

    auto ok   = [&](const std::wstring& m){ if (verbose) std::wcout << L"  [ok]   " << m << L"\n"; };
    auto bad  = [&](const std::wstring& m){ err++;  std::wcout << L"  [FAIL] " << m << L"\n"; };
    auto soft = [&](const std::wstring& m){ warn++; std::wcout << L"  [warn] " << m << L"\n"; };

    std::wcout << L"[*] فحص البيئة\n";

    if (!IsElevated()) bad(L"ليست صلاحيات مسؤول مرفّعة");
    else ok(L"صلاحيات مسؤول");

    DWORD hvci = 0;
    if (RegDword(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
            L"Enabled", hvci) && hvci)
        bad(L"HVCI / Memory Integrity مفعّل — عطّله وأعد التشغيل");
    else ok(L"HVCI معطّل");

    DWORD vbs = 0;
    if (RegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
            L"EnableVirtualizationBasedSecurity", vbs) && vbs)
        soft(L"VBS مفعّل — قد يقيّد التحميل اليدوي");

    DWORD tsa = 0;
    if (RegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\CI",
            L"TestSigning", tsa) && tsa) soft(L"TestSigning مفعّل (ليس مشكلة، للعلم)");

    if (GetFileAttributesW((ExeDir() + L"\\iqvw64e.sys").c_str()) == INVALID_FILE_ATTRIBUTES)
        bad(L"iqvw64e.sys غير موجود بجانب الـ exe");
    else ok(L"ملف درايفر الثغرة موجود");

    HANDLE d = CreateFileW(L"\\\\.\\VeniceSpoof", GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (d != INVALID_HANDLE_VALUE) { soft(L"الدرايفر محمّل مسبقاً — استخدم restore أولاً"); CloseHandle(d); }
    if (g_Nal != INVALID_HANDLE_VALUE) soft(L"درايفر الثغرة يعمل مسبقاً");

    LPVOID bases[512]; DWORD need = 0;
    if (EnumDeviceDrivers(bases, sizeof(bases), &need)) {
        DWORD n = need / sizeof(LPVOID);
        for (DWORD i = 0; i < n && i < 512; i++) {
            wchar_t nm[MAX_PATH] = {};
            if (!GetDeviceDriverBaseNameW(bases[i], nm, MAX_PATH)) continue;
            for (auto* ac : kAcDrivers)
                if (_wcsicmp(nm, ac) == 0) soft(std::wstring(L"درايفر anticheat نشط: ") + nm);
        }
    }

    std::wcout << L"[*] النتيجة: " << err << L" خطأ، " << warn << L" تحذير\n";
    return err == 0;
}

// ---------------------------------------------------------------------------
//  تحميل الدرايفر
// ---------------------------------------------------------------------------
static ULONGLONG KernelBase()
{
    DWORD need = 0;
    NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)11, nullptr, 0, &need);
    std::vector<BYTE> b(need);
    if (NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)11, b.data(), need, &need) < 0) return 0;
    auto* m = (MODS*)b.data();
    for (ULONG i = 0; i < m->count; i++) {
        std::wstring p = m->m[i].path ? m->m[i].path : L"";
        if (p.find(L"ntoskrnl") != std::wstring::npos || p.find(L"ntkrnlmp") != std::wstring::npos)
            return (ULONGLONG)m->m[i].base;
    }
    return 0;
}

static ULONGLONG KExport(ULONGLONG base, const char* name)
{
    IMAGE_DOS_HEADER dos{}; IMAGE_NT_HEADERS64 nt{};
    if (!KRead(base, &dos, sizeof(dos))) return 0;
    if (!KRead(base + dos.e_lfanew, &nt, sizeof(nt))) return 0;
    auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress) return 0;
    IMAGE_EXPORT_DIRECTORY ed{};
    if (!KRead(base + dir.VirtualAddress, &ed, sizeof(ed))) return 0;
    std::vector<DWORD> names(ed.NumberOfNames), fns(ed.NumberOfFunctions);
    if (!KRead(base + ed.AddressOfNames, names.data(), names.size()*4)) return 0;
    if (!KRead(base + ed.AddressOfFunctions, fns.data(), fns.size()*4)) return 0;
    char buf[128];
    for (DWORD i = 0; i < ed.NumberOfNames; i++) {
        if (!KRead(base + names[i], buf, sizeof(buf))) continue;
        if (strcmp(buf, name) == 0) {
            WORD o = 0;
            if (!KRead(base + ed.AddressOfNameOrdinals + i*2, &o, 2)) return 0;
            return base + fns[o];
        }
    }
    return 0;
}

static void LoadVuln()
{
    std::wstring path = ExeDir() + L"\\iqvw64e.sys";
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) Die(L"OpenSCManager");
    SC_HANDLE svc = CreateServiceW(scm, L"iqvw64e", L"iqvw64e", SERVICE_START,
        SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
        path.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) svc = OpenServiceW(scm, L"iqvw64e", SERVICE_START);
    if (!svc) Die(L"تعذّر تسجيل درايفر الثغرة");
    StartServiceW(svc, 0, nullptr);
    CloseServiceHandle(svc); CloseServiceHandle(scm);

    for (int i = 0; i < 20; i++) {
        g_Nal = CreateFileW(L"\\\\.\\Nal", GENERIC_READ|GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (g_Nal != INVALID_HANDLE_VALUE) return;
        Sleep(250);
    }
    Die(L"تعذّر فتح \\\\.\\Nal");
}

static bool MapDriver()
{
    ULONGLONG kb = KernelBase(); if (!kb) return false;
    auto* dos = (PIMAGE_DOS_HEADER)g_DriverBlob;
    auto* nt = (PIMAGE_NT_HEADERS64)(g_DriverBlob + dos->e_lfanew);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;

    ULONGLONG img = KAlloc(nt->OptionalHeader.SizeOfImage); if (!img) return false;
    if (!KWrite(img, g_DriverBlob, nt->OptionalHeader.SizeOfHeaders)) return false;

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++)
        if (sec->SizeOfRawData &&
            !KWrite(img + sec->VirtualAddress, g_DriverBlob + sec->PointerToRawData, sec->SizeOfRawData))
            return false;

    ULONGLONG delta = img - nt->OptionalHeader.ImageBase;
    auto& rd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RELOCS];
    if (rd.Size) {
        auto* blk = (PIMAGE_BASE_RELOCATION)(g_DriverBlob + rd.VirtualAddress);
        DWORD left = rd.Size;
        while (left > sizeof(IMAGE_BASE_RELOCATION) && blk->SizeOfBlock) {
            DWORD c = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
            auto* e = (WORD*)(blk + 1);
            for (DWORD i = 0; i < c; i++) {
                WORD t = e[i] >> 12, o = e[i] & 0xFFF;
                if (t == IMAGE_REL_BASED_DIR64) {
                    ULONGLONG v = 0, at = img + blk->VirtualAddress + o;
                    KRead(at, &v, 8); v += delta; KWrite(at, &v, 8);
                } else if (t == IMAGE_REL_BASED_HIGHLOW) {
                    DWORD v = 0, at = (DWORD)(img + blk->VirtualAddress + o);
                    KRead(at, &v, 4); v += (DWORD)delta; KWrite(at, &v, 4);
                }
            }
            left -= blk->SizeOfBlock;
            blk = (PIMAGE_BASE_RELOCATION)((BYTE*)blk + blk->SizeOfBlock);
        }
    }

    auto& id = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (id.Size) {
        auto* imp = (PIMAGE_IMPORT_DESCRIPTOR)(g_DriverBlob + id.VirtualAddress);
        for (; imp->Name; imp++) {
            auto* th = (PIMAGE_THUNK_DATA64)(g_DriverBlob + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
            ULONGLONG dst = img + imp->FirstThunk;
            for (; th->u1.AddressOfData; th++, dst += 8) {
                if (th->u1.Ordinal & IMAGE_ORDINAL_FLAG64) continue;
                auto* bn = (PIMAGE_IMPORT_BY_NAME)(g_DriverBlob + th->u1.AddressOfData);
                ULONGLONG fn = KExport(kb, (const char*)bn->Name);
                if (!fn) return false;
                KWrite(dst, &fn, 8);
            }
        }
    }

    ULONGLONG dobj = KAlloc(0x200); if (!dobj) return false;
    BYTE z[0x200] = {0}; KWrite(dobj, z, sizeof(z));
    ULONG type = 3, size = 0x150;
    KWrite(dobj, &type, 4); KWrite(dobj + 4, &size, 4);
    ULONGLONG ext = dobj + 0x150;
    KWrite(dobj + 0x18, &ext, 8);
    KWrite(dobj + 0x10, &img, 8);

    BYTE code[64]; BYTE* p = code;
    *p++=0x48; *p++=0x83; *p++=0xEC; *p++=0x28;
    *p++=0x48; *p++=0xB9; *(ULONGLONG*)p = dobj; p += 8;
    *p++=0x31; *p++=0xD2;
    *p++=0x48; *p++=0xB8; *(ULONGLONG*)p = img + nt->OptionalHeader.AddressOfEntryPoint; p += 8;
    *p++=0xFF; *p++=0xD0;
    *p++=0x48; *p++=0x83; *p++=0xC4; *p++=0x28;
    *p++=0x31; *p++=0xC0; *p++=0xC3;
    SIZE_T cl = (SIZE_T)(p - code);

    ULONGLONG stub = KAlloc(cl); if (!stub) return false;
    KWrite(stub, code, cl);

    ULONGLONG qsi = KExport(kb, "NtQuerySystemInformation"); if (!qsi) return false;
    BYTE orig[14]; KRead(qsi, orig, 14);
    BYTE patch[14]; patch[0]=0xFF; patch[1]=0x25; *(DWORD*)&patch[2]=0; *(ULONGLONG*)&patch[6]=stub;
    KWrite(qsi, patch, 14);

    BYTE junk[0x800];
    NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)76, junk, sizeof(junk), nullptr);

    KWrite(qsi, orig, 14);
    return true;
}

// ---------------------------------------------------------------------------
//  بصمة جديدة
// ---------------------------------------------------------------------------
static std::wstring RandSerial(size_t n, std::mt19937_64& r)
{
    std::wstring s;
    for (size_t i = 0; i < n; i++) s.push_back(L"ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"[r() % 34]);
    return s;
}

static void WriteCfg()
{
    std::mt19937_64 r{ std::random_device{}() };
    HKEY h;
    RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VeniceSpoof", 0, nullptr, 0, KEY_SET_VALUE, nullptr, &h, nullptr);
    auto set = [&](const wchar_t* n, const std::wstring& v){
        RegSetValueExW(h, n, 0, REG_SZ, (BYTE*)v.c_str(), (DWORD)((v.size()+1)*2));
    };
    std::wstring sys = RandSerial(12, r), brd = RandSerial(12, r), dsk = RandSerial(20, r);
    set(L"SystemSerial", sys); set(L"BoardSerial", brd); set(L"DiskSerial", dsk);

    BYTE uuid[16]; for (auto& b : uuid) b = (BYTE)r();
    uuid[6] = (BYTE)((uuid[6] & 0x0F) | 0x40);
    uuid[8] = (BYTE)((uuid[8] & 0x3F) | 0x80);
    RegSetValueExW(h, L"SmbiosUuid", 0, REG_BINARY, uuid, 16);
    DWORD vol = (DWORD)r() | 1;
    RegSetValueExW(h, L"VolumeSerial", 0, REG_DWORD, (BYTE*)&vol, 4);
    RegCloseKey(h);

    std::wcout << L"[+] بصمة مثبّتة:\n"
               << L"    System : " << sys << L"\n"
               << L"    Board  : " << brd << L"\n"
               << L"    Disk   : " << dsk << L"\n"
               << L"    Volume : 0x" << std::hex << vol << std::dec << L"\n";
}

static void ShowStatus()
{
    HANDLE d = CreateFileW(L"\\\\.\\VeniceSpoof", GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    std::wcout << (d == INVALID_HANDLE_VALUE ? L"[-] الدرايفر غير محمّل\n" : L"[+] الدرايفر يعمل\n");
    if (d != INVALID_HANDLE_VALUE) CloseHandle(d);

    HKEY h;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VeniceSpoof", 0, KEY_QUERY_VALUE, &h) == ERROR_SUCCESS) {
        for (auto* n : { L"SystemSerial", L"BoardSerial", L"DiskSerial" }) {
            wchar_t buf[64] = {}; DWORD sz = sizeof(buf);
            if (RegQueryValueExW(h, n, nullptr, nullptr, (BYTE*)buf, &sz) == ERROR_SUCCESS)
                std::wcout << L"    " << n << L": " << buf << L"\n";
        }
        RegCloseKey(h);
    } else std::wcout << L"    (لا توجد بصمة محفوظة)\n";
}

int wmain(int argc, wchar_t** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    std::wstring cmd = argc > 1 ? argv[1] : L"install";
    bool force = false;
    for (int i = 1; i < argc; i++) if (_wcsicmp(argv[i], L"--force") == 0) force = true;

    if (cmd == L"status")    { ShowStatus(); return 0; }
    if (cmd == L"preflight") return RunPreflight(true) ? 0 : 2;

    if (cmd == L"restore") {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        SC_HANDLE s = OpenServiceW(scm, L"iqvw64e", SERVICE_STOP | DELETE);
        if (s) { SERVICE_STATUS st; ControlService(s, SERVICE_CONTROL_STOP, &st); DeleteService(s); CloseServiceHandle(s); }
        if (scm) CloseServiceHandle(scm);
        std::wcout << L"[+] أُزيل درايفر الثغرة. أعد التشغيل لرجوع البصمة الأصلية.\n";
        return 0;
    }

    if (!RunPreflight(true) && !force) {
        std::wcout << L"\n[*] أعد المحاولة بعد إصلاح الأخطاء، أو استخدم --force\n";
        return 2;
    }

    LoadVuln();
    if (!MapDriver()) Die(L"فشل التحميل — تأكد من تعطيل HVCI");
    WriteCfg();

    HANDLE d = CreateFileW(L"\\\\.\\VeniceSpoof", GENERIC_READ|GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (d == INVALID_HANDLE_VALUE) Die(L"الدرايفر لم يستجب");
    DWORD br = 0;
    DeviceIoControl(d, CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS), nullptr, 0, nullptr, 0, &br, nullptr);
    CloseHandle(d);

    std::wcout << L"\n[!] أعد التشغيل لتثبيت البصمة بالكامل.\n";
    return 0;
}

#endif