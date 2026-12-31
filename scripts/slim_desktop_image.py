#!/usr/bin/env python3
"""RXNU macOS 26.7.3 Audit-Driven Dual-Volume APFS Desktop Image Slimmer.

Supports two System-volume sources:
  - `--src-img <IMG>`: copies & slims System + Data from an existing dual-volume `.img`.
  - `--host-system --src-img <IMG>`: sources clean, un-pruned macOS 26.7.3 System bundles directly
    from the live host `/` (preserving System Settings, Safari, TextEdit, Disk Utility, System
    Information, Preview, Activity Monitor, Console, Terminal, App Store, Font Book, Calculator,
    Clock, Stickies, Screenshot, Mission Control and ALL their runtime dependencies — including
    `ExtensionKit` Settings panes, `PreferencePanes`, `SystemProfiler` reporters, `Filesystems`,
    `QuickLook`, `Services`, `Video`, `TextInput`, `Input Methods`, `OnBoardingBundles`,
    `StagedFrameworks/Safari`, all primary `Fonts`, and every `otool -L`-linked Framework /
    PrivateFramework — completely un-pruned!), while preserving 100% of `Macintosh HD - Data`
    (`/usr/local` developer toolchain, Frida, `rxnu-*` debug tools) from `--src-img`.

All kept files are stored with native Apple APFS `com.apple.decmpfs` Type 4 (`64 KiB`-chunked
`zlib`, 100% lossless and natively supported by both host macOS APFS and guest `rxnu-apfs`),
Universal/FAT Mach-O binaries on the System volume are thinned to strip `arm64`/`arm64e` slices
(and `arm64`-only binaries are dropped unless `--keep-arm64` is passed), and `dyld_shared_cache`
is handled separately via `--dsc-mode lossless|prune-unused-dylibs|prune-unfaulted-pages`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import glob
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

KEEP_LPROJS = {
    "Base.lproj",
    "en.lproj",
    "en_US.lproj",
    "en_GB.lproj",
    "English.lproj",
    "zh_CN.lproj",
    "zh_Hans.lproj",
    "zh-Hans.lproj",
    "zh_TW.lproj",
    "zh_HK.lproj",
    "zh_Hant.lproj",
    "zh-Hant.lproj",
}

# Desktop applications preserved 100% UN-PRUNED (every single file & resource intact!)
PRESERVED_SYSTEM_APPS = [
    "App Store.app",
    "Apps.app",
    "TextEdit.app",
    "Calculator.app",
    "Preview.app",
    "System Settings.app",
    "Font Book.app",
    "Mission Control.app",
    "Clock.app",
    "Stickies.app",
]

PRESERVED_UTILITY_APPS = [
    "Terminal.app",
    "Activity Monitor.app",
    "Disk Utility.app",
    "Console.app",
    "System Information.app",
    "Screenshot.app",
]

# /System/Library/* subdirectories preserved 100% UN-PRUNED for Settings & common apps
KEEP_FULL_SYSLIB_DIRS = {
    "LaunchDaemons",
    "LaunchAgents",
    "xpc",
    "Sandbox",
    "Security",
    "OpenDirectory",
    "DirectoryServices",
    "SystemConfiguration",
    "ColorSync",
    "Keyboard Layouts",
    "Keychains",
    "LoginPlugins",
    "CoreDisplay",
    "Preferences",
    "Displays",
    "Graphics",
    "FeatureFlags",
    "Jet",
    "CoreTypes",
    # Preserved intact for System Settings, Disk Utility, System Information, TextEdit, Preview, Safari, App Store
    "SystemProfiler",
    "PreferencePanes",
    "Filesystems",
    "QuickLook",
    "Services",
    "Video",
    "TextInput",
    "Input Methods",
    "OnBoardingBundles",
    "ImageIO",
    "UserNotifications",
    "KerberosPlugins",
    "Spotlight",
    "UserEventPlugins",
}

# Explicit AI/ML/Siri/Vision/Watch bloat excluded from host Frameworks/PrivateFrameworks
# (matches populate_system.sh — NEVER excludes anything needed by Settings/Safari/TextEdit/DiskUtil/SysInfo/Preview!)
EXCLUDED_HOST_FRAMEWORKS = {
    "Vision.framework",
    "Ruby.framework",
    "MetalPerformanceShaders.framework",
    "CreateML.framework",
    "CreateMLComponents.framework",
    "OpenCL.framework",
    "MetalPerformancePrimitives.framework",
    "SoundAnalysis.framework",
    "PHASE.framework",
    "FinanceKit.framework",
    "FinanceKitUI.framework",
    "PassKit.framework",
    "RealityKit.framework",
    "RealityFoundation.framework",
    "ShazamKit.framework",
    "MusicKit.framework",
    "HealthKit.framework",
    "HomeKit.framework",
    "GameKit.framework",
    "WeatherKit.framework",
    "MapKit.framework",
    "PencilKit.framework",
    "Photos.framework",
    "PhotosUI.framework",
    "SceneKit.framework",
    "SpriteKit.framework",
    "RoomPlan.framework",
    "ClassKit.framework",
    "SensorKit.framework",
    "CoreTelephony.framework",
    "Speech.framework",
    "Translation.framework",
}

EXCLUDED_HOST_PRIVATE_PREFIXES = (
    "MediaAnalysis", "CoreSceneUnderstanding", "GPUCompiler", "CVNLP",
    "TextRecognition", "TextToSpeech", "VisionCore", "VisionKit", "CoreFP",
    "CoreHandwriting", "AvatarKit", "VoiceServices", "VoiceShortcuts",
    "Slideshows", "VisualLookUp", "VisualIntelligence", "ToneLibrary",
    "SetupAssistant", "TuriCore", "AppleDepth", "AMPDevices", "AMPLibrary",
    "VideoProcessing", "SpotlightResources", "ScreenReader", "Photos",
    "PhotoLibrary", "PhotoAnalysis", "PhotoImaging", "PhotoPrintProduct",
    "NeutrinoCore", "GeoServices", "VectorKit", "Navigation", "Maps",
    "HomeKit", "HomeAutomationInternal", "Health", "Weather", "News",
    "Stocks", "Podcast", "TV", "Music", "Mail", "Email", "IMCore",
    "IMSharedUI", "ChatKit", "FaceTime", "Telephony", "Assistant",
    "CoreSpeech", "EmbeddedAcousticRecognition", "Espresso", "ANECompiler",
    "AppleNeuralEngine", "MLRuntime", "Proactive", "GenerativeModels",
    "ImagePlayground", "Sticker", "EmojiPoster", "PaperKit", "GameCenter",
    "GameStoreKit", "Trial", "CloudPhoto", "Backup", "TimeMachine", "Sidecar",
    "UniversalControl", "Continuity", "CoreReality", "VFX", "MTLCompiler",
    "LLVM", "iPodVoiceOver", "CoreLSKD", "CoreKE", "DocumentUnderstanding",
    "SILManager", "CoreThreadRadio", "MobileAccessoryUpdater", "WorkflowKit",
    "GPUToolsReplay", "MessagesBlastDoorSupport", "VideosUI",
    "AltruisticBodyPoseKit", "WebContentRestrictions", "MCCKitCategorization",
    "RemindersUICore", "DeviceManagementTools", "SiriUI", "SystemMigration",
    "Portrait", "ANSTKit", "MXI",
)

# Frameworks ALWAYS preserved 100% intact (all resources & binaries, never size-capped)
ALWAYS_KEEP_FULL_FRAMEWORKS = {
    "OpenGL.framework",
    "CoreImage.framework",
    "QuartzCore.framework",
    "Quartz.framework",
    "ImageIO.framework",
    "AppKit.framework",
    "Foundation.framework",
    "CoreFoundation.framework",
    "CoreServices.framework",
    "ApplicationServices.framework",
    "Security.framework",
    "SecurityInterface.framework",
    "SecurityFoundation.framework",
    "PreferencePanes.framework",
    "Carbon.framework",
    "AudioToolbox.framework",
    "CoreAudio.framework",
    "AVFoundation.framework",
    "WebKit.framework",
    "JavaScriptCore.framework",
    "PDFKit.framework",
    "QuickLookUI.framework",
    "QuickLookThumbnailing.framework",
    "ColorSync.framework",
    "CoreText.framework",
    "Metal.framework",
    "MetalKit.framework",
    "IOKit.framework",
    "DiskArbitration.framework",
    "SystemConfiguration.framework",
    "UniformTypeIdentifiers.framework",
    "ExtensionFoundation.framework",
    "ExtensionKit.framework",
    "OSLog.framework",
    "LocalAuthentication.framework",
    "Accounts.framework",
}

ALWAYS_KEEP_FULL_PRIVATE_FRAMEWORKS = {
    "AppStoreDaemon.framework",
    "AppStoreKit.framework",
    "AppStoreComponents.framework",
    "AppleMediaServices.framework",
    "AppleMediaServicesUI.framework",
    "CommerceKit.framework",
    "JetCore.framework",
    "JetEngine.framework",
    "JetUI.framework",
    "SFSymbols.framework",
    "FontServices.framework",
    "SkyLight.framework",
    "CoreUI.framework",
    "CoreSVG.framework",
    "IconServices.framework",
    "IconRendering.framework",
    "IconFoundation.framework",
    "MobileIcons.framework",
    "Settings.framework",
    "SettingsHost.framework",
    "SettingsHostUI.framework",
    "PreferencePanesSupport.framework",
    "SystemDesktopAppearance.framework",
    "ViewBridge.framework",
    "AOSUI.framework",
    "CoreFollowUp.framework",
    "CoreFollowUpUI.framework",
    "UniversalAccess.framework",
    "DiskManagement.framework",
    "StorageKit.framework",
    "StorageManagement.framework",
    "DiskImages.framework",
    "DiskImages2.framework",
    "MediaKit.framework",
    "Restore.framework",
    "AppleSystemInfo.framework",
    "Safari.framework",
    "SafariCore.framework",
    "SafariShared.framework",
    "SafariSharedUI.framework",
    "SafariSafeBrowsing.framework",
    "PasswordManagerUI.framework",
    "WebInspector.framework",
    "ProofReader.framework",
    "AnnotationKit.framework",
    "MarkupUI.framework",
    "CorePDF.framework",
    "QuickLookSupport.framework",
    "QuickLookNonBaseSystem.framework",
    "ConsoleKit.framework",
    "OSAnalytics.framework",
    "LoggingSupport.framework",
    "CoreSymbolication.framework",
    "Symbolication.framework",
    "DebugSymbols.framework",
    "CrashReporterSupport.framework",
    "PerformanceAnalysis.framework",
    "NetworkStatistics.framework",
    "DataDetectorsCore.framework",
    "TCC.framework",
    "BackgroundTaskManagement.framework",
    "GenerationalStorage.framework",
    "AmbientDisplay.framework",
    "PlugInKit.framework",
    "PlugInKitDaemon.framework",
    "RunningBoardServices.framework",
    "BaseBoard.framework",
    "AuthKit.framework",
    "AuthKitUI.framework",
    "CoreUtils.framework",
    "SoftwareUpdate.framework",
    "SoftwareUpdateCore.framework",
}

KEEP_SUPPLEMENTAL_FONTS = {
    "Arial.ttf", "Arial Bold.ttf", "Arial Italic.ttf", "Arial Bold Italic.ttf",
    "Courier New.ttf", "Courier New Bold.ttf", "Georgia.ttf", "Georgia Bold.ttf",
    "Times New Roman.ttf", "Times New Roman Bold.ttf", "Verdana.ttf", "Verdana Bold.ttf",
    "Tahoma.ttf", "Trebuchet MS.ttf", "Comic Sans MS.ttf", "Impact.ttf",
}

KEEP_CLI_BINARIES = {
    # Profiling & debugging tools
    "sample", "spindump", "xctrace", "footprint", "vmmap", "heap", "leaks",
    "malloc_history", "vm_stat", "memory_pressure", "zprint", "powermetrics",
    "top", "pmset", "taskpolicy", "lsmp", "sysctl", "launchctl", "sc_usage",
    "log", "fs_usage", "iostat", "purge", "lsof", "nettop", "tcpdump",
    "networkQuality", "dnctl", "pfctl", "netstat", "scutil", "atos", "symbols",
    "otool", "dyld_info", "nm", "lldb", "gcore", "sysdiagnose", "dtrace", "dtruss",
    "iotop", "iosnoop", "execsnoop", "opensnoop", "procinfo", "allmemory",
    "pagestuff", "size", "vtool", "strip", "lipo", "install_name_tool",
    "codesign", "codesign_allocate", "security", "spctl", "csrutil", "tccutil",
    "nvram", "ioreg", "ioclasscount", "kextstat", "kmutil", "system_profiler",
    "pluginkit", "lsappinfo", "mdls", "mdfind", "diskutil", "hdiutil", "ditto",
    "lsbom", "mkbom", "pkgutil", "plutil", "defaults", "sqlite3", "sips",
    "screencapture", "osascript", "open", "pbcopy", "pbpaste", "caffeinate",
    "syslog", "logger", "qlmanage", "textutil", "afconvert", "afinfo", "afplay",
    # Core POSIX / shell / text / archive / network / dev utilities
    "awk", "sed", "grep", "egrep", "fgrep", "find", "xargs", "sort", "uniq",
    "wc", "head", "tail", "cut", "tr", "diff", "diff3", "sdiff", "cmp", "comm",
    "patch", "file", "strings", "hexdump", "xxd", "od", "stat", "readlink",
    "realpath", "mktemp", "basename", "dirname", "env", "printenv", "id",
    "whoami", "groups", "who", "w", "uptime", "ps", "pgrep", "pkill", "kill",
    "killall", "nice", "renice", "nohup", "time", "sleep", "date", "cal",
    "uname", "sw_vers", "hostname", "ifconfig", "ping", "ping6", "traceroute",
    "dig", "host", "nslookup", "nc", "route", "arp", "ndp", "curl", "ssh",
    "scp", "sftp", "ssh-keygen", "ssh-add", "ssh-agent", "ssh-keyscan", "rsync",
    "tar", "gzip", "gunzip", "gzcat", "zcat", "bzip2", "bunzip2", "bzcat",
    "xz", "unxz", "unzip", "zip", "zipinfo", "compress", "uncompress",
    "chmod", "chown", "chgrp", "chflags", "xattr", "ln", "cp", "mv", "rm",
    "mkdir", "rmdir", "touch", "cat", "echo", "printf", "pwd", "test", "true",
    "false", "yes", "tee", "seq", "bc", "dc", "expr", "iconv", "locale",
    "uuidgen", "shasum", "md5", "cksum", "sum", "base64", "split", "join",
    "paste", "fold", "fmt", "column", "rev", "nl", "pr", "dd", "install",
    "less", "more", "vi", "vim", "nano", "clear", "tput", "stty", "tty",
    "reset", "which", "whereis", "su", "sudo", "login", "passwd", "dscl",
    "dsmemberutil", "dscacheutil", "openssl", "python3", "git", "clang",
    "clang++", "cc", "c++", "gcc", "g++", "make", "ld", "as", "ar", "ranlib",
    "c++filt", "xcrun", "xcode-select", "xcodebuild", "m4", "lex", "yacc",
    "bison", "flex", "pkg-config", "perl",
    # Core daemons & admin tools in /usr/sbin
    "mDNSResponder", "mDNSResponderHelper", "cfprefsd", "distnoted", "notifyd",
    "securityd", "sshd", "usernoted", "BootCacheControl", "chown", "chroot",
    "dev_mkdb", "syslogd", "aslmanager", "cron", "periodic", "bless", "asr",
    "gpt", "pdisk", "fdisk", "fs_usage", "sc_usage", "latency", "systemsetup",
    "networksetup", "scselect", "spctl", "softwareupdate", "installer",
}

KEEP_LIBEXEC_BINARIES = {
    "PlistBuddy", "path_helper", "sftp-server", "sshd-session", "sshd-auth",
    "sshd-keygen-wrapper", "cc_fips_test", "xpcproxy", "pkd", "lsd", "logd",
    "logd_helper", "configd", "hidd", "opendirectoryd", "diskarbitrationd",
    "runningboardd", "secinitd", "containermanagerd", "containermanagerd_system",
    "pboard", "smd", "tzinit", "dirhelper", "dirs_cleaner", "xpcroleaccountd",
    "init_featureflags", "init_exclavekit", "endpointsecurityd", "rootless-init",
    "systemstats_boot", "prng_seedctl", "MobileAssetEarlyBootTask",
    "rc.temporaryDataVolume", "seputil", "applekeystored", "trustd",
    "colorsync.displayservices", "corebrightnessd", "usbd", "nsurlsessiond",
    "syspolicyd", "amfid", "sandboxd", "UserEventAgent", "sharingd",
    "nehelper", "symptomsd", "nesessionmanager", "networkserviceproxy",
    "security-checksystem", "getconf", "locate.updatedb", "diskmanagementd",
    "storagekitd", "systemstats", "taskgated", "taskgated-helper", "sandbox-exec",
    "CoreServicesUIAgent", "lsregister", "AppSSOAgent", "SafariBookmarksSyncAgent",
    "SafariLaunchAgent", "SafariHistoryServiceAgent", "SafariNotificationAgent",
}

KEEP_USR_SHARE_TOP = {
    "icu", "langid", "zoneinfo", "zoneinfo.default", "terminfo", "misc",
    "firmlinks", "sandbox", "tabset", "file", "vim",
}

KEEP_LOCALE_PREFIXES = ("C", "POSIX", "UTF-8", "en_US", "en_GB", "zh_CN", "zh_TW", "zh_HK")

METADATA_ONLY_NAMES = {
    "Info.plist", "version.plist", "PkgInfo", "CodeResources",
    "CodeDirectory", "CodeSignature", "CodeRequirements",
    "CodeRequirements-1", ".DS_Store",
}

SETTINGS_EX_POINTS = {
    "com.apple.Settings.extension.ui",
    "com.apple.extensionkit.app-extension-settings",
    "com.apple.extensionkit.app-extension-management",
}


def has_foreign_lproj(rel_path: str) -> bool:
    for part in rel_path.split("/"):
        if part.endswith(".lproj") and part not in KEEP_LPROJS:
            return True
    return False


def is_excluded_private_fw(name: str) -> bool:
    if name in ALWAYS_KEEP_FULL_PRIVATE_FRAMEWORKS:
        return False
    if "Settings" in name or "Preference" in name or "Safari" in name or "Disk" in name or "Storage" in name:
        return False
    return any(name.startswith(pfx) for pfx in EXCLUDED_HOST_PRIVATE_PREFIXES)


def scan_preserved_app_linked_frameworks(host_root: str = "/") -> tuple[set[str], set[str]]:
    """Scans Mach-O `otool -L` dependencies of all 16 apps, Settings appexes, SystemProfiler & PreferencePanes."""
    bins: list[str] = []
    app_dirs = (
        [os.path.join(host_root, "System/Applications", a) for a in PRESERVED_SYSTEM_APPS]
        + [os.path.join(host_root, "System/Applications/Utilities", u) for u in PRESERVED_UTILITY_APPS]
        + [
            os.path.join(host_root, "System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app"),
            os.path.join(host_root, "System/Library/CoreServices/Finder.app"),
            os.path.join(host_root, "System/Library/CoreServices/Dock.app"),
            os.path.join(host_root, "System/Library/CoreServices/ControlCenter.app"),
        ]
    )
    for ad in app_dirs:
        if os.path.isdir(ad):
            for r, _, fs in os.walk(ad):
                if "/Contents/MacOS" in r:
                    for fn in fs:
                        fp = os.path.join(r, fn)
                        if os.path.isfile(fp) and not os.path.islink(fp):
                            bins.append(fp)

    for a in glob.glob(os.path.join(host_root, "System/Library/ExtensionKit/Extensions/*.appex")):
        if get_extension_point(a) in SETTINGS_EX_POINTS:
            for f in glob.glob(f"{a}/Contents/MacOS/*"):
                if os.path.isfile(f):
                    bins.append(f)

    for pat in (
        "System/Library/SystemProfiler/*.spreporter/Contents/MacOS/*",
        "System/Library/PreferencePanes/*.prefPane/Contents/MacOS/*",
    ):
        for f in glob.glob(os.path.join(host_root, pat)):
            if os.path.isfile(f):
                bins.append(f)

    fws: set[str] = set(ALWAYS_KEEP_FULL_FRAMEWORKS)
    pfws: set[str] = set(ALWAYS_KEEP_FULL_PRIVATE_FRAMEWORKS)
    for b in bins:
        try:
            out = subprocess.check_output(["otool", "-L", b], text=True, stderr=subprocess.DEVNULL)
        except Exception:
            continue
        for line in out.splitlines()[1:]:
            p = line.strip().split(" ", 1)[0]
            m1 = re.match(r"^/System/Library/Frameworks/([^/]+\.framework)/", p)
            if m1 and m1.group(1) not in EXCLUDED_HOST_FRAMEWORKS:
                fws.add(m1.group(1))
            m2 = re.match(r"^/System/Library/PrivateFrameworks/([^/]+\.framework)/", p)
            if m2 and not is_excluded_private_fw(m2.group(1)):
                pfws.add(m2.group(1))

    # Also keep ALL *Settings*.framework in host PrivateFrameworks so every System Settings pane has its full UI kit
    pfw_dir = os.path.join(host_root, "System/Library/PrivateFrameworks")
    if os.path.isdir(pfw_dir):
        for name in os.listdir(pfw_dir):
            if name.endswith(".framework") and (
                "Settings" in name
                or "Preference" in name
                or "Safari" in name
                or "Disk" in name
                or "Storage" in name
                or "SystemProfiler" in name
            ):
                if not is_excluded_private_fw(name):
                    pfws.add(name)

    return fws, pfws


def get_extension_point(appex_path: str) -> str:
    plist = os.path.join(appex_path, "Contents/Info.plist")
    if not os.path.isfile(plist):
        return ""
    try:
        return subprocess.check_output(
            [
                "/usr/libexec/PlistBuddy", "-c",
                "Print :EXAppExtensionAttributes:EXExtensionPointIdentifier",
                plist,
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return ""


def load_audit_sets(audit_dir: Path) -> tuple[set[str], set[str]]:
    """Returns (active_paths, active_bundles) from files.tsv (`X|R|M|O|W` hits)."""
    active: set[str] = set()
    real_bundle_paths: set[str] = set()
    for line in (audit_dir / "files.tsv").read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split("\t")
        if len(p) < 6:
            continue
        flags, path = p[1], p[5]
        if any(c in flags for c in "XRMOW"):
            active.add(path)
        if any(c in flags for c in "XRM"):
            base = path.rsplit("/", 1)[-1]
            if base not in METADATA_ONLY_NAMES:
                real_bundle_paths.add(path)
    for line in (audit_dir / "execs.tsv").read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        p = line.split("\t")
        if p[0] == "U" and len(p) >= 7:
            active.add(p[5])
            active.add(p[6])
            real_bundle_paths.add(p[5])
            real_bundle_paths.add(p[6])
    return active, _extract_bundles(real_bundle_paths)


def _bundle_root_of(path: str) -> str | None:
    parts = [x for x in path.split("/") if x]
    if len(parts) >= 4 and parts[0] == "System" and parts[1] == "Library":
        cat = parts[2]
        if cat in (
            "PrivateFrameworks", "Frameworks", "CoreServices", "OnBoardingBundles",
            "Video", "Audio", "CoreImage", "Filesystems", "PreferencePanes",
            "Input Methods", "UserNotifications", "Spotlight", "SystemProfiler",
            "UserEventPlugins", "TextInput", "QuickLook", "Services",
        ):
            return f"/System/Library/{cat}/{parts[3]}"
        if cat == "ExtensionKit" and len(parts) >= 5 and parts[3] == "Extensions":
            return f"/System/Library/ExtensionKit/Extensions/{parts[4]}"
    return None


def _extract_bundles(paths: set[str]) -> set[str]:
    out: set[str] = set()
    for p in paths:
        b = _bundle_root_of(p)
        if b:
            out.add(b)
    return out


# ---------------------------------------------------------------------------
# Mach-O Universal/FAT `arm64`/`arm64e` Architecture Stripping
# ---------------------------------------------------------------------------

_FAT_MAGIC = 0xCAFEBABE
_FAT_MAGIC_64 = 0xCAFEBABF
_CPU_TYPE_X86_64 = 0x01000007
_CPU_TYPE_ARM64 = 0x0100000C
_CPU_TYPE_ARM64_32 = 0x0200000C
_CPU_SUBTYPE_ARM64E = 2
_MACHO_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")

# Extensions that are guaranteed non-Mach-O so we skip reading headers during planning.
_NON_MACHO_EXTS = frozenset({
    ".plist", ".strings", ".loctable", ".nib", ".storyboardc", ".car", ".icns",
    ".png", ".jpg", ".jpeg", ".gif", ".tiff", ".tif", ".webp", ".heic", ".svg", ".pdf",
    ".ttf", ".otf", ".ttc", ".woff", ".woff2",
    ".json", ".xml", ".html", ".htm", ".css", ".js", ".mjs", ".ts", ".txt", ".md",
    ".h", ".hpp", ".c", ".m", ".mm", ".swift", ".py", ".rb", ".sh", ".pl", ".awk",
    ".wav", ".aif", ".aiff", ".caf", ".mp3", ".m4a", ".aac", ".ogg", ".mov", ".mp4",
    ".zip", ".gz", ".bz2", ".xz", ".tar", ".lz4", ".zst", ".dmg", ".pkg",
    ".db", ".sqlite", ".sqlite3", ".sql", ".metallib",
    ".pem", ".crt", ".cer", ".der", ".p12", ".entitlements", ".xcconfig", ".modulemap",
    ".man",
})


def _arm_arch_name(cputype: int, cpusubtype: int) -> str | None:
    sub = cpusubtype & 0x00FFFFFF
    if cputype == _CPU_TYPE_ARM64:
        return "arm64e" if sub == _CPU_SUBTYPE_ARM64E else "arm64"
    if cputype == _CPU_TYPE_ARM64_32:
        return "arm64_32"
    return None


def classify_macho_for_x86_64(src_path: str, file_size: int) -> tuple[str, Any, int]:
    """Inspect a candidate file and decide how to strip arm64/arm64e slices.

    Returns `(action, spec, out_size)` where:
      - `("keep", None, file_size)`: copy unchanged
      - `("drop_arm64_only", None, 0)`: pure arm64/arm64e binary with no x86_64 slice; omit
      - `("slice", (foff, sz), sz)`: FAT binary with single remaining x86_64 slice; extract raw
        slice (bit-for-bit identical to `lipo -thin x86_64`, preserves LC_CODE_SIGNATURE)
      - `("lipo_remove", tuple_of_arm_arches, est_out_size)`: FAT binary with >=2 remaining x86_64
        slices (e.g. `x86_64 + x86_64h + arm64e`); strip only ARM slices via `lipo -remove`.
    """
    if file_size < 32:
        return ("keep", None, file_size)
    ext = os.path.splitext(src_path)[1].lower()
    if ext in _NON_MACHO_EXTS:
        return ("keep", None, file_size)
    try:
        with open(src_path, "rb") as f:
            hdr = f.read(4096)
            if len(hdr) < 12:
                return ("keep", None, file_size)
            magic_be, = struct.unpack(">I", hdr[:4])
            if hdr[:4] == b"\xcf\xfa\xed\xfe":
                ct, _ = struct.unpack("<II", hdr[4:12])
                if ct in (_CPU_TYPE_ARM64, _CPU_TYPE_ARM64_32):
                    return ("drop_arm64_only", None, 0)
                return ("keep", None, file_size)
            if magic_be not in (_FAT_MAGIC, _FAT_MAGIC_64):
                return ("keep", None, file_size)
            nfat, = struct.unpack(">I", hdr[4:8])
            if nfat == 0 or nfat > 10:
                return ("keep", None, file_size)
            is64 = (magic_be == _FAT_MAGIC_64)
            esize = 32 if is64 else 20
            if 8 + nfat * esize > len(hdr):
                return ("keep", None, file_size)

            arm_arches: list[str] = []
            keep_slices: list[tuple[int, int, int, int, int]] = []
            for i in range(nfat):
                off = 8 + i * esize
                if is64:
                    ct, cst, foff, sz, al = struct.unpack(">IIQQI", hdr[off:off + 28])
                else:
                    ct, cst, foff, sz, al = struct.unpack(">IIIII", hdr[off:off + 20])
                if foff + sz > file_size or sz == 0:
                    return ("keep", None, file_size)
                arm_nm = _arm_arch_name(ct, cst)
                if arm_nm is not None:
                    if arm_nm not in arm_arches:
                        arm_arches.append(arm_nm)
                else:
                    keep_slices.append((ct, cst, foff, sz, al))

            if not arm_arches:
                # No ARM slices (e.g. Metal GPU default.metallib or i386+x86_64): keep intact
                return ("keep", None, file_size)
            if not keep_slices:
                return ("drop_arm64_only", None, 0)

            # Verify kept slices are real Mach-O (not Java class / non-Mach-O collision)
            for _, _, foff, sz, _ in keep_slices:
                f.seek(foff)
                smag = f.read(8)
                if smag[:4] not in _MACHO_MAGICS and not smag.startswith(b"!<arch>\n"):
                    return ("keep", None, file_size)

            if len(keep_slices) == 1:
                _, _, foff, sz, _ = keep_slices[0]
                return ("slice", (foff, sz), sz)

            est_sz = sum(s[3] for s in keep_slices) + 4096 * len(keep_slices)
            return ("lipo_remove", tuple(arm_arches), min(est_sz, file_size))
    except OSError:
        return ("keep", None, file_size)


def _copy_file_slice(src_path: str, dst_path: str, slice_off: int, slice_len: int, mode: int) -> None:
    CHUNK = 1048576
    with open(src_path, "rb") as sf, open(dst_path, "wb") as df:
        sf.seek(slice_off)
        rem = slice_len
        while rem > 0:
            buf = sf.read(min(CHUNK, rem))
            if not buf:
                break
            df.write(buf)
            rem -= len(buf)
    os.chmod(dst_path, mode & 0o7777)


# ---------------------------------------------------------------------------
# Native Apple APFS `com.apple.decmpfs` Type 4 (64 KiB-chunked zlib) Writer
# ---------------------------------------------------------------------------

_LIBC: Any = None


def _get_libc():
    global _LIBC
    if _LIBC is None:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        libc.setxattr.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
            ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int,
        ]
        libc.setxattr.restype = ctypes.c_int
        libc.chflags.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
        libc.chflags.restype = ctypes.c_int
        _LIBC = libc
    return _LIBC


def write_file_decmpfs_type4(
    src_path: str,
    dst_path: str,
    mode: int,
    level: int = 6,
    zero_ranges: list[tuple[int, int]] | None = None,
    slice_range: tuple[int, int] | None = None,
) -> tuple[int, int]:
    """Copies `src_path` (or `slice_range=(off, len)`) -> `dst_path` using native APFS `decmpfs` Type 4."""
    CHUNK = 65536
    if slice_range is not None:
        slice_off, size = slice_range
    else:
        slice_off = 0
        size = os.path.getsize(src_path)
    if size == 0:
        with open(dst_path, "wb"):
            pass
        os.chmod(dst_path, mode & 0o7777)
        return 0, 0

    nchunks = (size + CHUNK - 1) // CHUNK
    rel = 4 + nchunks * 8
    entries: list[tuple[int, int]] = []
    parts: list[bytes] = []

    zr = zero_ranges or []
    z_idx = 0
    z_len = len(zr)
    zero_chunk_zlib = zlib.compress(b"\x00" * CHUNK, level)

    with open(src_path, "rb") as f:
        if slice_off:
            f.seek(slice_off)
        off = 0
        while off < size:
            blk = f.read(min(CHUNK, size - off))
            if not blk:
                break
            blen = len(blk)
            end = off + blen

            while z_idx < z_len and zr[z_idx][1] <= off:
                z_idx += 1

            if z_idx < z_len and zr[z_idx][0] < end:
                if zr[z_idx][0] <= off and zr[z_idx][1] >= end and blen == CHUNK:
                    payload = zero_chunk_zlib
                else:
                    ba = bytearray(blk)
                    k = z_idx
                    while k < z_len and zr[k][0] < end:
                        lo = max(zr[k][0], off) - off
                        hi = min(zr[k][1], end) - off
                        if hi > lo:
                            ba[lo:hi] = b"\x00" * (hi - lo)
                        k += 1
                    comp = zlib.compress(bytes(ba), level)
                    payload = comp if len(comp) < blen else (b"\xff" + bytes(ba))
            else:
                comp = zlib.compress(blk, level)
                payload = comp if len(comp) < blen else (b"\xff" + blk)

            entries.append((rel, len(payload)))
            parts.append(payload)
            rel += len(payload)
            off = end

    if not zr and rel + 310 >= int(size * 0.92):
        if slice_range is not None:
            _copy_file_slice(src_path, dst_path, slice_off, size, mode)
        else:
            shutil.copyfile(src_path, dst_path)
            os.chmod(dst_path, mode & 0o7777)
        return size, size

    data_payload_len = rel
    data_section_len = 4 + data_payload_len
    data_off = 256
    map_off = data_off + data_section_len

    hdr = bytearray(256)
    struct.pack_into(">IIII", hdr, 0, data_off, map_off, data_section_len, 50)
    rmap = bytearray(50)
    struct.pack_into(">HH", rmap, 24, 28, 50)
    struct.pack_into(">H4sHH", rmap, 28, 0, b"cmpf", 0, 10)
    struct.pack_into(">HhII", rmap, 38, 1, -1, 0, 0)
    dec4 = struct.pack("<IIQ", 0x636D7066, 4, size)

    with open(dst_path, "wb"):
        pass
    with open(dst_path + "/..namedfork/rsrc", "wb") as rf:
        rf.write(hdr)
        rf.write(struct.pack(">I", data_payload_len))
        rf.write(struct.pack("<I", nchunks))
        tbl = bytearray(nchunks * 8)
        for i, (r, c) in enumerate(entries):
            struct.pack_into("<II", tbl, i * 8, r, c)
        rf.write(tbl)
        for p in parts:
            rf.write(p)
        rf.write(rmap)

    libc = _get_libc()
    pb = dst_path.encode()
    if libc.setxattr(pb, b"com.apple.decmpfs", dec4, len(dec4), 0, 0) != 0:
        raise OSError(f"setxattr com.apple.decmpfs failed on {dst_path}")
    if libc.chflags(pb, 0x20) != 0:  # UF_COMPRESSED
        raise OSError(f"chflags UF_COMPRESSED failed on {dst_path}")
    os.chmod(dst_path, mode & 0o7777)
    return size, map_off + 50


def _worker_copy_batch(
    args: tuple[list[tuple[str, str, int, bool, Any]], int]
) -> tuple[int, int, int, int]:
    batch, level = args
    tot_log = 0
    tot_phys = 0
    cnt = 0
    skipped = 0
    for src, dst, mode, compress, thin_spec in batch:
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if thin_spec is None:
                if compress:
                    lg, ph = write_file_decmpfs_type4(src, dst, mode, level=level)
                    tot_log += lg
                    tot_phys += ph
                else:
                    shutil.copyfile(src, dst)
                    os.chmod(dst, mode & 0o7777)
                    sz = os.path.getsize(src)
                    tot_log += sz
                    tot_phys += sz
            elif thin_spec[0] == "slice":
                _, slice_off, slice_len = thin_spec
                if compress and slice_len >= 8192:
                    lg, ph = write_file_decmpfs_type4(
                        src, dst, mode, level=level, slice_range=(slice_off, slice_len)
                    )
                    tot_log += lg
                    tot_phys += ph
                else:
                    _copy_file_slice(src, dst, slice_off, slice_len, mode)
                    tot_log += slice_len
                    tot_phys += slice_len
            elif thin_spec[0] == "lipo_remove":
                _, arm_arches = thin_spec
                fd, tmp_path = tempfile.mkstemp(prefix="rxnu_lipo_")
                os.close(fd)
                try:
                    cmd = ["lipo", src]
                    for ar in arm_arches:
                        cmd.extend(["-remove", ar])
                    cmd.extend(["-output", tmp_path])
                    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if compress:
                        lg, ph = write_file_decmpfs_type4(tmp_path, dst, mode, level=level)
                        tot_log += lg
                        tot_phys += ph
                    else:
                        shutil.copyfile(tmp_path, dst)
                        os.chmod(dst, mode & 0o7777)
                        sz = os.path.getsize(tmp_path)
                        tot_log += sz
                        tot_phys += sz
                finally:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
            cnt += 1
        except PermissionError:
            skipped += 1
    return cnt, tot_log, tot_phys, skipped


def _worker_dsc_file(
    args: tuple[str, str, int, int, list[tuple[int, int]]]
) -> tuple[str, int, int, float]:
    src, dst, mode, level, zero_ranges = args
    t0 = time.monotonic()
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    lg, ph = write_file_decmpfs_type4(src, dst, mode, level=level, zero_ranges=zero_ranges)
    return os.path.basename(src), lg, ph, time.monotonic() - t0


def merge_intervals(ivs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not ivs:
        return []
    ivs = sorted(ivs)
    out = [ivs[0]]
    for a, b in ivs[1:]:
        if a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def compute_dsc_zero_ranges(audit_dir: Path, dsc_mode: str) -> dict[str, list[tuple[int, int]]]:
    if dsc_mode == "lossless":
        return {}

    dsc_files: dict[int, tuple[str, int]] = {}
    for line in (audit_dir / "dsc_map.tsv").read_text().splitlines():
        if line.startswith("F\t"):
            p = line.split("\t")
            dsc_files[int(p[1])] = (os.path.basename(p[7]), int(p[2]))

    if dsc_mode == "prune-unused-dylibs":
        dylibs = json.loads((audit_dir / "dsc_dylib_spans.json").read_text())
        by_sc: dict[int, list[tuple[int, int]]] = defaultdict(list)
        for d in dylibs:
            if d["text_fault"] == 0:
                for sp in d["spans"]:
                    if sp["seg"] == "__TEXT":
                        a = max((sp["off_start"] + 4095) & ~4095, 1048576)
                        b = sp["off_end"] & ~4095
                        if b > a:
                            by_sc[sp["subcache"]].append((a, b))
        return {dsc_files[idx][0]: merge_intervals(ivs) for idx, ivs in by_sc.items() if idx in dsc_files}

    if dsc_mode == "prune-unfaulted-pages":
        used_by_sc: dict[int, list[tuple[int, int]]] = defaultdict(list)
        for idx in dsc_files:
            used_by_sc[idx].append((0, 1048576))
        for line in (audit_dir / "dsc_ranges.tsv").read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            p = line.split("\t")
            idx = int(p[0])
            off = int(p[4], 16)
            blen = int(p[5], 16)
            used_by_sc[idx].append((off, off + blen))
        zero_map: dict[str, list[tuple[int, int]]] = {}
        for idx, (base, flen) in dsc_files.items():
            kept = merge_intervals(used_by_sc[idx])
            zeros: list[tuple[int, int]] = []
            cur = 0
            for a, b in kept:
                if a > cur:
                    zeros.append((cur, min(a, flen)))
                cur = max(cur, b)
            if cur < flen:
                zeros.append((cur, flen))
            zero_map[base] = zeros
        return zero_map

    raise ValueError(f"Unknown --dsc-mode: {dsc_mode}")


# ---------------------------------------------------------------------------
# Tree Collector for Clean Host macOS 26.7.3 System Volume (`--host-system`)
# ---------------------------------------------------------------------------

def add_subtree(
    src_base: str,
    dst_rel_base: str,
    reg_map: dict[str, tuple[str, int, bool]],
    link_map: dict[str, str],
    dirs_set: set[str],
    compress: bool,
    strip_foreign_lproj: bool = False,
    exclude_names: set[str] | None = None,
    ignore_existing: bool = False,
) -> None:
    """Recursively adds `src_base` into the plan at `dst_rel_base`, preserving empty dirs & symlinks."""
    if not os.path.lexists(src_base):
        return
    if os.path.islink(src_base):
        if not (ignore_existing and dst_rel_base in link_map):
            link_map[dst_rel_base] = os.readlink(src_base)
        return
    if os.path.isfile(src_base):
        if ignore_existing and dst_rel_base in reg_map:
            return
        try:
            st = os.lstat(src_base)
            if os.access(src_base, os.R_OK):
                reg_map[dst_rel_base] = (src_base, st.st_mode, compress and st.st_size >= 8192)
        except OSError:
            pass
        return

    dirs_set.add(dst_rel_base)
    excl = exclude_names or set()
    for dirpath, dirnames, filenames in os.walk(src_base, followlinks=False):
        sub_rel = dirpath[len(src_base):]
        rel_dir = (dst_rel_base.rstrip("/") + sub_rel) if sub_rel else dst_rel_base
        dirs_set.add(rel_dir)

        keep_d = []
        for dn in dirnames:
            if dn in excl:
                continue
            if strip_foreign_lproj and dn.endswith(".lproj") and dn not in KEEP_LPROJS:
                continue
            full_d = os.path.join(dirpath, dn)
            rel_d = rel_dir.rstrip("/") + "/" + dn
            if os.path.islink(full_d):
                if not (ignore_existing and rel_d in link_map):
                    link_map[rel_d] = os.readlink(full_d)
            else:
                keep_d.append(dn)
        dirnames[:] = keep_d

        for fn in filenames:
            if fn in excl:
                continue
            full_f = os.path.join(dirpath, fn)
            rel_f = rel_dir.rstrip("/") + "/" + fn
            try:
                st = os.lstat(full_f)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                if not (ignore_existing and rel_f in link_map):
                    link_map[rel_f] = os.readlink(full_f)
            elif stat.S_ISREG(st.st_mode):
                if ignore_existing and rel_f in reg_map:
                    continue
                if os.access(full_f, os.R_OK):
                    reg_map[rel_f] = (full_f, st.st_mode, compress and st.st_size >= 8192)


def collect_host_system_plan(
    active_paths: set[str],
    active_bundles: set[str],
    compress_sys: bool,
    strip_arm64: bool = True,
) -> tuple[list[tuple[str, str, int, bool, Any]], list[tuple[str, str]], list[str], dict[str, int]]:
    """Builds a clean macOS 26.7.3 System plan directly from host `/`:
    - ZERO pruning on System Settings, Safari, TextEdit, Disk Utility, System Information,
      Preview, Activity Monitor, Console, Terminal, App Store, Font Book, Calculator, Clock,
      Stickies, Screenshot, Mission Control, and ALL their runtime frameworks & plugins.
    - Audit-guided pruning ONLY on unrelated background daemons, unused PrivateFrameworks/Frameworks,
      Audio/Tunings, CIInpainting.cifilter, and unused /usr/share bloat.
    """
    reg_map: dict[str, tuple[str, int, bool]] = {}
    link_map: dict[str, str] = {}
    dirs_set: set[str] = {
        "/System/Library/dyld",
        "/System/Library/CoreServices",
        "/System/Library/Frameworks",
        "/System/Library/PrivateFrameworks",
        "/System/Library/Fonts",
        "/System/Library/Desktop Pictures",
        "/System/Applications/Utilities",
        "/System/Volumes/Data",
        "/System/Volumes/Preboot/Cryptexes/OS/System/Library",
        "/System/Volumes/Preboot/Cryptexes/App/System/Applications",
        "/System/Volumes/Preboot/Cryptexes/App/System/Library",
        "/System/Cryptexes",
        "/usr/local", "/Users", "/Applications", "/Library",
        "/private", "/Volumes", "/opt", "/cores", "/dev",
    }

    # Standard root & Cryptex symlinks (matches populate_system.sh)
    link_map["/etc"] = "private/etc"
    link_map["/tmp"] = "private/tmp"
    link_map["/var"] = "private/var"
    link_map["/System/Cryptexes/OS"] = "../../System/Volumes/Preboot/Cryptexes/OS"
    link_map["/System/Cryptexes/App"] = "../../System/Volumes/Preboot/Cryptexes/App"
    link_map["/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"] = "/System/Library/dyld"
    link_map["/System/Applications/Safari.app"] = "/System/Cryptexes/App/System/Applications/Safari.app"

    # 1. ALL 16 desktop apps + Cryptex Safari.app + ALL Safari StagedFrameworks — 100% UN-PRUNED!
    for app in PRESERVED_SYSTEM_APPS:
        src = f"/System/Applications/{app}"
        if os.path.exists(src):
            add_subtree(src, src, reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=False)
    for util in PRESERVED_UTILITY_APPS:
        src = f"/System/Applications/Utilities/{util}"
        if os.path.exists(src):
            add_subtree(src, src, reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=False)
    add_subtree(
        "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app",
        "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app",
        reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=False,
    )
    add_subtree(
        "/System/Volumes/Preboot/Cryptexes/App/System/Library/StagedFrameworks",
        "/System/Volumes/Preboot/Cryptexes/App/System/Library/StagedFrameworks",
        reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=False,
    )

    # 2. ALL Settings ExtensionKit extensions + ExtensionPoints — 100% UN-PRUNED!
    add_subtree(
        "/System/Library/ExtensionKit/ExtensionPoints",
        "/System/Library/ExtensionKit/ExtensionPoints",
        reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=False,
    )
    for a in sorted(glob.glob("/System/Library/ExtensionKit/Extensions/*.appex")):
        if get_extension_point(a) in SETTINGS_EX_POINTS:
            add_subtree(a, a, reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=False)

    # 3. Essential /System/Library/* dirs (SystemProfiler, PreferencePanes, Filesystems, QuickLook, Services, Video, etc.) — 100% UN-PRUNED!
    for sub in sorted(KEEP_FULL_SYSLIB_DIRS):
        src = f"/System/Library/{sub}"
        if os.path.exists(src):
            # Keep every single file inside SystemProfiler, PreferencePanes, Filesystems, QuickLook, Services, Video, etc.!
            add_subtree(src, src, reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=False)

    # CoreImage filters (keep all except 108 MiB ML CIInpainting.cifilter)
    if os.path.isdir("/System/Library/CoreImage"):
        add_subtree(
            "/System/Library/CoreImage",
            "/System/Library/CoreImage",
            reg_map, link_map, dirs_set, compress_sys,
            strip_foreign_lproj=True,
            exclude_names={"CIInpainting.cifilter"},
        )

    # Audio (keep Plug-Ins & Sounds for System Settings Sound pane, drop 164 MiB hardware Tunings)
    if os.path.isdir("/System/Library/Audio"):
        add_subtree(
            "/System/Library/Audio",
            "/System/Library/Audio",
            reg_map, link_map, dirs_set, compress_sys,
            strip_foreign_lproj=True,
            exclude_names={"Tunings"},
        )

    # Desktop Pictures (Solid Colors + lightweight wallpaper + plist for Wallpaper pane)
    if os.path.isdir("/System/Library/Desktop Pictures"):
        dp = "/System/Library/Desktop Pictures"
        for item in (".orderedPictures.plist", "Solid Colors"):
            p = f"{dp}/{item}"
            if os.path.exists(p):
                add_subtree(p, p, reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=True)
        for wp in ("Sequoia.heic", "Sonoma.heic", "Ventura Graphic.heic", "Monterey Graphic.heic"):
            p = f"{dp}/{wp}"
            if os.path.isfile(p):
                add_subtree(p, p, reg_map, link_map, dirs_set, compress_sys)
                break

    # Perl runtime core (required by /usr/bin/perl on-disk linkage, 2.3 MiB)
    if os.path.isdir("/System/Library/Perl/5.34/darwin-thread-multi-2level/CORE"):
        add_subtree(
            "/System/Library/Perl/5.34/darwin-thread-multi-2level/CORE",
            "/System/Library/Perl/5.34/darwin-thread-multi-2level/CORE",
            reg_map, link_map, dirs_set, compress_sys,
        )

    # IOStorageFamily.kext disk icons
    kx = "/System/Library/Extensions/IOStorageFamily.kext/Contents"
    for item in ("Info.plist", "version.plist", "Resources"):
        p = f"{kx}/{item}"
        if os.path.exists(p):
            add_subtree(p, p, reg_map, link_map, dirs_set, compress_sys)

    # 4. Full primary /System/Library/Fonts (same as populate_system.sh — all system/CJK/Emoji/Latin fonts for TextEdit, Safari, Font Book!)
    if os.path.isdir("/System/Library/Fonts"):
        add_subtree(
            "/System/Library/Fonts",
            "/System/Library/Fonts",
            reg_map, link_map, dirs_set, compress_sys,
            exclude_names={"Supplemental"},
        )
        for f in sorted(KEEP_SUPPLEMENTAL_FONTS):
            p = f"/System/Library/Fonts/Supplemental/{f}"
            if os.path.isfile(p):
                add_subtree(p, p, reg_map, link_map, dirs_set, compress_sys)

    # 5. CoreServices: keep all active CoreServices apps/bundles + top-level files/plists (Finder, Dock, ControlCenter, WindowManager, CoreTypes, SystemAppearance, IconsetResources, WallpaperAgent, TextInputMenuAgent, powerd, launchservicesd, iconservices*, appleeventsd, pbs, etc.)
    cs_dir = "/System/Library/CoreServices"
    keep_cs_extra = {
        "Finder.app", "Dock.app", "ControlCenter.app", "WindowManager.app",
        "loginwindow.app", "SystemUIServer.app", "DiskImageMounter.app",
        "WallpaperAgent.app", "TextInputMenuAgent.app", "CoreServicesUIAgent.app",
        "CoreTypes.bundle", "SystemAppearance.bundle", "IconsetResources.bundle",
        "powerd.bundle", "QuickLookUIService.xpc", "Spotlight.app",
        "NotificationCenter.app", "OpenDirectoryConfigUI.app",
        "Installer.app", "HelpViewer.app", "Software Update.app",
        "SystemVersion.plist", "SystemVersionCompat.plist",
    }
    for cs_app in ("About This Mac.app", "Archive Utility.app", "Keychain Access.app"):
        p = f"{cs_dir}/Applications/{cs_app}"
        if os.path.exists(p):
            add_subtree(p, p, reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=False)
    for name in sorted(os.listdir(cs_dir)):
        full = f"{cs_dir}/{name}"
        if (
            name in keep_cs_extra
            or full in active_bundles
            or full in active_paths
            or os.path.isfile(full)
            or os.path.islink(full)
        ):
            # Exclude huge non-desktop Apple apps if somehow present
            if name in ("Setup Assistant.app", "Siri.app", "iCloud+.app", "RemoteManagement",
                        "RawCameraSupport.bundle", "ManagedClient.app", "Diagnostics Reporter.app",
                        "Feedback Assistant.app", "Tips.app",
                        "Install in Progress.app", "Photo Library Migration Utility.app"):
                continue
            add_subtree(full, full, reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=True)

    # 6. Frameworks & PrivateFrameworks:
    #    Keep 100% UN-PRUNED (minus foreign *.lproj) every Framework & PrivateFramework linked by
    #    all 16 apps + Settings appexes + SystemProfiler + PreferencePanes + audit active_bundles!
    linked_fws, linked_pfws = scan_preserved_app_linked_frameworks("/")
    for b in active_bundles:
        if b.startswith("/System/Library/Frameworks/"):
            nm = b.split("/")[4]
            if nm not in EXCLUDED_HOST_FRAMEWORKS:
                linked_fws.add(nm)
        elif b.startswith("/System/Library/PrivateFrameworks/"):
            nm = b.split("/")[4]
            if not is_excluded_private_fw(nm):
                linked_pfws.add(nm)

    print(f"[slim] Preserving {len(linked_fws)} Frameworks & {len(linked_pfws)} PrivateFrameworks intact (full closure of Settings & 16 apps + audit)")
    for nm in sorted(linked_fws):
        p = f"/System/Library/Frameworks/{nm}"
        if os.path.exists(p):
            add_subtree(p, p, reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=True)
    for nm in sorted(linked_pfws):
        p = f"/System/Library/PrivateFrameworks/{nm}"
        if os.path.exists(p):
            add_subtree(p, p, reg_map, link_map, dirs_set, compress_sys, strip_foreign_lproj=True)

    # Merge OS Cryptex intact at its canonical path (Frameworks/PrivateFrameworks/usr/etc. — ~108 MiB logical,
    # target of /System/Library/Frameworks/WebKit.framework & PrivateFrameworks/Safari*.framework symlinks!)
    cx_root = "/System/Volumes/Preboot/Cryptexes/OS"
    for cx_sub in (
        "System/Library/Frameworks",
        "System/Library/PrivateFrameworks",
        "System/Library/CoreServices",
        "System/Library/Extensions",
        "System/Library/HIDPlugins",
        "System/Library/MediaCapture",
        "usr",
    ):
        src_cx = f"{cx_root}/{cx_sub}"
        if os.path.exists(src_cx):
            add_subtree(
                src_cx,
                src_cx,
                reg_map, link_map, dirs_set, compress_sys,
                strip_foreign_lproj=False,
            )

    # Also merge OS Cryptex on-disk /usr/lib dylibs (e.g. libLaunchServicesSupport.dylib) and any non-symlink
    # frameworks (e.g. PlugInKitDaemon.framework) into /usr/lib & /System/Library/* without clobbering symlinks.
    cx_usr_lib = f"{cx_root}/usr/lib"
    if os.path.isdir(cx_usr_lib):
        add_subtree(cx_usr_lib, "/usr/lib", reg_map, link_map, dirs_set, compress_sys, ignore_existing=True)
    for cat, allowed in (("Frameworks", linked_fws), ("PrivateFrameworks", linked_pfws)):
        cx_cat = f"{cx_root}/System/Library/{cat}"
        if os.path.isdir(cx_cat):
            for nm in sorted(os.listdir(cx_cat)):
                dst_fw = f"/System/Library/{cat}/{nm}"
                if dst_fw in link_map:
                    continue
                if nm in allowed or (cat == "PrivateFrameworks" and not is_excluded_private_fw(nm) and nm in ("PlugInKitDaemon.framework",)):
                    add_subtree(
                        f"{cx_cat}/{nm}",
                        dst_fw,
                        reg_map, link_map, dirs_set, compress_sys,
                        strip_foreign_lproj=True,
                        ignore_existing=True,
                    )

    # 7. Core UNIX binaries: 100% of /bin, /sbin, /usr/lib; whitelisted + audited /usr/bin, /usr/sbin, /usr/libexec, /usr/share
    for d in ("/bin", "/sbin", "/usr/lib"):
        add_subtree(d, d, reg_map, link_map, dirs_set, compress_sys)

    for d, allow in (("/usr/bin", KEEP_CLI_BINARIES), ("/usr/sbin", KEEP_CLI_BINARIES), ("/usr/libexec", KEEP_LIBEXEC_BINARIES)):
        for nm in sorted(os.listdir(d)):
            full = f"{d}/{nm}"
            if nm in allow or full in active_paths:
                add_subtree(full, full, reg_map, link_map, dirs_set, compress_sys)

    # /usr/share
    for nm in sorted(os.listdir("/usr/share")):
        full = f"/usr/share/{nm}"
        if nm == "locale":
            for loc in sorted(os.listdir(full)):
                if any(loc.startswith(pfx) for pfx in KEEP_LOCALE_PREFIXES):
                    add_subtree(f"{full}/{loc}", f"{full}/{loc}", reg_map, link_map, dirs_set, compress_sys)
        elif nm in KEEP_USR_SHARE_TOP or full in active_paths:
            add_subtree(full, full, reg_map, link_map, dirs_set, compress_sys)

    # 8. Also include any remaining direct audit active_paths on host (resolved via realpath so we never
    #    place regular files beneath a symlink ancestor like /etc, Versions/Current, or WebKit.framework).
    skip_prefixes = (
        "/System/Library/dyld", "/System/Volumes/Data", "/private", "/Users",
        "/usr/local", "/Library", "/dev", "/tmp", "/var", "/etc", "/Volumes",
    )
    for ap in sorted(active_paths):
        if ap.startswith(skip_prefixes):
            continue
        if not os.path.lexists(ap):
            continue
        real_ap = os.path.realpath(ap)
        if real_ap.startswith(skip_prefixes):
            continue
        if real_ap in reg_map or real_ap in link_map:
            continue
        if os.path.isfile(real_ap) and not os.path.islink(real_ap) and os.access(real_ap, os.R_OK):
            st = os.lstat(real_ap)
            reg_map[real_ap] = (real_ap, st.st_mode, compress_sys and st.st_size >= 8192)
            dirs_set.add(os.path.dirname(real_ap))

    # Sanity-guard: never let a symlink collide with a directory or regular file, or sit above either
    link_keys = set(link_map.keys())
    def _has_link_anc(p: str) -> bool:
        cur = ""
        for seg in p.split("/")[1:-1]:
            cur += "/" + seg
            if cur in link_keys:
                return True
        return False

    dirs_set = {d for d in dirs_set if d not in link_keys and not _has_link_anc(d)}
    for rel in list(reg_map.keys()):
        if rel in link_keys or _has_link_anc(rel):
            del reg_map[rel]

    raw_reg_files = [(src, rel, mode, comp) for rel, (src, mode, comp) in sorted(reg_map.items())]
    reg_files: list[tuple[str, str, int, bool, Any]] = []
    kept_bytes = 0
    orig_bytes = 0
    thinned_slice_files = 0
    thinned_lipo_files = 0
    dropped_arm64_only = 0
    arm64_saved_bytes = 0

    for src, rel, mode, comp in raw_reg_files:
        sz = os.lstat(src).st_size
        orig_bytes += sz
        if strip_arm64:
            action, spec, out_sz = classify_macho_for_x86_64(src, sz)
            if action == "drop_arm64_only":
                dropped_arm64_only += 1
                arm64_saved_bytes += sz
                continue
            elif action == "slice":
                thinned_slice_files += 1
                arm64_saved_bytes += max(0, sz - out_sz)
                reg_files.append((src, rel, mode, comp, ("slice", spec[0], spec[1])))
                kept_bytes += out_sz
                continue
            elif action == "lipo_remove":
                thinned_lipo_files += 1
                arm64_saved_bytes += max(0, sz - out_sz)
                reg_files.append((src, rel, mode, comp, ("lipo_remove", spec)))
                kept_bytes += out_sz
                continue
        reg_files.append((src, rel, mode, comp, None))
        kept_bytes += sz

    symlinks = sorted(link_map.items())
    dirs = sorted(dirs_set)
    stats = {
        "kept_files": len(reg_files),
        "dropped_files": dropped_arm64_only,
        "kept_bytes": kept_bytes,
        "orig_bytes": orig_bytes,
        "dropped_bytes": arm64_saved_bytes,
        "thinned_slice_files": thinned_slice_files,
        "thinned_lipo_files": thinned_lipo_files,
        "dropped_arm64_only": dropped_arm64_only,
        "symlinks": len(symlinks),
    }
    return reg_files, symlinks, dirs, stats


def collect_data_plan(
    src_data: Path, compress_usrlocal: bool
) -> tuple[list[tuple[str, str, int, bool]], list[tuple[str, str]], list[str], dict[str, int]]:
    """Preserves 100% of Data volume files, optionally compressing static `/usr/local` files >= 16 KiB."""
    src_str = str(src_data)
    reg_files: list[tuple[str, str, int, bool]] = []
    symlinks: list[tuple[str, str]] = []
    dirs: list[str] = []
    stats = {"files": 0, "bytes": 0, "compressed_candidates_bytes": 0, "symlinks": 0}

    for dirpath, dirnames, filenames in os.walk(src_str, followlinks=False):
        rel_dir = dirpath[len(src_str):] or "/"
        if rel_dir == "/":
            dirnames[:] = [d for d in dirnames if not d.startswith(".Spotlight") and d != ".fseventsd" and d != ".Trashes"]
        dirs.append(rel_dir)

        keep_subdirs = []
        for dn in dirnames:
            full_d = os.path.join(dirpath, dn)
            rel_d = rel_dir.rstrip("/") + "/" + dn
            if os.path.islink(full_d):
                symlinks.append((rel_d, os.readlink(full_d)))
                stats["symlinks"] += 1
            else:
                keep_subdirs.append(dn)
        dirnames[:] = keep_subdirs

        for fn in filenames:
            if rel_dir == "/" and fn.startswith(".DS_Store"):
                continue
            full = os.path.join(dirpath, fn)
            rel = rel_dir.rstrip("/") + "/" + fn
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                symlinks.append((rel, os.readlink(full)))
                stats["symlinks"] += 1
            elif stat.S_ISREG(st.st_mode):
                sz = st.st_size
                do_comp = compress_usrlocal and rel.startswith("/usr/local/") and sz >= 16384
                reg_files.append((full, rel, st.st_mode, do_comp))
                stats["files"] += 1
                stats["bytes"] += sz
                if do_comp:
                    stats["compressed_candidates_bytes"] += sz

    return reg_files, symlinks, dirs, stats


def attach_raw_image(img: Path, readonly: bool = True) -> tuple[str, Path, Path]:
    cmd = ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nobrowse"]
    cmd.append("-readonly" if readonly else "-readwrite")
    cmd.append(str(img))
    out = subprocess.check_output(cmd, text=True)
    dev = out.splitlines()[0].split()[0]
    sys_mp: Path | None = None
    data_mp: Path | None = None
    for line in out.splitlines():
        cols = line.split("\t")
        if len(cols) >= 3:
            mp = cols[-1].strip()
            if mp.startswith("/Volumes/Macintosh HD - Data"):
                data_mp = Path(mp)
            elif mp.startswith("/Volumes/Macintosh HD") and " - Data" not in mp:
                sys_mp = Path(mp)
    if sys_mp is None or data_mp is None:
        subprocess.run(["hdiutil", "detach", dev], check=False)
        raise RuntimeError(f"Failed to locate both APFS volumes in {img}:\n{out}")
    return dev, sys_mp, data_mp


def create_empty_dual_apfs_image(out_img: Path, size_mib: int) -> tuple[str, Path, Path]:
    out_img.unlink(missing_ok=True)
    with open(out_img, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)

    out = subprocess.check_output(
        ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount", str(out_img)],
        text=True,
    )
    disk_dev = out.splitlines()[0].split()[0]
    try:
        apfs_mib = size_mib - 32
        subprocess.run(
            ["diskutil", "partitionDisk", disk_dev, "GPT", "APFS", "RXNU_TMP", f"{apfs_mib}M"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        apfs_list = subprocess.check_output(["diskutil", "apfs", "list"], text=True)
        container_dev = None
        cur_cont = None
        for line in apfs_list.splitlines():
            if "Container disk" in line:
                for tok in line.split():
                    if tok.startswith("disk"):
                        cur_cont = tok.strip()
            if f"{os.path.basename(disk_dev)}s" in line and "APFS Physical Store" in line:
                container_dev = cur_cont
                break
        if not container_dev:
            raise RuntimeError(f"Could not find APFS container for {disk_dev}")

        vol_devs = []
        in_cont = False
        for line in apfs_list.splitlines():
            if f"Container {container_dev}" in line:
                in_cont = True
            elif in_cont and "Container disk" in line:
                break
            elif in_cont and "APFS Volume Disk (Role):" in line:
                for tok in line.split():
                    if tok.startswith(container_dev + "s"):
                        vol_devs.append(tok)
        for vd in vol_devs:
            subprocess.run(["diskutil", "apfs", "deleteVolume", vd], check=True, stdout=subprocess.DEVNULL)

        subprocess.run(
            ["diskutil", "apfs", "addVolume", container_dev, "APFS", "Macintosh HD - Data", "-role", "D"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            ["diskutil", "apfs", "addVolume", container_dev, "APFS", "Macintosh HD", "-role", "S"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        info = subprocess.check_output(["diskutil", "apfs", "list", container_dev], text=True)
        sys_mp: Path | None = None
        data_mp: Path | None = None
        cur_name = ""
        for line in info.splitlines():
            if "Name (Case-insensitive):" in line or "Name:" in line:
                cur_name = line.split(":", 1)[1].strip()
            if "Mount Point:" in line:
                mp = line.split(":", 1)[1].strip()
                if mp.startswith("/Volumes/"):
                    if " - Data" in cur_name or " - Data" in mp:
                        data_mp = Path(mp)
                    else:
                        sys_mp = Path(mp)
        if sys_mp is None or data_mp is None:
            raise RuntimeError(f"Failed to locate mounted new APFS volumes on {container_dev}:\n{info}")
        return disk_dev, sys_mp, data_mp
    except Exception:
        subprocess.run(["hdiutil", "detach", "-force", disk_dev], check=False)
        raise


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src-img", type=Path, required=True, help="Source dual-volume desktop image (provides Data volume, and System unless --host-system)")
    ap.add_argument("--host-system", action="store_true", help="Source clean un-pruned System Settings & common apps directly from host macOS 26.7.3 '/'")
    ap.add_argument("--audit-dir", type=Path, required=True, help="Audit directory from desktop_audit.py")
    ap.add_argument("--rootfs-dir", type=Path, default=Path("/Volumes/DATA1/rxnu_desktop_26/rootfs_desktop_26"))
    ap.add_argument("--out-img", type=Path, default=None, help="Output slimmed raw image path")
    ap.add_argument(
        "--dsc-mode",
        choices=("lossless", "prune-unused-dylibs", "prune-unfaulted-pages"),
        default="lossless",
        help="Special handling mode for dyld_shared_cache (default: lossless Type 4 zlib)",
    )
    ap.add_argument("--zlib-level", type=int, default=6, help="zlib compression level 1..9 (default: 6)")
    ap.add_argument("--no-compress-sys", action="store_true")
    ap.add_argument("--no-compress-data", action="store_true")
    ap.add_argument("--keep-arm64", action="store_true", help="Keep arm64/arm64e Mach-O slices and arm64-only binaries (default: strip to pure x86_64)")
    ap.add_argument("--size-mib", type=int, default=0, help="Explicit output image size in MiB (0 = auto-size with headroom)")
    ap.add_argument("--workers", type=int, default=max(1, min(os.cpu_count() or 4, 8)))
    ap.add_argument("--plan-only", action="store_true")
    args = ap.parse_args()

    t_start = time.monotonic()
    active_paths, active_bundles = load_audit_sets(args.audit_dir)
    dsc_zeros = compute_dsc_zero_ranges(args.audit_dir, args.dsc_mode)
    strip_arm64 = not args.keep_arm64
    print(f"[slim] Loaded audit: {len(active_paths)} active paths, {len(active_bundles)} active bundles, dsc_mode={args.dsc_mode}, host_system={args.host_system}, strip_arm64={strip_arm64}")

    src_dev, src_sys, src_data = attach_raw_image(args.src_img, readonly=True)
    dst_dev: str | None = None
    try:
        if not args.host_system:
            raise SystemExit("Use --host-system to rebuild cleanly from host macOS 26.7.3 with zero-pruning preservation for Settings & all common apps.")

        sys_files, sys_links, sys_dirs, sys_st = collect_host_system_plan(
            active_paths, active_bundles, compress_sys=not args.no_compress_sys, strip_arm64=strip_arm64
        )
        data_files, data_links, data_dirs, data_st = collect_data_plan(
            src_data, compress_usrlocal=not args.no_compress_data
        )

        # Source DSC from host OS Cryptex (or src_sys if identical)
        dsc_dir = Path("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld")
        dsc_entries = sorted(p for p in dsc_dir.iterdir() if p.is_file() and p.name.startswith("dyld_shared_cache_x86_64h"))
        dsc_logical = sum(p.stat().st_size for p in dsc_entries)
        dsc_zero_bytes = sum(sum(b - a for a, b in dsc_zeros.get(p.name, [])) for p in dsc_entries)

        est_sys_mib = (sys_st["kept_bytes"] * (0.50 if not args.no_compress_sys else 1.0)) / 1048576
        est_dsc_mib = ((dsc_logical - dsc_zero_bytes) * 0.35) / 1048576
        est_data_mib = (
            (data_st["bytes"] - data_st["compressed_candidates_bytes"])
            + data_st["compressed_candidates_bytes"] * (0.49 if not args.no_compress_data else 1.0)
        ) / 1048576
        est_total_mib = est_sys_mib + est_dsc_mib + est_data_mib

        print("\n=== SLIMMING PLAN SUMMARY (ZERO-PRUNING ON SETTINGS & ALL 16 APPS) ===")
        print(f"Non-DSC System : keep {sys_st['kept_files']:,} files ({sys_st['kept_bytes']/1048576:.1f} MiB logical -> ~{est_sys_mib:.0f} MiB Type 4 zlib), {sys_st['symlinks']:,} symlinks")
        if strip_arm64:
            print(
                f"Arch thinning  : {sys_st['thinned_slice_files']:,} FAT->thin x86_64 + "
                f"{sys_st['thinned_lipo_files']:,} multi-x86 lipo -remove + "
                f"{sys_st['dropped_arm64_only']:,} arm64-only dropped "
                f"(saved {sys_st['dropped_bytes']/1048576:.1f} MiB logical)"
            )
        print(f"dyld_shared_cache ({args.dsc_mode}): {len(dsc_entries)} files, {dsc_logical/1048576:.1f} MiB logical (zeroed {dsc_zero_bytes/1048576:.1f} MiB -> ~{est_dsc_mib:.0f} MiB Type 4 zlib)")
        print(f"Data volume (100% intact): {data_st['files']:,} files ({data_st['bytes']/1048576:.1f} MiB logical -> ~{est_data_mib:.0f} MiB physical)")
        print(f"Estimated total APFS used: ~{est_total_mib/1024:.2f} GiB (original: ~14.7 GiB used / 20.0 GiB raw)")

        if args.plan_only:
            return 0

        if args.out_img is None:
            print("ERROR: --out-img is required unless --plan-only is set", file=sys.stderr)
            return 2

        if args.size_mib > 0:
            target_mib = args.size_mib
        else:
            raw_est = int(est_total_mib + 1400)
            target_mib = ((raw_est + 255) // 256) * 256
        print(f"\n[slim] Creating fresh dual-volume APFS image {args.out_img} ({target_mib} MiB = {target_mib/1024:.2f} GiB)...")
        dst_dev, dst_sys, dst_data = create_empty_dual_apfs_image(args.out_img, target_mib)
        print(f"[slim] Mounted new volumes: SYS={dst_sys} DATA={dst_data}")

        # 1. Skeleton dirs & symlinks on System
        for d in sys_dirs:
            os.makedirs(str(dst_sys) + d, exist_ok=True)
        for rel, target in sys_links:
            dst_p = str(dst_sys) + rel
            os.makedirs(os.path.dirname(dst_p), exist_ok=True)
            if os.path.lexists(dst_p):
                os.unlink(dst_p)
            os.symlink(target, dst_p)

        # 2. Parallel copy + arm64/arm64e thinning + Type 4 zlib for Non-DSC System
        print(f"[slim] Copying, thinning & compressing {len(sys_files):,} System files across {args.workers} workers...")
        t1 = time.monotonic()
        sys_tasks = [(src, str(dst_sys) + rel, mode, comp, thin_spec) for src, rel, mode, comp, thin_spec in sys_files]
        batches = [sys_tasks[i:i + 64] for i in range(0, len(sys_tasks), 64)]
        sys_log = sys_phys = sys_skip = 0
        with concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as ex:
            for _, lg, ph, sk in ex.map(_worker_copy_batch, [(b, args.zlib_level) for b in batches]):
                sys_log += lg
                sys_phys += ph
                sys_skip += sk
        print(f"[slim] System non-DSC done in {time.monotonic()-t1:.1f}s: {sys_log/1048576:.1f} MiB -> {sys_phys/1048576:.1f} MiB ({100*sys_phys/max(sys_log,1):.1f}%, perm_skipped={sys_skip})")

        # 3. Parallel dedicated dyld_shared_cache processing
        print(f"[slim] Processing {len(dsc_entries)} dyld_shared_cache files (mode={args.dsc_mode})...")
        t2 = time.monotonic()
        dsc_jobs = []
        for p in dsc_entries:
            dst_p = str(dst_sys / "System/Library/dyld" / p.name)
            st = p.stat()
            if not p.name.endswith((".map", ".atlas")):
                dsc_jobs.append((str(p), dst_p, st.st_mode, args.zlib_level, dsc_zeros.get(p.name, [])))
            else:
                shutil.copyfile(p, dst_p)
                os.chmod(dst_p, st.st_mode & 0o7777)
        dsc_log = dsc_phys = 0
        with concurrent.futures.ProcessPoolExecutor(max_workers=min(args.workers, len(dsc_jobs) or 1)) as ex:
            for name, lg, ph, dt in ex.map(_worker_dsc_file, dsc_jobs):
                dsc_log += lg
                dsc_phys += ph
                print(f"  {name:34s} {lg/1048576:6.1f} MiB -> {ph/1048576:6.1f} MiB ({100*ph/max(lg,1):4.1f}%) [{dt:.1f}s]")
        print(f"[slim] dyld_shared_cache done in {time.monotonic()-t2:.1f}s: {dsc_log/1048576:.1f} MiB -> {dsc_phys/1048576:.1f} MiB ({100*dsc_phys/max(dsc_log,1):.1f}%)")

        # 4. Data volume (100% preserved)
        print(f"[slim] Copying Data volume ({len(data_files):,} files, 100% preserved)...")
        t3 = time.monotonic()
        for d in data_dirs:
            os.makedirs(str(dst_data) + d, exist_ok=True)
        for rel, target in data_links:
            dst_p = str(dst_data) + rel
            os.makedirs(os.path.dirname(dst_p), exist_ok=True)
            if os.path.lexists(dst_p):
                os.unlink(dst_p)
            os.symlink(target, dst_p)
        data_tasks = [(src, str(dst_data) + rel, mode, comp, None) for src, rel, mode, comp in data_files]
        dbatches = [data_tasks[i:i + 64] for i in range(0, len(data_tasks), 64)]
        data_log = data_phys = data_skip = 0
        with concurrent.futures.ProcessPoolExecutor(max_workers=args.workers) as ex:
            for _, lg, ph, sk in ex.map(_worker_copy_batch, [(b, args.zlib_level) for b in dbatches]):
                data_log += lg
                data_phys += ph
                data_skip += sk
        print(f"[slim] Data volume done in {time.monotonic()-t3:.1f}s: {data_log/1048576:.1f} MiB -> {data_phys/1048576:.1f} MiB ({100*data_phys/max(data_log,1):.1f}%)")

        print("\n=== NEW APFS VOLUME USAGE ===")
        subprocess.run(["df", "-h", str(dst_sys), str(dst_data)], check=False)

        subprocess.run(["sync"], check=False)
        subprocess.run(["hdiutil", "detach", dst_dev], check=True)
        dst_dev = None
    finally:
        if dst_dev is not None:
            subprocess.run(["hdiutil", "detach", "-force", dst_dev], check=False)
        subprocess.run(["hdiutil", "detach", src_dev], check=False)

    print("\n[slim] Injecting RXNUOVL1 overlay partition & verifying...")
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts/build_rxnu_rootfs_img.py"),
            "--update-in-place", str(args.out_img),
            "--rootfs-dir", str(args.rootfs_dir),
            "--no-host-vim",
            "--force-size",
        ],
        check=True,
    )
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts/build_rxnu_rootfs_img.py"),
            "--verify-only", str(args.out_img),
        ],
        check=True,
    )
    final_gb = args.out_img.stat().st_size / (1024 ** 3)
    print(f"\n[slim] COMPLETE in {time.monotonic()-t_start:.1f}s -> {args.out_img} ({final_gb:.2f} GiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
