using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Core.Audit;
using WinAppGuard.Core.Diagnostics.AntiScan;
using WinAppGuard.Core.Diagnostics.Traffic;
using WinAppGuard.Core.ProtectedMode;
using WinAppGuard.Core.Wfp;

namespace WinAppGuard.Setup;

/// <summary>
/// 安装 / 修复 / 卸载。
///
/// 约定：
///   - 安装器旁边必须同时有 WinAppGuard.exe 与 WinAppGuardSvc.exe（发布目录就是这样）；
///   - **卸载默认删除本程序创建的全部规则**（否则卸载后规则仍在 BFE 里生效，
///     用户会以为防火墙还在偷偷工作）；可用 keep-data 保留数据目录；
///   - 任何一步失败都停下来并打印原因，不"装作成功"。
/// </summary>
internal static class Program
{
    private const string UiExeName = "WinAppGuard.exe";
    private const string ServiceExeName = "WinAppGuardSvc.exe";
    private const string UninstallerExeName = "WinAppGuardUninstall.exe";

    private static bool _withNpcap;
    private static bool _withoutNpcap;

    private static string InstallDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WinAppGuard");

    private static string DataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WinAppGuard");

    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        try
        {
            var allowOwnerMismatch = args.Contains(
                "--allow-owner-mismatch", StringComparer.OrdinalIgnoreCase);
            _withNpcap = args.Contains("--with-npcap", StringComparer.OrdinalIgnoreCase);
            _withoutNpcap = args.Contains("--without-npcap", StringComparer.OrdinalIgnoreCase);

            if (args.Contains("--install", StringComparer.OrdinalIgnoreCase))
            {
                return Install(allowOwnerMismatch);
            }

            if (args.Contains("--repair", StringComparer.OrdinalIgnoreCase))
            {
                return Repair(allowOwnerMismatch);
            }

            if (args.Contains("--rotate-key", StringComparer.OrdinalIgnoreCase))
            {
                return RotateKey();
            }

            if (args.Contains("--reset-owner", StringComparer.OrdinalIgnoreCase))
            {
                return ResetOwner();
            }

            if (args.Contains("--start-service", StringComparer.OrdinalIgnoreCase))
            {
                return StartServiceOnly();
            }

            if (args.Contains("--register-apps", StringComparer.OrdinalIgnoreCase))
            {
                return RegisterAppsOnly();
            }

            if (args.Contains("--doctor", StringComparer.OrdinalIgnoreCase))
            {
                return RunDoctor();
            }

            // 开发/发布验证用：把 Setup 末尾的内置载荷解出来（不安装、不改系统）。
            if (args.Contains("--extract-payload", StringComparer.OrdinalIgnoreCase))
            {
                var index = Array.FindIndex(
                    args, arg => arg.Equals("--extract-payload", StringComparison.OrdinalIgnoreCase));

                var target = index + 1 < args.Length ? args[index + 1] : null;
                var directory = EmbeddedPayload.TryExtract(target);

                if (directory is null)
                {
                    Bilingual.Fail("这个 exe 没有内置载荷（开发期直接运行 bin 里的 Setup 属于正常）。", "This exe has no embedded payload (running Setup from bin during development is normal).");
                    return 1;
                }

                Console.WriteLine(directory);
                return 0;
            }

            if (args.Contains("--uninstall", StringComparer.OrdinalIgnoreCase))
            {
                return Uninstall(
                    keepData: args.Contains("--keep-data", StringComparer.OrdinalIgnoreCase));
            }

            if (args.Length == 0)
            {
                // 双击模式：
                //   - 名字里带 Uninstall（WinAppGuardUninstall.exe）→ 交互式完整卸载；
                //   - 否则 → 未安装就安装、已安装就修复（并确保桌面快捷方式存在）。
                if (IsUninstallerInvocation())
                {
                    return RunUninstallerInteractive();
                }

                return RunSetupDefault(allowOwnerMismatch);
            }

            PrintUsage();
            PauseIfInteractive();
            return 0;
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"失败：{ex.Message}", $"Failed: {ex.Message}");
            return 1;
        }
    }

    private static void PrintUsage()
    {
        // 帮助文本按语言分段：两种语言各自完整，用户不用在两种语言之间来回找。
        var version = UninstallRegistration.DisplayVersion();
        Console.WriteLine($"WinAppGuard 安装工具 v{version} | WinAppGuard Setup v{version}");
        Console.WriteLine();

        Console.WriteLine("  双击 WinAppGuardSetup.exe            安装（未装）或修复（已装），并创建桌面快捷方式；完成后自动启动界面");
        Console.WriteLine("  双击 WinAppGuardUninstall.exe        完整卸载（服务 / 规则 / 快捷方式 / 记录 / 设置 / 目录）");
        Console.WriteLine();
        Console.WriteLine("  WinAppGuardSetup.exe --install     安装（先装 Npcap，再复制文件 + 创建服务 + 启动）");
        Console.WriteLine("                       --with-npcap    无人值守时确认安装 Npcap（会打开官方 GUI）");
        Console.WriteLine("                       --without-npcap 跳过 Npcap（仅自动化/特殊环境；流量统计与反扫描不可用）");
        Console.WriteLine("                       --allow-owner-mismatch  提权账户与登录账户不同时仍继续（所有者=提权账户）");
        Console.WriteLine("  WinAppGuardSetup.exe --repair      修复（覆盖文件 + 重启服务，保留密钥/规则/数据）");
        Console.WriteLine("5.4 起安装/修复会把安装目录加入系统 PATH（新开的终端生效）；卸载时移除。");
        Console.WriteLine("  WinAppGuardSetup.exe --rotate-key  同一所有者换一把新密钥（旧密钥删除）");
        Console.WriteLine("  WinAppGuardSetup.exe --reset-owner 把当前提权账户设为新所有者（换新密钥）");
        Console.WriteLine("  WinAppGuardSetup.exe --start-service 只启动服务（顺带修正为「自动（不延迟）」）");
        Console.WriteLine("  WinAppGuardSetup.exe --register-apps 只把已安装程序登记到 Windows「已安装的应用」");
        Console.WriteLine("  WinAppGuardSetup.exe --doctor      检查协议版本、revision 和模块健康");
        Console.WriteLine("  WinAppGuardSetup.exe --uninstall   完整卸载（停止/删除服务 + 删除全部规则与数据）");
        Console.WriteLine("                       --keep-data  卸载时保留 %ProgramData%\\WinAppGuard（密钥始终删除）");
        Console.WriteLine();
        Console.WriteLine("安装器旁边必须同时有 WinAppGuard.exe 和 WinAppGuardSvc.exe。");
        Console.WriteLine("4.1 起 Npcap 为必需组件：拒绝安装会以退出码 8 结束，且不修改任何系统设置；");
        Console.WriteLine("Npcap 安装失败为退出码 9。--without-npcap 仅供自动化/特殊环境。");
        Console.WriteLine("3.1 起只有安装时的提权账户（所有者）能使用界面/服务；其他账户会被拒绝。");
        Console.WriteLine();

        Console.WriteLine("  Double-click WinAppGuardSetup.exe      install (if missing) or repair, create a desktop shortcut, then start the UI");
        Console.WriteLine("  Double-click WinAppGuardUninstall.exe  full uninstall (service / rules / shortcut / records / settings / folder)");
        Console.WriteLine();
        Console.WriteLine("  WinAppGuardSetup.exe --install     install (Npcap first, then copy files + create service + start)");
        Console.WriteLine("                       --with-npcap    confirm Npcap in unattended mode (opens the official GUI)");
        Console.WriteLine("                       --without-npcap skip Npcap (automation only; traffic stats and anti-scan unavailable)");
        Console.WriteLine("                       --allow-owner-mismatch  continue when the elevated account differs (owner = elevated account)");
        Console.WriteLine("  WinAppGuardSetup.exe --repair      repair (overwrite files + restart service; keep key/rules/data)");
        Console.WriteLine("Since 5.4 install/repair adds the install folder to the system PATH (new terminals); uninstall removes it.");
        Console.WriteLine("  WinAppGuardSetup.exe --rotate-key  issue a new key for the same owner (old key deleted)");
        Console.WriteLine("  WinAppGuardSetup.exe --reset-owner make the current elevated account the new owner (new key)");
        Console.WriteLine("  WinAppGuardSetup.exe --start-service start the service only (also fixes Automatic (Delayed Start))");
        Console.WriteLine("  WinAppGuardSetup.exe --register-apps add the installed app to Windows Settings → Installed apps");
        Console.WriteLine("  WinAppGuardSetup.exe --doctor      check protocol version, revision and module health");
        Console.WriteLine("  WinAppGuardSetup.exe --uninstall   full uninstall (stop/delete service + delete all rules and data)");
        Console.WriteLine("                       --keep-data  keep %ProgramData%\\WinAppGuard (the key is always deleted)");
        Console.WriteLine();
        Console.WriteLine("WinAppGuard.exe and WinAppGuardSvc.exe must be next to the installer.");
        Console.WriteLine("Since 4.1 Npcap is required: declining exits with code 8 and changes nothing;");
        Console.WriteLine("an Npcap failure exits with code 9. --without-npcap is for automation only.");
        Console.WriteLine("Since 3.1 only the elevated install account (owner) can use the UI/service; other accounts are rejected.");
    }

    private static int Install(bool allowOwnerMismatch)
    {
        var setupVersion = UninstallRegistration.DisplayVersion();
        SetupLog.Info($"Install start, version={setupVersion}");
        Bilingual.Say(
            $"当前正在安装：WinAppGuard {setupVersion}",
            $"Installing: WinAppGuard {setupVersion}");

        if (ServiceControl.IsInstalled(ServiceProtocol.ServiceName))
        {
            Bilingual.Say("检测到已安装：按修复处理（保留现有密钥与所有者）。", "Already installed: repairing (existing key and owner are kept).");
            return Repair(allowOwnerMismatch);
        }

        if (!CheckOwnerMatchesInteractiveSession(allowOwnerMismatch))
        {
            return 5;
        }

        using var payload = LocatePayload();

        // 4.1：Npcap 是必需组件，先装它；拒绝安装时系统还没被改过，不需要回滚。
        var npcapResult = EnsureNpcap(payload);

        if (npcapResult != 0)
        {
            return npcapResult;
        }

        // 覆盖安装时界面可能正开着，占用 exe；先结束它，否则复制会失败。
        TryStopUiProcesses();

        Directory.CreateDirectory(InstallDirectory);
        ServiceControl.WaitForFileUnlock(
            Path.Combine(InstallDirectory, UiExeName), TimeSpan.FromSeconds(10));

        try
        {
            CopyPayload(payload);
        }
        catch (Exception ex)
        {
            Bilingual.Fail(
                $"复制文件失败：{ex.Message}。请关闭界面后重新运行安装器；若仍失败，请重启 Windows 再试。",
                $"Failed to copy files: {ex.Message}. Close the UI and run the installer again; if it still fails, reboot Windows and retry.");
            return 7;
        }

        if (!VerifyInstalledVersions(payload))
        {
            return 7;
        }

        InstallSuricataAssets(payload);
        Bilingual.Say($"已复制到：{InstallDirectory}", $"Copied to: {InstallDirectory}");
        ReportPathRegistration();

        // 5.9.1：文件和卸载器就绪后立刻登记，后面的服务/自检失败也不会完全不显示。
        TryRegisterInWindowsApps();

        // 快捷方式尽早创建：即使服务启动失败，用户也找得到界面。
        ShellShortcut.CreateDesktopShortcut(Path.Combine(InstallDirectory, UiExeName));

        if (!ServiceControl.IsInstalled(ServiceProtocol.ServiceName))
        {
            ServiceControl.Install(
                ServiceProtocol.ServiceName,
                ServiceProtocol.ServiceDisplayName,
                Path.Combine(InstallDirectory, ServiceExeName),
                ServiceProtocol.ServiceDescription);

            Bilingual.Say("已创建服务（自动启动、崩溃后自动重启）。", "Service created (automatic start, restart on crash).");
        }

        // 老版本装的是「自动（延迟启动）」：VM 实测经常起不来，这里统一修正。
        ServiceControl.EnsureAutoStartNoDelay(ServiceProtocol.ServiceName);

        // 2.x 的审计记录在用户目录；服务读不到，装/修时顺手迁到 ProgramData。
        TryMigrateAuditRecords();

        // 3.1：首次安装必须生成全新密钥；旧残留一律先删，绝不复用。
        if (!CreateFreshProtectedModeKey())
        {
            Bilingual.Fail("受保护模式密钥创建失败，安装中止（服务未启动）。", "Failed to create the protected-mode key; installation aborted (service not started).");
            return 6;
        }

        if (!ApplyServiceDacl())
        {
            Bilingual.Fail("服务 DACL 设置失败，安装中止（服务未启动）。", "Failed to set the service DACL; installation aborted (service not started).");
            return 6;
        }

        if (!ConfigureSignerForIpc())
        {
            Bilingual.Fail("受保护模式签名密钥加载失败，安装中止（服务未启动）。", "Failed to load the protected-mode signing key; installation aborted (service not started).");
            return 6;
        }

        ServiceControl.Start(ServiceProtocol.ServiceName);

        if (!WaitForServiceRunning(TimeSpan.FromSeconds(10)))
        {
            Bilingual.Fail("服务没有进入运行状态。请查看 %ProgramData%\\WinAppGuard\\logs。", "The service did not reach the running state. See %ProgramData%\\WinAppGuard\\logs.");
            return 4;
        }

        if (!VerifyServiceAuth())
        {
            Bilingual.Fail("受保护模式签名自检失败，安装中止。请查看服务日志。", "Protected-mode signing self-check failed; installation aborted. See the service log.");
            return 6;
        }

        TryMigrateUserDataToService();
        TryRecoverLegacyStrictMode();

        ReportNpcapProbe();

        Bilingual.Say("服务已启动。", "Service started.");
        Console.WriteLine();
        Bilingual.Say($"完成。界面程序：{Path.Combine(InstallDirectory, UiExeName)}", $"Done. UI: {Path.Combine(InstallDirectory, UiExeName)}");
        Bilingual.Say($"桌面快捷方式：{ShellShortcut.DesktopShortcutPath}", $"Desktop shortcut: {ShellShortcut.DesktopShortcutPath}");
        Bilingual.Say($"卸载程序：{Path.Combine(InstallDirectory, UninstallerExeName)}", $"Uninstaller: {Path.Combine(InstallDirectory, UninstallerExeName)}");
        Bilingual.Say("卸载：WinAppGuardSetup.exe --uninstall", "Uninstall: WinAppGuardSetup.exe --uninstall");
        return 0;
    }

    /// <summary>
    /// 4.1：Npcap 是**必需组件**——流量统计与反端口扫描都依赖它。
    ///
    /// 顺序约定（用户批准）：
    ///   1. 已安装 → 直接继续；
    ///   2. 未安装 → 先说明后果，再启动官方 GUI（免费版不支持 /S，只能弹窗）；
    ///   3. 用户拒绝 / 安装器返回 1 / UAC 取消 → 返回 8，**不修改任何系统状态**；
    ///   4. 其它失败 / 装完找不到 wpcap.dll → 返回 9。
    ///
    /// 必须在复制文件、创建服务之前调用，这样拒绝安装时不需要回滚。
    /// </summary>
    private static int EnsureNpcap(Payload payload)
    {
        if (_withoutNpcap)
        {
            Bilingual.Say(
                "已按参数跳过 Npcap：流量统计与反端口扫描将不可用。",
                "Npcap skipped by argument: traffic statistics and anti-port-scan will be unavailable.");
            return 0;
        }

        var npcapState = NpcapLocator.GetState(out var installedNpcapVersion);

        if (npcapState is NpcapState.Ok or NpcapState.Unknown
            && NpcapLocator.HasWinPcapCompatibility)
        {
            Bilingual.Say(
                $"检测到 Npcap {NpcapLocator.GetVersion()}（已启用 WinPcap 兼容模式），跳过安装。",
                $"Npcap {NpcapLocator.GetVersion()} is already installed with WinPcap compatibility; skipping.");
            return 0;
        }

        if (npcapState is NpcapState.Ok or NpcapState.Unknown
            && !NpcapLocator.HasWinPcapCompatibility)
        {
            Bilingual.Say(
                $"检测到 Npcap {installedNpcapVersion}，但未启用 WinPcap 兼容模式；Suricata 需要 System32\\wpcap.dll，将重新运行安装器启用该模式。",
                $"Npcap {installedNpcapVersion} is installed without WinPcap compatibility; Suricata needs System32\\wpcap.dll, so the installer will be run again.");
            Console.WriteLine();
        }

        // 4.7：旧版本和“没装”都会走到安装流程，但必须把原因说清楚，
        // 否则用户会以为安装器没识别到已安装的 Npcap。
        if (npcapState == NpcapState.TooOld)
        {
            Bilingual.Say(
                $"检测到 Npcap {installedNpcapVersion}，低于最低要求 {NpcapLocator.MinimumVersionText}；将覆盖升级到随包的 Npcap {NpcapInstaller.Version}。",
                $"Detected Npcap {installedNpcapVersion}, below the minimum {NpcapLocator.MinimumVersionText}; it will be upgraded to the bundled Npcap {NpcapInstaller.Version}.");
            Console.WriteLine();
        }

        if (!File.Exists(payload.NpcapSetup))
        {
            Bilingual.Fail(
                "安装包未包含 Npcap（4.1 起为必需组件），安装中止。",
                "This package does not contain Npcap (required since 4.1); installation aborted.");
            return 9;
        }

        var install = _withNpcap;

        if (!install)
        {
            if (Console.IsInputRedirected)
            {
                Bilingual.Fail(
                    "非交互安装必须显式指定 --with-npcap 或 --without-npcap。",
                    "Non-interactive install must pass --with-npcap or --without-npcap.");
                return 8;
            }

            Console.WriteLine();
            Console.WriteLine("WinAppGuard 4.1 起把 Npcap 作为必需组件：");
            Console.WriteLine($"  · 本次安装/升级使用随包的官方 Npcap {NpcapInstaller.Version}；");
            Console.WriteLine("  · 流量统计（按包精确计数）和反端口扫描都依赖它；");
            Console.WriteLine("  · Npcap 是官方数据包捕获驱动，本安装包不解包、不改动它；");
            Console.WriteLine("  · 程序只用它读取包头（长度 / 端口 / 标志），不读内容、不保存数据包；");
            Console.WriteLine("  · 如果不同意安装，安装会退出，**不会修改任何系统设置**。");
            Console.WriteLine();
            Console.WriteLine("安装 Npcap 时会打开官方安装窗口，请保持以下选项：");
            Console.WriteLine("  [x] Install Npcap in WinPcap API-compatible Mode");
            Console.WriteLine("      （Suricata 需要 System32 下的 wpcap.dll；该模式会替换已有 WinPcap）");
            Console.WriteLine("      Suricata needs wpcap.dll in System32; this mode replaces any WinPcap install.");
            Console.WriteLine("  [ ] Support loopback traffic");
            Console.WriteLine("  [ ] Support raw 802.11 traffic");
            Console.WriteLine("  [x] Restrict Npcap driver's access to Administrators only");
            Console.WriteLine();
            Console.WriteLine($"是否继续安装/升级到 Npcap {NpcapInstaller.Version}？[Y/n]");
            Console.WriteLine($"Continue with the Npcap {NpcapInstaller.Version} installation/upgrade? [Y/n]");
            Console.Write("> ");

            var answer = Console.ReadLine()?.Trim();
            install = answer is null
                      || answer.Length == 0
                      || answer.Equals("y", StringComparison.OrdinalIgnoreCase)
                      || answer.Equals("yes", StringComparison.OrdinalIgnoreCase);
        }

        if (!install)
        {
            Bilingual.Say(
                "已取消安装：系统没有被修改。",
                "Installation cancelled: no system changes were made.");
            return 8;
        }

        if (!NpcapInstaller.Verify(payload.NpcapSetup, out var verifyReason))
        {
            Bilingual.Fail(
                $"Npcap 安装包校验失败（{verifyReason}），安装中止。",
                $"The bundled Npcap installer failed verification ({verifyReason}); installation aborted.");
            return 9;
        }

        Bilingual.Say(
            "正在打开 Npcap 官方安装程序…",
            "Opening the official Npcap installer…");
        Bilingual.Say(
            "请在 Npcap 窗口里完成安装，然后回到本窗口。",
            "Complete the Npcap setup, then return to this window.");

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = payload.NpcapSetup,
                Arguments = NpcapInstaller.Arguments,
                UseShellExecute = false,
                CreateNoWindow = false,
                WorkingDirectory = payload.DirectoryPath,
            };

            using var process = Process.Start(startInfo);

            if (process is null)
            {
                Bilingual.Fail(
                    "无法启动 Npcap 安装程序，安装中止。",
                    "Could not start the Npcap installer; installation aborted.");
                return 9;
            }

            process.WaitForExit();
            var code = process.ExitCode;

            if (code is 0 or 3010)
            {
                Bilingual.Say(
                    code == 3010
                        ? "Npcap 安装成功；需要重启后才会完全生效。"
                        : "Npcap 安装完成。",
                    code == 3010
                        ? "Npcap installed; a reboot is required before it is fully active."
                        : "Npcap installation completed.");
            }
            else if (code == 1)
            {
                Bilingual.Say(
                    "已取消 Npcap 安装：系统没有被修改，安装中止。",
                    "Npcap installation was cancelled: no system changes were made; installation aborted.");
                return 8;
            }
            else
            {
                Bilingual.Fail(
                    $"Npcap 安装未完成（退出码 {code}），安装中止。",
                    $"Npcap installation did not complete (exit code {code}); installation aborted.");
                return 9;
            }
        }
        catch (Exception ex)
        {
            Bilingual.Fail(
                $"启动 Npcap 安装程序失败：{ex.Message}",
                $"Failed to start the Npcap installer: {ex.Message}");
            return 9;
        }

        if (!NpcapLocator.IsAvailable)
        {
            Bilingual.Fail(
                $"{NpcapLocator.GetUnavailableReason()}；安装中止。",
                "Npcap is still unavailable after the installer finished; installation aborted.");
            return 9;
        }

        if (!NpcapLocator.HasWinPcapCompatibility)
        {
            Bilingual.Fail(
                "Npcap 仍未启用 WinPcap 兼容模式，Suricata 无法加载 wpcap.dll；安装中止。",
                "Npcap still lacks WinPcap compatibility, so Suricata cannot load wpcap.dll; installation aborted.");
            return 9;
        }

        return 0;
    }

    /// <summary>
    /// 5.4：把安装目录加入 Machine PATH，让 CLI 可以直接用 <c>WinAppGuard.exe</c>。
    /// PATH 修改失败只警告，不阻断安装；用户可以按提示手动添加。
    /// </summary>
    private static void ReportPathRegistration()
    {
        var added = PathRegistration.TryAdd(InstallDirectory, out var error);
        string? verifyError = null;
        var verified = added && PathRegistration.IsRegistered(InstallDirectory, out verifyError);

        if (!verified && string.IsNullOrWhiteSpace(error))
        {
            error = verifyError ?? "写入后没有读回 PATH 项。";
        }

        try
        {
            var logDirectory = Path.Combine(ServicePaths.DataDirectory, "logs");
            Directory.CreateDirectory(logDirectory);
            File.AppendAllText(
                Path.Combine(logDirectory, "setup-path.log"),
                $"{DateTime.UtcNow:O}\tadd\t{InstallDirectory}\t" +
                $"added={added}\tverified={verified}\terror={error ?? "-"}{Environment.NewLine}");
        }
        catch (Exception)
        {
            // 诊断日志写不了不影响安装。
        }

        if (verified)
        {
            Bilingual.Say(
                $"已把安装目录加入系统 PATH：{InstallDirectory}（重开终端后可直接运行 WinAppGuard）。",
                $"Added the install folder to the system PATH: {InstallDirectory} (reopen the terminal to use WinAppGuard directly).");
            return;
        }

        Bilingual.Fail(
            $"程序已安装，但无法把安装目录加入系统 PATH：{error}。可手动把 {InstallDirectory} 加入系统 PATH。",
            $"Installed, but failed to add the install folder to the system PATH: {error}. Add {InstallDirectory} to the system PATH manually.");
    }

    /// <summary>
    /// 4.1：装完/启动服务后做一次只读探测。
    /// 打不开网卡**只警告**：驱动异常不该让用户连防火墙都用不了。
    /// </summary>
    private static bool TryRegisterInWindowsApps()
    {
        try
        {
            UninstallRegistration.Register(InstallDirectory);

            if (!UninstallRegistration.IsRegistered())
            {
                Bilingual.Fail(
                    "写入「已安装的应用」注册项后回读失败；请确认当前账户有管理员权限。",
                    "The Installed apps entry could not be read back after writing; make sure the current account is elevated.");
                return false;
            }

            Bilingual.Say(
                "已注册到 Windows「设置 → 应用 → 已安装的应用」。",
                "Registered in Windows Settings → Apps → Installed apps.");
            return true;
        }
        catch (Exception ex)
        {
            // 注册失败不让安装/修复失败；用户仍可从安装目录运行卸载程序。
            Bilingual.Fail(
                $"写入「已安装的应用」注册项失败（不影响使用）：{ex.Message}",
                $"Failed to add the Installed apps entry (the app still works): {ex.Message}");
            return false;
        }
    }

    private static int RunDoctor()
    {
        if (!ProtectedModeClient.TryConfigureSigner(out _, out var signerError))
        {
            Bilingual.Fail(
                $"无法加载所有者签名密钥：{signerError}",
                $"Failed to load the owner signing key: {signerError}");
            return 1;
        }

        var status = ServiceClient.TryGetStatus(TimeSpan.FromSeconds(3));

        if (status is null)
        {
            Bilingual.Fail(
                "服务没有响应；请确认 WinAppGuardSvc 正在运行，或运行 --repair。",
                "The service did not respond; ensure WinAppGuardSvc is running or run --repair.");
            return 1;
        }

        Console.WriteLine($"ServiceVersion  = {status.ServiceVersion}");
        Console.WriteLine($"ProtocolVersion = {status.ProtocolVersion}");
        Console.WriteLine($"Revision        = {status.Revision}");
        Console.WriteLine($"RevisionEpoch   = {status.RevisionEpoch ?? "-"}");

        if (status.Modules is { Count: > 0 })
        {
            foreach (var module in status.Modules)
            {
                Console.WriteLine(
                    $"Module {module.Name,-20} {module.State,-10} restarts={module.Restarts}"
                    + (string.IsNullOrWhiteSpace(module.LastError) ? string.Empty : $" error={module.LastError}"));
            }
        }
        else
        {
            Bilingual.Fail(
                "服务没有返回模块健康信息。",
                "The service did not return module health.");
        }

        return status.ProtocolVersion == ServiceProtocol.Version
               && status.Modules is { Count: > 0 }
            ? 0
            : 1;
    }

    /// <summary>只补写 Windows「已安装的应用」登记，不复制文件、不重启服务。</summary>
    private static int RegisterAppsOnly()
    {
        var ui = Path.Combine(InstallDirectory, UiExeName);
        var uninstaller = Path.Combine(InstallDirectory, UninstallerExeName);

        if (!File.Exists(ui) || !File.Exists(uninstaller))
        {
            Bilingual.Fail(
                $"未找到已安装的界面或卸载程序：{InstallDirectory}",
                $"The installed UI or uninstaller was not found: {InstallDirectory}");
            return 1;
        }

        return TryRegisterInWindowsApps() ? 0 : 1;
    }

    private static void ReportNpcapProbe()
    {
        if (_withoutNpcap)
        {
            return;
        }

        if (NpcapProbe.TryOpen(out var error))
        {
            Bilingual.Say("Npcap 探测：可以打开网卡。", "Npcap probe: an adapter can be opened.");
            return;
        }

        Bilingual.Say(
            $"警告：Npcap 已安装，但打不开网卡（{error}）。",
            $"Warning: Npcap is installed, but no adapter can be opened ({error}).");
        Bilingual.Say(
            "防火墙主功能仍可使用；流量统计和反端口扫描会显示不可用。请重启后重试，或查看服务日志。",
            "The firewall still works; traffic statistics and anti-port scan will show as unavailable. Retry after a reboot, or check the service log.");
    }
    private static int Repair(bool allowOwnerMismatch)
    {
        var setupVersion = UninstallRegistration.DisplayVersion();
        SetupLog.Info($"Repair/upgrade start, version={setupVersion}");
        Bilingual.Say(
            $"当前正在安装/升级：WinAppGuard {setupVersion}",
            $"Installing/upgrading: WinAppGuard {setupVersion}");
        using var payload = LocatePayload();

        // 4.1：修复/升级同样要求 Npcap；顺序放在停服务之前，避免"拒绝安装却把服务停了"。
        var npcapResult = EnsureNpcap(payload);

        if (npcapResult != 0)
        {
            return npcapResult;
        }

        TryStopUiProcesses();

        if (ServiceControl.IsInstalled(ServiceProtocol.ServiceName))
        {
            Bilingual.Say("停止服务…", "Stopping the service…");
            SetupLog.Info("Stopping the service before replacing files.");
            ServiceControl.Stop(ServiceProtocol.ServiceName);
            SetupLog.Info("Service stopped.");
        }

        var servicePath = Path.Combine(InstallDirectory, ServiceExeName);
        var uiPath = Path.Combine(InstallDirectory, UiExeName);

        // 5.11.1：SERVICE_STOPPED 之后 exe 仍可能被短暂锁定。
        // 不等待就覆盖会失败，旧版安装器正是因此留下 v3 服务。
        ServiceControl.WaitForFileUnlock(servicePath, TimeSpan.FromSeconds(15));
        ServiceControl.WaitForFileUnlock(uiPath, TimeSpan.FromSeconds(10));

        Directory.CreateDirectory(InstallDirectory);

        try
        {
            CopyPayload(payload);
        }
        catch (Exception ex)
        {
            Bilingual.Fail(
                $"复制文件失败：{ex.Message}。请关闭界面后重新运行安装器；若仍失败，请重启 Windows 再试。",
                $"Failed to copy files: {ex.Message}. Close the UI and run the installer again; if it still fails, reboot Windows and retry.");
            RestartServiceAfterFailedUpgrade();
            return 7;
        }

        if (!VerifyInstalledVersions(payload))
        {
            RestartServiceAfterFailedUpgrade();
            return 7;
        }

        InstallSuricataAssets(payload);
        ReportPathRegistration();

        // 5.9.1：文件和卸载器就绪后立刻登记；修复/升级也走同一处。
        TryRegisterInWindowsApps();
        ShellShortcut.CreateDesktopShortcut(Path.Combine(InstallDirectory, UiExeName));

        if (!ServiceControl.IsInstalled(ServiceProtocol.ServiceName))
        {
            ServiceControl.Install(
                ServiceProtocol.ServiceName,
                ServiceProtocol.ServiceDisplayName,
                Path.Combine(InstallDirectory, ServiceExeName),
                ServiceProtocol.ServiceDescription);
        }

        // 覆盖安装不会重建服务：必须显式把「延迟启动」改掉。
        ServiceControl.EnsureAutoStartNoDelay(ServiceProtocol.ServiceName);

        TryMigrateAuditRecords();

        if (!EnsureProtectedModeForRepair(allowOwnerMismatch))
        {
            Bilingual.Fail("受保护模式准备失败，修复中止（服务未启动）。", "Protected-mode preparation failed; repair aborted (service not started).");
            return 6;
        }

        var daclApplied = ApplyServiceDacl();

        if (!daclApplied && IsCurrentUserOwner())
        {
            Bilingual.Fail(
                "受保护模式：当前账户是所有者，但服务 DACL 设置失败；修复中止。",
                "Protected mode: this account is the owner, but setting the service DACL failed; repair aborted.");
            return 6;
        }

        var signerReady = ConfigureSignerForIpc();

        if (!signerReady && IsCurrentUserOwner())
        {
            Bilingual.Fail(
                "受保护模式：当前账户是所有者，但签名密钥加载失败；修复中止。",
                "Protected mode: this account is the owner, but loading the signing key failed; repair aborted.");
            return 6;
        }

        ServiceControl.Start(ServiceProtocol.ServiceName);

        if (WaitForServiceRunning(TimeSpan.FromSeconds(10)))
        {
            if (signerReady && !VerifyServiceAuth())
            {
                Bilingual.Fail("受保护模式签名自检失败，修复中止。请查看服务日志。", "Protected-mode signing self-check failed; repair aborted. See the service log.");
                return 6;
            }

            TryMigrateUserDataToService();
            TryRecoverLegacyStrictMode();
        }

        ReportNpcapProbe();

        Console.WriteLine(ServiceControl.IsRunning(ServiceProtocol.ServiceName)
            ? Bilingual.One("修复完成，服务正在运行。", "Repair completed; the service is running.")
            : Bilingual.One("修复后服务仍未运行，请查看日志。", "The service is still not running after repair; see the logs."));

        return ServiceControl.IsRunning(ServiceProtocol.ServiceName) ? 0 : 4;
    }

    private static OwnerKeyStore CreateOwnerKeyStore()
        => new(ServicePaths.ProtectedModeDirectory);

    private static bool IsCurrentUserOwner()
    {
        try
        {
            var config = CreateOwnerKeyStore().ReadConfig();
            return string.Equals(
                config.OwnerSid, OwnerAccount.GetCurrentSid().Value,
                StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>把服务对象 DACL 收紧为 SYSTEM + 所有者（管理员只读/启动）。</summary>
    private static bool ApplyServiceDacl()
    {
        try
        {
            var config = CreateOwnerKeyStore().ReadConfig();

            if (!ServiceSecurity.TrySetOwnerOnlyDacl(
                    ServiceProtocol.ServiceName, config.OwnerSid, out var error))
            {
                Bilingual.Fail($"设置服务 DACL 失败：{error}", $"Failed to set the service DACL: {error}");
                return false;
            }

            Bilingual.Say(
                $"服务 DACL：SYSTEM + {config.OwnerName} 完全控制；Administrators 仅查询/启动。",
                $"Service DACL: SYSTEM + {config.OwnerName} full control; Administrators query/start only.");
            return true;
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"设置服务 DACL 失败：{ex.Message}", $"Failed to set the service DACL: {ex.Message}");
            return false;
        }
    }

    /// <summary>把已安装密钥加载成 ServiceClient 的签名器。</summary>
    private static bool ConfigureSignerForIpc()
    {
        if (ProtectedModeClient.TryConfigureSigner(out var fingerprint, out var error))
        {
            Bilingual.Say(
                $"受保护模式：签名密钥已加载（指纹 {fingerprint?[..16]}…）。",
                $"Protected mode: signing key loaded (fingerprint {fingerprint?[..16]}…).");
            return true;
        }

        Bilingual.Say(
            $"受保护模式：当前账户无法加载签名密钥（{error}）；签名自检与旧数据迁移将跳过。",
            $"Protected mode: this account cannot load the signing key ({error}); signing self-check and legacy data migration will be skipped.");
        return false;
    }

    /// <summary>
    /// 安装后自检：用新密钥签名调用 status，确认服务真的认这把钥匙。
    /// 当前账户不是所有者（没有 signer）时调用方应跳过。
    /// </summary>
    private static bool VerifyServiceAuth()
    {
        if (!ServiceClient.HasSigner)
        {
            Bilingual.Say("受保护模式：没有签名能力，跳过安装后签名自检。", "Protected mode: no signing capability; skipping the post-install signing self-check.");
            return true;
        }

        string expectedFingerprint;

        try
        {
            expectedFingerprint = CreateOwnerKeyStore().ReadConfig().Fingerprint;
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"读取受保护模式配置失败：{ex.Message}", $"Failed to read the protected-mode config: {ex.Message}");
            return false;
        }

        var deadline = DateTime.UtcNow.AddSeconds(10);
        ServiceStatus? status = null;
        string? lastError = null;

        while (DateTime.UtcNow < deadline)
        {
            var response = ServiceClient.TryRequest(
                new ServiceRequest { Command = ServiceProtocol.Commands.Status },
                TimeSpan.FromSeconds(1),
                out var error);

            lastError = response?.Error ?? error;

            if (response is StatusView { Ok: true, Status: not null } view)
            {
                status = view.Status;
                break;
            }

            Thread.Sleep(300);
        }

        if (status is null)
        {
            Bilingual.Fail(
                $"签名 status 自检失败：{lastError ?? "服务没有返回状态"}",
                $"Signed status self-check failed: {lastError ?? "the service returned no status"}");
            return false;
        }

        if (status.ProtocolVersion != ServiceProtocol.Version || !status.ProtectedMode)
        {
            Bilingual.Fail(
                $"签名自检失败：协议 {status.ProtocolVersion}，受保护模式={status.ProtectedMode}。",
                $"Signing self-check failed: protocol {status.ProtocolVersion}, protected mode={status.ProtectedMode}.");
            return false;
        }

        if (!string.Equals(
                status.ProtectedModeFingerprint, expectedFingerprint,
                StringComparison.OrdinalIgnoreCase))
        {
            Bilingual.Fail(
                "签名自检失败：服务使用的公钥指纹与本地配置不一致。",
                "Signing self-check failed: the service's public-key fingerprint does not match the local config.");
            return false;
        }

        Bilingual.Say(
            $"受保护模式：签名自检通过（所有者 {status.ProtectedModeOwner}，指纹 {status.ProtectedModeFingerprint![..16]}…）。",
            $"Protected mode: signing self-check passed (owner {status.ProtectedModeOwner}, fingerprint {status.ProtectedModeFingerprint![..16]}…).");
        return true;
    }

    /// <summary>
    /// 目录不存在 → true/空；存在且能列 → true/是否有内容；
    /// 存在但拒绝访问 → false（不当成空目录处理）。
    /// </summary>
    private static bool TryInspectProtectedModeDirectory(out bool hasEntries)
    {
        hasEntries = false;

        if (!Directory.Exists(ServicePaths.ProtectedModeDirectory))
        {
            return true;
        }

        try
        {
            hasEntries = Directory
                .EnumerateFileSystemEntries(ServicePaths.ProtectedModeDirectory)
                .Any();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// 首次安装：删除任何残留密钥，强制生成全新的一把。
    /// 失败就中止安装，不复用旧钥匙。
    /// </summary>
    private static bool CreateFreshProtectedModeKey()
    {
        try
        {
            var owner = OwnerAccount.GetCurrentSid();
            var ownerName = OwnerAccount.GetCurrentName();
            var store = CreateOwnerKeyStore();

            if (!store.TryDeleteAll(owner, out var error, out var deleteScheduled))
            {
                Bilingual.Fail($"清理旧密钥失败：{error ?? "未知原因"}", $"Failed to clean up the old key: {error ?? "unknown reason"}");

                if (deleteScheduled)
                {
                    Bilingual.Fail("已登记重启后删除；请重启 Windows 后再安装。", "Deletion is scheduled for the next restart; restart Windows and run the installer again.");
                }

                return false;
            }

            using var key = store.Create(owner, ownerName);
            Bilingual.Say(
                $"受保护模式：已为 {ownerName} 生成新密钥（指纹 {key.Fingerprint[..16]}…）。",
                $"Protected mode: new key generated for {ownerName} (fingerprint {key.Fingerprint[..16]}…).");
            return true;
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"受保护模式密钥创建失败：{ex.Message}", $"Failed to create the protected-mode key: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// 修复/升级：有可用密钥就保留；缺失/损坏才重建。
    /// 当前账户不是所有者时，明确提示但**不碰**原密钥。
    /// </summary>
    private static bool EnsureProtectedModeForRepair(bool allowOwnerMismatch)
    {
        var store = CreateOwnerKeyStore();
        var owner = OwnerAccount.GetCurrentSid();
        var ownerName = OwnerAccount.GetCurrentName();

        if (!store.HasFiles)
        {
            // 目录存在但文件读不到：通常说明当前账户不是所有者。
            // 不要把它当成“没有密钥”而覆盖掉。
            if (!TryInspectProtectedModeDirectory(out var hasEntries))
            {
                Bilingual.Say(
                    "受保护模式目录存在但无法读取（当前账户不是所有者）；保留原配置。",
                    "The protected-mode folder exists but cannot be read (this account is not the owner); the existing config is kept.");
                return true;
            }

            if (hasEntries)
            {
                Bilingual.Say(
                    "受保护模式目录存在但没有可读配置；为安全起见保留，请由所有者运行 --repair，或用 --reset-owner 重建。",
                    "The protected-mode folder exists but has no readable config; it was kept for safety. Run --repair as the owner, or rebuild it with --reset-owner.");
                return true;
            }

            if (!CheckOwnerMatchesInteractiveSession(allowOwnerMismatch))
            {
                return false;
            }

            Bilingual.Say("受保护模式：未发现密钥（首次升级/配置缺失），按当前账户生成。", "Protected mode: no key found (first upgrade or missing config); generating one for the current account.");
            return CreateKeyFor(store, owner, ownerName);
        }

        try
        {
            var config = store.ReadConfig();

            if (!string.Equals(
                    config.OwnerSid, owner.Value, StringComparison.OrdinalIgnoreCase))
            {
                Bilingual.Say(
                    $"受保护模式：现有所有者是 {config.OwnerName}（{config.OwnerSid}）。",
                    $"Protected mode: the current owner is {config.OwnerName} ({config.OwnerSid}).");
                Bilingual.Say(
                    "当前账户不是所有者：密钥保留，当前账户仍无法使用界面/服务。",
                    "This account is not the owner: the key is kept, and this account still cannot use the UI/service.");
                return true;
            }

            try
            {
                using var key = store.LoadForOwner(owner);
                Bilingual.Say(
                    $"受保护模式：保留现有密钥（指纹 {key.Fingerprint[..16]}…）。",
                    $"Protected mode: existing key kept (fingerprint {key.Fingerprint[..16]}…).");
                return true;
            }
            catch (Exception ex)
            {
                Bilingual.Fail($"现有密钥不可用：{ex.Message}", $"The existing key is unusable: {ex.Message}");
                Bilingual.Fail("按同一所有者重建密钥（旧密钥将被替换）。", "Rebuilding the key for the same owner (the old key will be replaced).");
                return CreateKeyFor(store, owner, ownerName);
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            Bilingual.Say($"受保护模式：无法读取配置（当前账户不是所有者？）：{ex.Message}", $"Protected mode: cannot read the config (is this account not the owner?): {ex.Message}");
            Bilingual.Say("保留原配置与密钥；当前账户仍无法使用界面/服务。", "The existing config and key are kept; this account still cannot use the UI/service.");
            return true;
        }
        catch (Exception ex) when (ex is InvalidDataException or FileNotFoundException)
        {
            Bilingual.Fail($"受保护模式配置缺失/损坏：{ex.Message}", $"Protected-mode config missing or corrupted: {ex.Message}");
            Bilingual.Fail("按当前账户重建所有者与密钥。", "Rebuilding the owner and key for the current account.");
            return CreateKeyFor(store, owner, ownerName);
        }
    }

    private static bool CreateKeyFor(
        OwnerKeyStore store, System.Security.Principal.SecurityIdentifier owner,
        string ownerName)
    {
        try
        {
            using var key = store.Create(owner, ownerName);
            Bilingual.Say(
                $"受保护模式：已生成密钥（指纹 {key.Fingerprint[..16]}…）。",
                $"Protected mode: key generated (fingerprint {key.Fingerprint[..16]}…).");
            return true;
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"受保护模式密钥创建失败：{ex.Message}", $"Failed to create the protected-mode key: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// 正常 UAC 时提权账户 == 登录账户；over-the-shoulder 时不同。
    /// 3.1 默认拒绝后者，必须显式 --allow-owner-mismatch。
    /// </summary>
    private static bool CheckOwnerMatchesInteractiveSession(bool allowMismatch)
    {
        var current = OwnerAccount.GetCurrentSid();
        var interactive = OwnerAccount.TryGetInteractiveSid(out var interactiveName);

        if (interactive is null)
        {
            Bilingual.Say("提示：无法检测交互登录账户，跳过跨账户检查。", "Note: the interactive logon account could not be detected; the cross-account check is skipped.");
            return true;
        }

        if (interactive.Equals(current))
        {
            return true;
        }

        Bilingual.Fail("检测到提权账户与当前登录账户不同：", "The elevated account differs from the signed-in account:");
        Bilingual.Fail($"  登录账户：{interactiveName ?? interactive.Value}", $"  Signed-in account: {interactiveName ?? interactive.Value}");
        Bilingual.Fail($"  所有者（提权账户）：{OwnerAccount.GetCurrentName()}", $"  Owner (elevated account): {OwnerAccount.GetCurrentName()}");

        if (allowMismatch)
        {
            Bilingual.Say(
                "已按 --allow-owner-mismatch 继续；之后只有提权账户能使用界面/服务。",
                "Continuing because of --allow-owner-mismatch; afterwards only the elevated account can use the UI/service.");
            return true;
        }

        Bilingual.Fail(
            "默认取消。确认要让提权账户成为唯一所有者，请加 --allow-owner-mismatch。",
            "Cancelled by default. To make the elevated account the sole owner, add --allow-owner-mismatch.");
        return false;
    }

    /// <summary>同一所有者换新密钥；旧密钥被覆盖。</summary>
    private static int RotateKey()
    {
        if (!ServiceControl.IsInstalled(ServiceProtocol.ServiceName))
        {
            Bilingual.Fail("防护服务尚未安装。请先运行 --install 或 --repair。", "The guard service is not installed. Run --install or --repair first.");
            return 2;
        }

        var store = CreateOwnerKeyStore();
        var owner = OwnerAccount.GetCurrentSid();
        var ownerName = OwnerAccount.GetCurrentName();
        ProtectedModeConfig config;

        try
        {
            config = store.ReadConfig();
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"读取受保护模式配置失败：{ex.Message}", $"Failed to read the protected-mode config: {ex.Message}");
            return 6;
        }

        if (!string.Equals(
                config.OwnerSid, owner.Value, StringComparison.OrdinalIgnoreCase))
        {
            Bilingual.Fail(
                $"当前账户不是所有者（所有者：{config.OwnerName}）。",
                $"This account is not the owner (owner: {config.OwnerName}).");
            Bilingual.Fail("要更换所有者，请运行 --reset-owner。", "To change the owner, run --reset-owner.");
            return 7;
        }

        if (!StopServiceForMaintenance())
        {
            return 4;
        }

        try
        {
            using var key = store.Create(owner, ownerName);
            Bilingual.Say(
                $"密钥已轮换：{config.Fingerprint[..16]}… → {key.Fingerprint[..16]}…",
                $"Key rotated: {config.Fingerprint[..16]}… → {key.Fingerprint[..16]}…");
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"密钥轮换失败：{ex.Message}", $"Key rotation failed: {ex.Message}");
            return 6;
        }

        if (!ApplyServiceDacl())
        {
            return 6;
        }

        if (!ConfigureSignerForIpc())
        {
            return 6;
        }

        if (!StartServiceAfterKeyChange())
        {
            return 4;
        }

        return VerifyServiceAuth() ? 0 : 6;
    }

    /// <summary>把当前提权账户设为新所有者；旧密钥删除，生成全新密钥。</summary>
    private static int ResetOwner()
    {
        if (!ServiceControl.IsInstalled(ServiceProtocol.ServiceName))
        {
            Bilingual.Fail("防护服务尚未安装。请先运行 --install 或 --repair。", "The guard service is not installed. Run --install or --repair first.");
            return 2;
        }

        if (!StopServiceForMaintenance())
        {
            return 4;
        }

        var owner = OwnerAccount.GetCurrentSid();
        var ownerName = OwnerAccount.GetCurrentName();
        var store = CreateOwnerKeyStore();

        if (!store.TryDeleteAll(owner, out var error, out var deleteScheduled))
        {
            Bilingual.Fail($"删除旧密钥失败：{error ?? "未知原因"}", $"Failed to delete the old key: {error ?? "unknown reason"}");

            if (deleteScheduled)
            {
                Bilingual.Fail("已登记重启后删除；请重启 Windows 后再运行 --reset-owner。", "Deletion is scheduled for the next restart; restart Windows and run --reset-owner again.");
            }

            return 6;
        }

        if (!CreateKeyFor(store, owner, ownerName))
        {
            return 6;
        }

        Bilingual.Say($"所有者已切换为：{ownerName}", $"Owner changed to: {ownerName}");

        if (!ApplyServiceDacl())
        {
            return 6;
        }

        if (!ConfigureSignerForIpc())
        {
            return 6;
        }

        if (!StartServiceAfterKeyChange())
        {
            return 4;
        }

        return VerifyServiceAuth() ? 0 : 6;
    }

    private static bool StopServiceForMaintenance()
    {
        TryStopUiProcesses();

        try
        {
            if (ServiceControl.IsRunning(ServiceProtocol.ServiceName))
            {
                Bilingual.Say("停止服务…", "Stopping the service…");
                ServiceControl.Stop(ServiceProtocol.ServiceName);
            }

            if (ServiceControl.IsRunning(ServiceProtocol.ServiceName))
            {
                Bilingual.Fail("服务仍在运行，无法安全更换密钥。", "The service is still running; the key cannot be replaced safely.");
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"停止服务失败：{ex.Message}", $"Failed to stop the service: {ex.Message}");
            return false;
        }
    }

    private static bool StartServiceAfterKeyChange()
    {
        try
        {
            ServiceControl.EnsureAutoStartNoDelay(ServiceProtocol.ServiceName);
            ServiceControl.Start(ServiceProtocol.ServiceName);

            var deadline = DateTime.UtcNow.AddSeconds(10);

            while (DateTime.UtcNow < deadline
                   && !ServiceControl.IsRunning(ServiceProtocol.ServiceName))
            {
                Thread.Sleep(300);
            }

            if (ServiceControl.IsRunning(ServiceProtocol.ServiceName))
            {
                Bilingual.Say("服务已启动。", "Service started.");
                return true;
            }

            Bilingual.Fail(
                "服务没有在 10 秒内进入运行状态。请查看 %ProgramData%\\WinAppGuard\\logs。",
                "The service did not reach the running state within 10 seconds. See %ProgramData%\\WinAppGuard\\logs.");
            return false;
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"启动服务失败：{ex.Message}", $"Failed to start the service: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// 把 2.x 的用户级数据交给服务（3.0-c：界面以普通权限运行，启动时不再做迁移）：
    ///   - 规则分组：导入后删除旧文件；
    ///   - 审计设置：仅在服务的机器级设置文件不存在时迁移一次。
    /// </summary>
    private static void TryMigrateUserDataToService()
    {
        try
        {
            if (!ServiceClient.HasSigner)
            {
                Bilingual.Say("没有签名密钥，跳过旧数据迁移。", "No signing key; skipping legacy data migration.");
                return;
            }

            var ready = false;

            for (var attempt = 0; attempt < 30; attempt++)
            {
                var status = ServiceClient.TryRequest(
                    new ServiceRequest { Command = ServiceProtocol.Commands.Status },
                    TimeSpan.FromSeconds(1),
                    out _);

                if (status is { Ok: true })
                {
                    ready = true;
                    break;
                }

                Thread.Sleep(500);
            }

            if (!ready)
            {
                Bilingual.Fail("服务未就绪，跳过旧数据迁移（下次 --repair 会再试）。", "The service is not ready; skipping legacy data migration (the next --repair will retry).");
                return;
            }

            var localGroups = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                AppConstants.AppDataFolderName,
                "rule-groups.json");

            if (File.Exists(localGroups))
            {
                var json = File.ReadAllText(localGroups, Encoding.UTF8);

                var response = ServiceClient.TryRequest(
                    new ServiceRequest
                    {
                        Command = ServiceProtocol.Commands.ImportGroups,
                        Json = json,
                    },
                    TimeSpan.FromSeconds(5),
                    out var error);

                if (response is { Ok: true })
                {
                    File.Delete(localGroups);
                    Bilingual.Say($"分组迁移：{response.Affected} 条。", $"Rule groups migrated: {response.Affected}.");
                }
                else
                {
                    Bilingual.Fail($"分组迁移失败（旧文件保留）：{response?.Error ?? error}", $"Rule-group migration failed (the old file is kept): {response?.Error ?? error}");
                }
            }

            if (!File.Exists(ServicePaths.AuditSettingsFile))
            {
                var local = AppSettings.Load();

                var response = ServiceClient.TryRequest(
                    new ServiceRequest
                    {
                        Command = ServiceProtocol.Commands.AuditConfigure,
                        AuditEnabled = local.AuditEnabled,
                        AuditDomainLookup = local.AuditDomainLookupEnabled,
                        AuditRetentionDays = local.AuditRetentionDays,
                    },
                    TimeSpan.FromSeconds(5),
                    out var error);

                if (response is { Ok: true })
                {
                    Bilingual.Say("记录设置：已迁移到服务。", "Audit settings migrated to the service.");
                }
                else
                {
                    Bilingual.Fail($"记录设置迁移失败：{response?.Error ?? error}", $"Audit settings migration failed: {response?.Error ?? error}");
                }
            }
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"旧数据迁移失败（不影响安装）：{ex.Message}", $"Legacy data migration failed (installation is not affected): {ex.Message}");
        }
    }

    /// <summary>
    /// 2.x 的审计记录迁移（方案 C：复制 → 校验 → 删源）。
    /// 必须在服务启动前做：服务运行时会打开这些文件。
    /// </summary>
    private static void TryMigrateAuditRecords()
    {
        try
        {
            var source = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                AppConstants.AppDataFolderName,
                "audit");

            var result = AuditMigration.Migrate(source, ServicePaths.AuditDirectory);

            if (result.Migrated > 0 || result.Failed > 0)
            {
                Console.WriteLine(Bilingual.One(
                    result.Message,
                    $"Audit records migration: {result.Migrated} migrated, {result.Failed} failed."));
            }
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"记录迁移失败（不影响安装，源文件保留）：{ex.Message}", $"Audit record migration failed (installation is not affected; source files are kept): {ex.Message}");
        }
    }

    private static int StartServiceOnly()
    {
        if (!ServiceControl.IsInstalled(ServiceProtocol.ServiceName))
        {
            Bilingual.Fail("防护服务尚未安装。请先运行 --install 或 --repair。", "The guard service is not installed. Run --install or --repair first.");
            return 2;
        }

        ServiceControl.EnsureAutoStartNoDelay(ServiceProtocol.ServiceName);
        ServiceControl.Start(ServiceProtocol.ServiceName);

        var deadline = DateTime.UtcNow.AddSeconds(10);

        while (DateTime.UtcNow < deadline && !ServiceControl.IsRunning(ServiceProtocol.ServiceName))
        {
            Thread.Sleep(300);
        }

        if (!ServiceControl.IsRunning(ServiceProtocol.ServiceName))
        {
            Bilingual.Fail("服务没有在 10 秒内进入运行状态。请查看 %ProgramData%\\WinAppGuard\\logs。", "The service did not reach the running state within 10 seconds. See %ProgramData%\\WinAppGuard\\logs.");
            return 4;
        }

        Bilingual.Say("服务已启动（自动启动、不延迟）。", "Service started (automatic, no delay).");
        return 0;
    }

    private static int Uninstall(bool keepData)
    {
        // 3.4：收紧后的 WFP DACL 只允许所有者删除对象。
        // 有对象且当前账户不是所有者时先拒绝，避免“服务删了、规则还在”的半卸载。
        if (WfpRecovery.HasOurObjects() && !ProtectedModeClient.IsCurrentUserOwner())
        {
            Bilingual.Fail(
                "还有本工具的 WFP 规则，但当前账户不是所有者。3.4 起这些规则只允许所有者删除；请用安装时的所有者账户运行卸载。",
                "This app still has WFP rules, but the current account is not the owner. Since 3.4 only the owner can delete them; run the uninstaller as the install account.");
            return 7;
        }

        Bilingual.Say("停止界面进程…", "Stopping UI processes…");
        TryStopUiProcesses();

        Bilingual.Say("删除开机自启任务…", "Deleting the logon auto-start task…");
        try
        {
            _ = AutoStartManager.Disable();
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"删除开机自启任务失败（可手动在 taskschd.msc 删除）：{ex.Message}", $"Failed to delete the logon auto-start task (you can delete it manually in taskschd.msc): {ex.Message}");
        }

        ShellShortcut.DeleteDesktopShortcut();

        var serviceRemoved = true;

        if (ServiceControl.IsInstalled(ServiceProtocol.ServiceName))
        {
            Bilingual.Say("停止服务…", "Stopping the service…");

            try
            {
                ServiceControl.Stop(ServiceProtocol.ServiceName);
            }
            catch (Exception ex)
            {
                Bilingual.Fail($"停止服务失败（继续删除）：{ex.Message}", $"Failed to stop the service (deletion continues): {ex.Message}");
            }

            Bilingual.Say("删除服务…", "Deleting the service…");
            ServiceControl.Uninstall(ServiceProtocol.ServiceName);
            serviceRemoved = !ServiceControl.IsInstalled(ServiceProtocol.ServiceName);

            if (!serviceRemoved)
            {
                Bilingual.Fail(
                    "服务仍然存在（可能是服务 DACL 只允许所有者删除；请由所有者运行卸载，或先由管理员接管服务权限）。",
                    "The service still exists (its DACL may allow only the owner to delete it). Run the uninstaller as the owner, or take over the service permissions as an administrator first.");
            }
        }

        // 完整删除本程序在 WFP 里留下的对象（过滤器 + 子层）。
        // 放在删服务之后：服务停止后文件句柄释放，子层也能删干净。
        var rulesRecovered = false;

        try
        {
            var report = WfpRecovery.Recover();
            rulesRecovered = true;
            Console.WriteLine(Bilingual.One(
                $"WFP 清理：{report.Describe()}",
                report.WasAlreadyClean
                    ? "WFP cleanup: nothing left by this app; the system was already clean."
                    : $"WFP cleanup: {report.FiltersDeleted} filters deleted and this app's sublayer removed."));
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"删除 WFP 对象失败：{ex.Message}", $"Failed to delete WFP objects: {ex.Message}");
            Bilingual.Fail("规则可能仍存在。请稍后重新运行卸载程序。", "Rules may still exist. Run the uninstaller again later.");
        }

        // 密钥始终删除，包括 --keep-data。卸载后应用不再持有任何可用副本。
        var keyDeleted = DeleteProtectedMode();

        if (!keepData)
        {
            DeleteDirectoryIfExists(DataDirectory, "数据目录（记录 / 快照 / 设置）", "data folder (records / snapshots / settings)");

            var localData = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                AppConstants.AppDataFolderName);

            DeleteDirectoryIfExists(localData, "用户目录（界面设置 / 日志）", "user folder (UI settings / logs)");
        }

        // 数据目录统删可能已经把密钥目录一起删掉；以实际结果为准。
        keyDeleted |= !ProtectedModeFilesExist();

        var installDeleted = DeleteInstallDirectory();
        var pathRemoved = true;

        if (installDeleted)
        {
            pathRemoved = PathRegistration.TryRemove(InstallDirectory, out var pathError);

            if (pathRemoved)
            {
                Bilingual.Say(
                    "已从系统 PATH 移除安装目录。",
                    "Removed the install folder from the system PATH.");
            }
            else
            {
                Bilingual.Fail(
                    $"卸载完成，但无法从系统 PATH 移除安装目录：{pathError}。可手动删除 {InstallDirectory}。",
                    $"Uninstall completed, but failed to remove the install folder from the system PATH: {pathError}. Remove {InstallDirectory} manually.");
            }
        }

        if (serviceRemoved && installDeleted)
        {
            UninstallRegistration.Unregister();
        }

        Console.WriteLine();
        Console.WriteLine(rulesRecovered && installDeleted && keyDeleted && serviceRemoved && pathRemoved
            ? Bilingual.One("卸载完成。", "Uninstall completed.")
            : Bilingual.One("卸载完成，但有部分内容未能删除（见上）。", "Uninstall completed, but some items could not be deleted (see above)."));

        if (keepData)
        {
            Bilingual.Say(
                $"已保留数据目录：{DataDirectory}（受保护模式密钥已删除，重装会生成新密钥）",
                $"Data folder kept: {DataDirectory} (the protected-mode key was deleted; reinstalling generates a new key).");
        }

        return rulesRecovered && installDeleted && keyDeleted && serviceRemoved && pathRemoved
            ? 0
            : 3;
    }

    /// <summary>卸载时删除密钥目录并校验；删不掉要如实报告。</summary>
    private static bool DeleteProtectedMode()
    {
        var store = CreateOwnerKeyStore();

        if (!ProtectedModeFilesExist())
        {
            Bilingual.Say("受保护模式密钥：不存在（无需删除）。", "Protected-mode key: not present (nothing to delete).");
            return true;
        }

        var owner = OwnerAccount.GetCurrentSid();

        if (store.TryDeleteAll(owner, out var error, out var deleteScheduled))
        {
            Bilingual.Say("受保护模式密钥：已删除并校验不存在。", "Protected-mode key: deleted and verified absent.");
            return true;
        }

        Bilingual.Fail($"受保护模式密钥删除失败：{error ?? "未知原因"}", $"Failed to delete the protected-mode key: {error ?? "unknown reason"}");

        if (deleteScheduled)
        {
            Bilingual.Fail(
                "已登记重启后删除；请在重启后确认 protected-mode 目录已消失。",
                "Deletion is scheduled for the next restart; after restarting, confirm that the protected-mode folder is gone.");
        }

        return false;
    }

    private static bool ProtectedModeFilesExist()
    {
        var store = CreateOwnerKeyStore();

        if (store.HasFiles)
        {
            return true;
        }

        if (!Directory.Exists(store.DirectoryPath))
        {
            return false;
        }

        // 能列目录就看是否为空；列不了（不是所有者）按“仍存在”处理，
        // 不能因为读不到就报告删除成功。
        return !TryInspectProtectedModeDirectory(out var hasEntries) || hasEntries;
    }

    /// <summary>双击安装器（无参数）：未安装就装，已安装就修复。</summary>
    private static int RunSetupDefault(bool allowOwnerMismatch)
    {
        var version = UninstallRegistration.DisplayVersion();
        Bilingual.Say(
            $"WinAppGuard 安装工具 v{version}（双击模式）",
            $"WinAppGuard Setup v{version} (double-click mode)");
        Console.WriteLine();

        var code = ServiceControl.IsInstalled(ServiceProtocol.ServiceName)
            ? RepairWithBanner(allowOwnerMismatch)
            : InstallWithBanner(allowOwnerMismatch);

        if (code == 0)
        {
            TryLaunchUi();
        }

        PauseIfInteractive();
        return code;
    }

    /// <summary>
    /// 6.0.3：安装/修复完成后自动启动界面。
    ///
    /// 安装器是提权运行的，直接 <see cref="Process.Start(string)"/> 会把界面也提权；
    /// 这里通过登录用户的 shell（explorer.exe）拉起，让界面保持普通权限运行。
    /// 提权账户和登录账户不一致时跳过，否则界面起来也过不了所有者校验。
    /// </summary>
    private static void TryLaunchUi()
    {
        try
        {
            var uiPath = Path.Combine(InstallDirectory, UiExeName);

            if (!File.Exists(uiPath))
            {
                return;
            }

            if (IsUiRunning(uiPath))
            {
                return;
            }

            var current = OwnerAccount.GetCurrentSid();
            var interactive = OwnerAccount.TryGetInteractiveSid(out _);

            if (interactive is not null && !interactive.Equals(current))
            {
                Bilingual.Say(
                    "提权账户与登录账户不同，跳过自动启动界面；请用所有者账户打开。",
                    "The elevated account differs from the signed-in account; skipping UI auto-start.");
                return;
            }

            var explorerPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "explorer.exe");

            if (!File.Exists(explorerPath))
            {
                explorerPath = "explorer.exe";
            }

            var startInfo = new ProcessStartInfo
            {
                FileName = explorerPath,
                Arguments = $"\"{uiPath}\"",
                WorkingDirectory = InstallDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            using var process = Process.Start(startInfo);

            Bilingual.Say("已启动界面。", "The UI was started.");
        }
        catch (Exception ex)
        {
            Bilingual.Fail(
                $"自动启动界面失败（可双击桌面快捷方式）：{ex.Message}",
                $"Failed to start the UI automatically (use the desktop shortcut): {ex.Message}");
        }
    }

    private static bool IsUiRunning(string uiPath)
    {
        foreach (var process in Process.GetProcessesByName("WinAppGuard"))
        {
            try
            {
                var executable = process.MainModule?.FileName;

                if (!string.IsNullOrEmpty(executable)
                    && string.Equals(executable, uiPath, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            catch (Exception)
            {
                // 拿不到路径（权限/已退出）时忽略这个进程。
            }
        }

        return false;
    }

    private static int InstallWithBanner(bool allowOwnerMismatch)
    {
        var version = UninstallRegistration.DisplayVersion();
        Bilingual.Say($"执行安装 WinAppGuard {version}…", $"Installing WinAppGuard {version}…");
        Console.WriteLine();
        return Install(allowOwnerMismatch);
    }

    private static int RepairWithBanner(bool allowOwnerMismatch)
    {
        var version = UninstallRegistration.DisplayVersion();
        Bilingual.Say(
            $"检测到已安装：执行修复/升级到 WinAppGuard {version}（保留密钥、规则与数据）…",
            $"Already installed: repairing/upgrading to WinAppGuard {version} (key, rules and data are kept)…");
        Console.WriteLine();
        return Repair(allowOwnerMismatch);
    }

    /// <summary>双击卸载器（WinAppGuardUninstall.exe）：确认后完整卸载。</summary>
    private static int RunUninstallerInteractive()
    {
        Console.WriteLine("WinAppGuard 卸载程序 | WinAppGuard Uninstaller");
        Console.WriteLine();
        Console.WriteLine("将删除：");
        Console.WriteLine("  - 防护服务 WinAppGuardSvc");
        Console.WriteLine("  - 本程序创建的全部 WFP 规则与子层");
        Console.WriteLine("  - 桌面快捷方式、开机自启任务");
        Console.WriteLine("  - 受保护模式密钥（protected-mode，始终删除）");
        Console.WriteLine("  - 记录 / 规则快照 / 设置（%ProgramData%\\WinAppGuard）");
        Console.WriteLine("  - 界面设置与日志（%LOCALAPPDATA%\\WinAppGuard）");
        Console.WriteLine("  - 安装目录（C:\\Program Files\\WinAppGuard）");
        Console.WriteLine();
        Console.WriteLine("This will delete:");
        Console.WriteLine("  - the guard service WinAppGuardSvc");
        Console.WriteLine("  - all WFP rules and the sublayer created by this app");
        Console.WriteLine("  - the desktop shortcut and the logon auto-start task");
        Console.WriteLine("  - the protected-mode key (always deleted)");
        Console.WriteLine("  - records / rule snapshots / settings (%ProgramData%\\WinAppGuard)");
        Console.WriteLine("  - UI settings and logs (%LOCALAPPDATA%\\WinAppGuard)");
        Console.WriteLine("  - the install folder (C:\\Program Files\\WinAppGuard)");
        Console.WriteLine();
        Console.Write("确定要完全卸载吗？[y/N]  Completely uninstall? [y/N] ");

        if (Console.IsInputRedirected)
        {
            Console.WriteLine();
            Bilingual.Fail("非交互模式请使用：WinAppGuardUninstall.exe --uninstall", "For non-interactive use: WinAppGuardUninstall.exe --uninstall");
            return 1;
        }

        var answer = Console.ReadLine()?.Trim();

        if (!string.Equals(answer, "y", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase))
        {
            Bilingual.Say("已取消，未做任何修改。", "Cancelled; nothing was changed.");
            PauseIfInteractive();
            return 0;
        }

        Console.WriteLine();
        var code = Uninstall(keepData: false);
        PauseIfInteractive();
        return code;
    }

    private static bool IsUninstallerInvocation()
    {
        var name = Path.GetFileNameWithoutExtension(Environment.ProcessPath) ?? string.Empty;
        return name.Contains("Uninstall", StringComparison.OrdinalIgnoreCase);
    }

    private static bool WaitForServiceRunning(TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            if (ServiceControl.IsRunning(ServiceProtocol.ServiceName))
            {
                return true;
            }

            Thread.Sleep(200);
        }

        return ServiceControl.IsRunning(ServiceProtocol.ServiceName);
    }

    private static void TryStopUiProcesses()
    {
        var installRoot = InstallDirectory.TrimEnd('\\') + "\\";

        foreach (var process in Process.GetProcessesByName("WinAppGuard"))
        {
            try
            {
                string? executable = null;

                try
                {
                    executable = process.MainModule?.FileName;
                }
                catch (Exception)
                {
                    // 拿不到路径（权限/已退出）时不要按名字强杀。
                }

                if (string.IsNullOrEmpty(executable)
                    || !executable.StartsWith(installRoot, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (process.CloseMainWindow() && process.WaitForExit(2000))
                {
                    Bilingual.Say($"已关闭界面进程（PID {process.Id}）。", $"Closed UI process (PID {process.Id}).");
                    continue;
                }

                process.Kill();
                process.WaitForExit(5000);
                Bilingual.Say($"已结束界面进程（PID {process.Id}）。", $"Stopped UI process (PID {process.Id}).");
            }
            catch (Exception ex)
            {
                Bilingual.Fail($"结束界面进程失败（PID {process.Id}）：{ex.Message}", $"Failed to stop UI process (PID {process.Id}): {ex.Message}");
            }
        }
    }

    private static void DeleteDirectoryIfExists(
        string path, string descriptionZh, string descriptionEn)
    {
        if (!Directory.Exists(path))
        {
            return;
        }

        try
        {
            Directory.Delete(path, recursive: true);
            Console.WriteLine(Bilingual.One(
                $"已删除{descriptionZh}：{path}", $"Deleted {descriptionEn}: {path}"));
        }
        catch (Exception ex)
        {
            Bilingual.Fail(
                $"删除{descriptionZh}失败：{ex.Message}", $"Failed to delete {descriptionEn}: {ex.Message}");
        }
    }

    /// <summary>
    /// 删除安装目录。若当前 exe 就在目录里（安装器/卸载器本身），
    /// 先删其它文件，再让 cmd 在本进程退出后删除剩下的目录。
    /// </summary>
    private static bool DeleteInstallDirectory()
    {
        if (!Directory.Exists(InstallDirectory))
        {
            return true;
        }

        var current = Environment.ProcessPath;
        var inside = current is not null
                     && current.StartsWith(
                         InstallDirectory + Path.DirectorySeparatorChar,
                         StringComparison.OrdinalIgnoreCase);

        try
        {
            if (!inside)
            {
                Directory.Delete(InstallDirectory, recursive: true);
                Bilingual.Say($"已删除安装目录：{InstallDirectory}", $"Deleted the install folder: {InstallDirectory}");
                return true;
            }

            foreach (var file in Directory.GetFiles(InstallDirectory))
            {
                if (!string.Equals(file, current, StringComparison.OrdinalIgnoreCase))
                {
                    File.Delete(file);
                }
            }

            foreach (var directory in Directory.GetDirectories(InstallDirectory))
            {
                Directory.Delete(directory, recursive: true);
            }

            var command = $"/c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"{InstallDirectory}\"";
            Process.Start(new ProcessStartInfo("cmd.exe", command)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                WindowStyle = ProcessWindowStyle.Hidden,
            });

            Bilingual.Say("安装目录将在程序退出后删除。", "The install folder will be deleted after this program exits.");
            return true;
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"删除安装目录失败（可能有文件仍被占用）：{ex.Message}", $"Failed to delete the install folder (some files may still be in use): {ex.Message}");
            Bilingual.Fail("请关闭相关程序后重试，或手动删除该目录。", "Close the programs involved and retry, or delete the folder manually.");
            return false;
        }
    }

    private static void PauseIfInteractive()
    {
        if (Console.IsInputRedirected)
        {
            return;
        }

        Console.WriteLine();
        Bilingual.Say("按任意键退出…", "Press any key to exit…");

        try
        {
            Console.ReadKey(intercept: true);
        }
        catch (Exception)
        {
            // 没有控制台时忽略。
        }
    }

    /// <summary>
    /// 1.x 升级兜底：把残留的「默认阻止出站」还原成「允许」。
    ///
    /// 放在安装/修复里，是因为这两个动作一定以**管理员**身份、在**用户会话**里运行：
    /// 既能改 Windows 防火墙，又能读到当前用户的 settings.json。
    /// （服务的 IPC 也会做一次，但服务不知道用户目录。）
    /// </summary>
    private static void TryRecoverLegacyStrictMode()
    {
        try
        {
            var result = StrictModeManager.RecoverIfLeftOn();

            if (!result.WasLeftOn)
            {
                return;
            }

            Console.WriteLine();
            Console.WriteLine(Bilingual.One(
                result.Message,
                result.Restored
                    ? "Legacy strict mode restored: outbound is Allow for all three profiles."
                    : "Legacy strict mode was left on but could not be fully restored."));

            if (!result.Restored)
            {
                Bilingual.Fail("⚠ 自动还原没有完全成功：请手工把 wf.msc 三套配置文件的「出站连接」都改成「允许」。", "WARNING: automatic restore did not fully succeed. In wf.msc, set Outbound connections to Allow for all three profiles.");
            }
        }
        catch (Exception ex)
        {
            Bilingual.Fail($"1.x 严格模式兜底失败（不影响安装）：{ex.Message}", $"1.x strict-mode recovery failed (installation is not affected): {ex.Message}");
        }
    }

    /// <summary>
    /// 解析安装载荷：
    ///   1. 优先读 Setup 末尾追加的内置 ZIP（发布版：用户只需下载 Setup + Uninstall）；
    ///   2. 没有内置载荷时回退到"读安装器同目录的文件"（开发期/手动解压场景）。
    /// 返回的临时目录由 <see cref="Payload.Dispose"/> 清理。
    /// </summary>
    private static Payload LocatePayload()
    {
        var extracted = EmbeddedPayload.TryExtract();

        if (extracted is not null)
        {
            return new Payload(extracted, temporary: true);
        }

        var source = AppContext.BaseDirectory;
        var ui = Path.Combine(source, UiExeName);
        var service = Path.Combine(source, ServiceExeName);

        if (!File.Exists(ui) || !File.Exists(service))
        {
            throw new FileNotFoundException(
                $"安装器没有内置载荷，同目录也缺少 {UiExeName} / {ServiceExeName}（当前目录：{source}）。"
                + Environment.NewLine
                + $"The installer has no embedded payload and the folder does not contain {UiExeName} / {ServiceExeName} (current folder: {source}).");
        }

        return new Payload(source, temporary: false);
    }

    /// <summary>
    /// 5.0：部署 Suricata + ET Open。
    ///
    /// 规则放在 ProgramData，Suricata 本体用官方 MSI 安装；安装失败只禁用
    /// 被动检测，不影响防火墙主功能。
    /// </summary>
    private static void InstallSuricataAssets(Payload payload)
    {
        try
        {
            Directory.CreateDirectory(ServicePaths.SuricataDirectory);
            Directory.CreateDirectory(ServicePaths.SuricataRulesDirectory);

            CopyIfDifferent(payload.EtStandardRules, ServicePaths.SuricataStdRulesFile);
            CopyIfDifferent(payload.EtAllRules, ServicePaths.SuricataFullRulesFile);
            CopyIfDifferent(
                payload.EtRulesZip,
                Path.Combine(ServicePaths.SuricataDirectory, "emerging.rules.zip"));
            CopyIfDifferent(
                payload.EtLicense,
                Path.Combine(ServicePaths.SuricataDirectory, "ET-LICENSE"));
            CopyIfDifferent(
                payload.EtBsdLicense,
                Path.Combine(ServicePaths.SuricataDirectory, "ET-BSD-License.txt"));
            CopyIfDifferent(
                payload.EtGplLicense,
                Path.Combine(ServicePaths.SuricataDirectory, "ET-GPL-2.0.txt"));
            CopyIfDifferent(
                payload.EtClassification,
                Path.Combine(ServicePaths.SuricataDirectory, "ET-classification.config"));
            CopyIfDifferent(
                payload.GplLicense,
                Path.Combine(InstallDirectory, "GPL-2.0.txt"));
            CopyIfDifferent(
                payload.SuricataSourceOffer,
                Path.Combine(InstallDirectory, "SURICATA-SOURCE-OFFER.txt"));
            CopyIfDifferent(
                payload.ThirdPartyNotices,
                Path.Combine(InstallDirectory, "THIRD-PARTY-NOTICES.md"));

            var categoriesZip = Path.Combine(
                ServicePaths.SuricataRulesDirectory,
                "standard-categories.zip");

            CopyIfDifferent(payload.EtStandardCategoriesZip, categoriesZip);

            if (File.Exists(categoriesZip))
            {
                // 6.0.4：规则改为整目录替换，先删掉旧分类，避免已删除的分类文件残留。
                var standardRulesDirectory = Path.Combine(
                    ServicePaths.SuricataRulesDirectory, "standard");

                if (Directory.Exists(standardRulesDirectory))
                {
                    Directory.Delete(standardRulesDirectory, recursive: true);
                }

                ZipFile.ExtractToDirectory(
                    categoriesZip,
                    ServicePaths.SuricataRulesDirectory,
                    overwriteFiles: true);
            }

            Directory.CreateDirectory(ServicePaths.ThreatFoxDirectory);
            CopyIfDifferent(payload.ThreatFoxCsv, ServicePaths.ThreatFoxCsvFile);
            CopyIfDifferent(payload.ThreatFoxIps, ServicePaths.ThreatFoxIpsFile);
            CopyIfDifferent(payload.ThreatFoxDomains, ServicePaths.ThreatFoxDomainsFile);
            CopyIfDifferent(payload.ThreatFoxDatasets, Path.Combine(ServicePaths.ThreatFoxDirectory, "datasets.json"));

            // 6.2：旧的 8 万条 ThreatFox 规则已改为 dataset，删除旧文件释放空间。
            if (File.Exists(ServicePaths.ThreatFoxRulesFile))
            {
                try
                {
                    File.Delete(ServicePaths.ThreatFoxRulesFile);
                }
                catch (Exception)
                {
                    // 删不掉不影响新数据集。
                }
            }
            CopyIfDifferent(
                payload.ThreatFoxNotice,
                Path.Combine(ServicePaths.ThreatFoxDirectory, "THREATFOX-NOTICE.txt"));
            CopyIfDifferent(payload.OuiCsv, Path.Combine(InstallDirectory, "oui.csv"));

            EnsureSuricataInstalled(payload);
            RemoveSuricataDesktopShortcuts();
        }
        catch (Exception ex)
        {
            Bilingual.Say(
                $"网络检测组件部署失败（防火墙仍可用）：{ex.Message}",
                $"Network detection setup failed (the firewall still works): {ex.Message}");
        }
    }

    private static void EnsureSuricataInstalled(Payload payload)
    {
        var localDirectory = Path.Combine(InstallDirectory, "suricata");
        var localExecutable = Path.Combine(localDirectory, "suricata.exe");
        var installedVersion = ReadSuricataVersion(localExecutable);
        var targetVersion = Version.TryParse(EmbeddedPayload.SuricataVersion, out var parsedTarget)
            ? parsedTarget
            : null;

        if (installedVersion is not null
            && targetVersion is not null
            && installedVersion >= targetVersion)
        {
            Bilingual.Say(
                $"已检测到随 WinAppGuard 安装的 Suricata {installedVersion}：{localExecutable}",
                $"Bundled Suricata {installedVersion} already present: {localExecutable}");
            StopSuricataServiceIfPresent();
            DisableSuricataServiceAutoStart();
            return;
        }

        if (installedVersion is not null)
        {
            Bilingual.Say(
                $"检测到 Suricata {installedVersion}，将升级到 {EmbeddedPayload.SuricataVersion}…",
                $"Installed Suricata {installedVersion}; upgrading to {EmbeddedPayload.SuricataVersion}…");
        }

        if (!File.Exists(payload.SuricataMsi))
        {
            Bilingual.Say(
                "安装包未包含 Suricata；反网络攻击将不可用。",
                "The package does not contain Suricata; anti-network attack detection will be unavailable.");
            return;
        }

        var temporaryDirectory = Path.Combine(
            Path.GetTempPath(), $"wag-suricata-{Guid.NewGuid():N}");

        try
        {
            Directory.CreateDirectory(temporaryDirectory);

            Bilingual.Say(
                "正在解包 Suricata（安装到 WinAppGuard 目录，卸载时一起删除）…",
                "Extracting Suricata into the WinAppGuard folder (removed with WinAppGuard on uninstall)…");

            var startInfo = new ProcessStartInfo
            {
                FileName = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.System),
                    "msiexec.exe"),
                Arguments =
                    $"/a \"{payload.SuricataMsi}\" /qn TARGETDIR=\"{temporaryDirectory}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            using var process = Process.Start(startInfo);

            if (process is null || !process.WaitForExit(180_000))
            {
                try
                {
                    process?.Kill(entireProcessTree: true);
                }
                catch (Exception)
                {
                    // 安装器可能已经退出。
                }

                Bilingual.Say(
                    "Suricata 解包超时；反网络攻击暂不可用。",
                    "Suricata extraction timed out; anti-network attack detection is unavailable.");
                return;
            }

            if (process.ExitCode is not (0 or 3010))
            {
                Bilingual.Say(
                    $"Suricata 解包返回代码 {process.ExitCode}；反网络攻击暂不可用。",
                    $"Suricata extraction returned {process.ExitCode}; anti-network attack detection is unavailable.");
                return;
            }

            var extracted = Directory
                .EnumerateFiles(temporaryDirectory, "suricata.exe", SearchOption.AllDirectories)
                .FirstOrDefault();

            if (extracted is null)
            {
                Bilingual.Say(
                    "Suricata 解包后未找到 suricata.exe；反网络攻击暂不可用。",
                    "suricata.exe was not found after extraction; anti-network attack detection is unavailable.");
                return;
            }

            var sourceDirectory = Path.GetDirectoryName(extracted)!;
            StopSuricataServiceIfPresent();

            if (Directory.Exists(localDirectory))
            {
                Directory.Delete(localDirectory, recursive: true);
            }

            CopyDirectory(sourceDirectory, localDirectory);

            if (!File.Exists(localExecutable))
            {
                Bilingual.Say(
                    "Suricata 复制到 WinAppGuard 目录失败；反网络攻击暂不可用。",
                    "Failed to copy Suricata into the WinAppGuard folder; anti-network attack detection is unavailable.");
                return;
            }

            DisableSuricataServiceAutoStart();

            Bilingual.Say(
                $"Suricata {EmbeddedPayload.SuricataVersion} 已安装到 WinAppGuard 目录。",
                $"Suricata {EmbeddedPayload.SuricataVersion} was installed into the WinAppGuard folder.");
        }
        catch (Exception ex)
        {
            Bilingual.Say(
                $"Suricata 解包失败（反网络攻击暂不可用）：{ex.Message}",
                $"Suricata extraction failed (anti-network attack detection is unavailable): {ex.Message}");
        }
        finally
        {
            try
            {
                if (Directory.Exists(temporaryDirectory))
                {
                    Directory.Delete(temporaryDirectory, recursive: true);
                }
            }
            catch (Exception)
            {
                // 临时目录删除失败不影响安装。
            }
        }
    }

    private static Version? ReadSuricataVersion(string executablePath)
    {
        if (!File.Exists(executablePath))
        {
            return null;
        }

        try
        {
            var info = System.Diagnostics.FileVersionInfo.GetVersionInfo(executablePath);
            var text = !string.IsNullOrWhiteSpace(info.ProductVersion)
                ? info.ProductVersion
                : info.FileVersion;

            if (string.IsNullOrWhiteSpace(text))
            {
                return null;
            }

            var match = System.Text.RegularExpressions.Regex.Match(text, @"(\d+)\.(\d+)\.(\d+)");
            return match.Success ? Version.Parse(match.Value) : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static void CopyDirectory(string source, string target)
    {
        Directory.CreateDirectory(target);

        foreach (var directory in Directory.EnumerateDirectories(source, "*", SearchOption.AllDirectories))
        {
            var relative = Path.GetRelativePath(source, directory);
            Directory.CreateDirectory(Path.Combine(target, relative));
        }

        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            var relative = Path.GetRelativePath(source, file);
            File.Copy(file, Path.Combine(target, relative), overwrite: true);
        }
    }

    private static void RemoveSuricataDesktopShortcuts()
    {
        foreach (var folder in new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
        })
        {
            if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder))
            {
                continue;
            }

            try
            {
                foreach (var shortcut in Directory.EnumerateFiles(folder, "*.lnk"))
                {
                    var name = Path.GetFileNameWithoutExtension(shortcut);

                    if (name.Contains("Suricata", StringComparison.OrdinalIgnoreCase))
                    {
                        File.Delete(shortcut);
                    }
                }
            }
            catch (Exception)
            {
                // 桌面快捷方式删不掉不影响检测功能。
            }
        }
    }

    private static void DisableSuricataServiceAutoStart()
    {
        try
        {
            if (!ServiceControl.IsInstalled("Suricata"))
            {
                return;
            }

            // 5.0 由 WinAppGuardSvc 启动子进程；MSI 自带服务改为手动，避免抢占接口。
            var startInfo = new ProcessStartInfo
            {
                FileName = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.System),
                    "sc.exe"),
                Arguments = "config Suricata start= demand",
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            using var process = Process.Start(startInfo);
            process?.WaitForExit(10_000);
        }
        catch (Exception)
        {
            // 服务不存在或没有权限时忽略。
        }
    }

    private static void StopSuricataServiceIfPresent()
    {
        try
        {
            if (ServiceControl.IsInstalled("Suricata"))
            {
                // 5.0 由 WinAppGuardSvc 管理子进程，避免 MSI 自带服务抢占接口。
                ServiceControl.Stop("Suricata");
            }
        }
        catch (Exception)
        {
            // 服务不存在或没有权限时忽略；被动检测会显示最后错误。
        }
    }

    private static void CopyPayload(Payload payload)
    {
        // 5.11.1：先换服务，再换界面。
        // 如果服务文件仍被旧进程占用，失败时用户仍然保留旧的“界面 + 服务”组合，
        // 不会出现“新界面 + v3 服务”这种半升级状态。
        CopyFileWithRetry(payload.Service, Path.Combine(InstallDirectory, ServiceExeName));
        CopyFileWithRetry(payload.Ui, Path.Combine(InstallDirectory, UiExeName));

        // 安装器本体（base）装进 Program Files：
        //   - 作为 WinAppGuardSetup.exe → 界面「启动服务 / 修复」用；
        //   - 作为 WinAppGuardUninstall.exe → 用户随时完整卸载（同一份二进制，文件名决定行为）。
        var setupTarget = Path.Combine(InstallDirectory, "WinAppGuardSetup.exe");
        var uninstallTarget = Path.Combine(InstallDirectory, UninstallerExeName);

        CopyIfDifferent(payload.SetupInstaller, setupTarget);
        CopyIfDifferent(payload.SetupInstaller, uninstallTarget);

        if (File.Exists(payload.NpcapLicenseFile))
        {
            CopyIfDifferent(
                payload.NpcapLicenseFile,
                Path.Combine(InstallDirectory, NpcapInstaller.LicenseFileName));
        }

        // 4.0：把官方安装包一并装进 Program Files，界面上的「Npcap：未连接」可以直接
        // 以管理员身份重新拉起它（和安装时同一份文件、同样锁定参数）。
        if (File.Exists(payload.NpcapSetup))
        {
            CopyIfDifferent(
                payload.NpcapSetup,
                Path.Combine(InstallDirectory, NpcapInstaller.FileName));
        }
    }

    /// <summary>
    /// 先复制到 .new，再原子替换；遇到文件锁（旧服务进程尚未完全退出）时重试。
    /// 这样即使最终失败，旧的 exe 也不会被截断成半个文件。
    /// </summary>
    private static void CopyFileWithRetry(string source, string target)
    {
        const int attempts = 32;
        var temp = target + ".new";

        try
        {
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    File.Copy(source, temp, overwrite: true);
                    break;
                }
                catch (Exception ex) when (
                    attempt < attempts - 1
                    && ex is IOException or UnauthorizedAccessException)
                {
                    Thread.Sleep(250);
                }
            }

            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    File.Move(temp, target, overwrite: true);
                    return;
                }
                catch (Exception ex) when (
                    attempt < attempts - 1
                    && ex is IOException or UnauthorizedAccessException)
                {
                    Thread.Sleep(250);
                }
            }
        }
        finally
        {
            try
            {
                if (File.Exists(temp))
                {
                    File.Delete(temp);
                }
            }
            catch (Exception)
            {
                // 临时文件删不掉不影响结果。
            }
        }
    }

    /// <summary>读取 exe 的 ProductVersion（去掉 +commit 后缀）。</summary>
    private static string? ProductVersionOf(string path)
    {
        try
        {
            var version = System.Diagnostics.FileVersionInfo
                .GetVersionInfo(path).ProductVersion;

            if (string.IsNullOrWhiteSpace(version))
            {
                return null;
            }

            var plus = version.IndexOf('+', StringComparison.Ordinal);
            return plus > 0 ? version[..plus] : version;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// 5.11.1：复制完必须确认磁盘上真的是新版本。
    /// 旧版本升级时曾经因为服务 exe 仍被占用而静默留下 v3。
    /// </summary>
    private static bool VerifyInstalledVersions(Payload payload)
    {
        var expectedService = ProductVersionOf(payload.Service);
        var expectedUi = ProductVersionOf(payload.Ui);

        var installedService = ProductVersionOf(
            Path.Combine(InstallDirectory, ServiceExeName));
        var installedUi = ProductVersionOf(
            Path.Combine(InstallDirectory, UiExeName));

        SetupLog.Info(
            $"Version check: service {installedService ?? "?"} (expected {expectedService ?? "?"}), "
            + $"UI {installedUi ?? "?"} (expected {expectedUi ?? "?"}).");

        if (!string.Equals(expectedService, installedService, StringComparison.OrdinalIgnoreCase))
        {
            SetupLog.Error($"Service version mismatch: installed {installedService ?? "?"}, expected {expectedService ?? "?"}.");
            Bilingual.Fail(
                $"服务文件升级失败：安装目录里仍是 {installedService ?? "未知版本"}，期望 {expectedService}。"
                + "请关闭界面后重新运行安装器；若仍失败，请重启 Windows 再试。",
                $"Service upgrade failed: installed {installedService ?? "unknown"}, expected {expectedService}. "
                + "Close the UI and run the installer again; if it still fails, reboot Windows and retry.");
            return false;
        }

        if (!string.Equals(expectedUi, installedUi, StringComparison.OrdinalIgnoreCase))
        {
            SetupLog.Error($"UI version mismatch: installed {installedUi ?? "?"}, expected {expectedUi ?? "?"}.");
            Bilingual.Fail(
                $"界面文件升级失败：安装目录里仍是 {installedUi ?? "未知版本"}，期望 {expectedUi}。"
                + "请关闭界面后重新运行安装器。",
                $"UI upgrade failed: installed {installedUi ?? "unknown"}, expected {expectedUi}. "
                + "Close the UI and run the installer again.");
            return false;
        }

        Bilingual.Say(
            $"已确认升级：界面/服务版本 = {installedService}",
            $"Upgrade verified: UI/service version = {installedService}");

        return true;
    }

    /// <summary>升级失败时尽量把旧服务重新拉起来，别让机器停在“无防护”状态。</summary>
    private static void RestartServiceAfterFailedUpgrade()
    {
        try
        {
            if (ServiceControl.IsInstalled(ServiceProtocol.ServiceName)
                && !ServiceControl.IsRunning(ServiceProtocol.ServiceName))
            {
                ServiceControl.Start(ServiceProtocol.ServiceName);
            }
        }
        catch (Exception)
        {
            // 尽力而为；原始错误已经打印给用户。
        }
    }

    private static void CopyIfDifferent(string source, string target)
    {
        if (!File.Exists(source))
        {
            return;
        }

        if (string.Equals(
                Path.GetFullPath(source), Path.GetFullPath(target),
                StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        File.Copy(source, target, overwrite: true);
    }

    /// <summary>一次安装用到的载荷文件（可能来自临时解压目录）。</summary>
    private sealed class Payload : IDisposable
    {
        internal Payload(string directory, bool temporary)
        {
            DirectoryPath = directory;
            IsTemporary = temporary;
        }

        internal string DirectoryPath { get; }

        private bool IsTemporary { get; }

        internal string Ui => Path.Combine(DirectoryPath, UiExeName);

        internal string Service => Path.Combine(DirectoryPath, ServiceExeName);

        internal string SetupInstaller => Path.Combine(DirectoryPath, "WinAppGuardSetup.exe");

        internal string NpcapSetup => Path.Combine(DirectoryPath, NpcapInstaller.FileName);

        internal string NpcapLicenseFile => Path.Combine(DirectoryPath, NpcapInstaller.LicenseFileName);

        internal string SuricataMsi => Path.Combine(
            DirectoryPath, EmbeddedPayload.SuricataMsiName);

        internal string EtRulesZip => Path.Combine(
            DirectoryPath, EmbeddedPayload.EtRulesZipName);

        internal string EtStandardRules => Path.Combine(
            DirectoryPath, EmbeddedPayload.EtStandardRulesName);

        internal string EtAllRules => Path.Combine(
            DirectoryPath, EmbeddedPayload.EtAllRulesName);

        internal string EtStandardCategoriesZip => Path.Combine(
            DirectoryPath, EmbeddedPayload.EtStandardCategoriesZipName);

        internal string ThreatFoxCsv => Path.Combine(
            DirectoryPath, EmbeddedPayload.ThreatFoxCsvName);

        internal string ThreatFoxIps => Path.Combine(
            DirectoryPath, EmbeddedPayload.ThreatFoxIpsName);

        internal string ThreatFoxDomains => Path.Combine(
            DirectoryPath, EmbeddedPayload.ThreatFoxDomainsName);

        internal string ThreatFoxDatasets => Path.Combine(
            DirectoryPath, EmbeddedPayload.ThreatFoxDatasetsName);

        internal string ThreatFoxNotice => Path.Combine(
            DirectoryPath, EmbeddedPayload.ThreatFoxNoticeName);

        internal string OuiCsv => Path.Combine(
            DirectoryPath, EmbeddedPayload.OuiCsvName);

        internal string EtLicense => Path.Combine(
            DirectoryPath, EmbeddedPayload.EtLicenseName);

        internal string EtBsdLicense => Path.Combine(
            DirectoryPath, EmbeddedPayload.EtBsdLicenseName);

        internal string EtGplLicense => Path.Combine(
            DirectoryPath, EmbeddedPayload.EtGplLicenseName);

        internal string EtClassification => Path.Combine(
            DirectoryPath, EmbeddedPayload.EtClassificationName);

        internal string SuricataSourceOffer => Path.Combine(
            DirectoryPath, EmbeddedPayload.SuricataSourceOfferName);

        internal string GplLicense => Path.Combine(
            DirectoryPath, EmbeddedPayload.GplLicenseName);

        internal string ThirdPartyNotices => Path.Combine(
            DirectoryPath, EmbeddedPayload.ThirdPartyNoticesName);

        public void Dispose()
        {
            if (!IsTemporary)
            {
                return;
            }

            try
            {
                Directory.Delete(DirectoryPath, recursive: true);
            }
            catch (Exception)
            {
                // 临时目录删不掉不影响安装。
            }
        }
    }
}
