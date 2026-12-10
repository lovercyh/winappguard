using Microsoft.Toolkit.Uwp.Notifications;
using WinAppGuard.Core;

namespace WinAppGuard.Forms;

internal sealed record ToastActivation(string Action, long? IncidentId);

/// <summary>
/// 6.6.0：未打包 WinForms 的可交互 Windows Toast。
/// Toolkit 负责 AUMID / COM 激活注册；失败时调用方回退到托盘气泡。
/// </summary>
internal static class ToastService
{
    private static readonly object Gate = new();
    private static readonly ManualResetEventSlim ActivationSignal = new(false);
    private static bool _initialized;
    private static ToastActivation? _pending;

    internal static event Action<ToastActivation>? Activated;

    internal static void Initialize()
    {
        lock (Gate)
        {
            if (_initialized)
            {
                return;
            }

            _initialized = true;

            try
            {
                ToastNotificationManagerCompat.OnActivated += OnActivated;
            }
            catch (Exception ex)
            {
                LocalLog.Warning("[WAG-TOAST-004] Failed to register toast activation.", ex);
            }
        }
    }

    internal static bool WasActivatedForThisProcess()
    {
        try
        {
            return ToastNotificationManagerCompat.WasCurrentProcessToastActivated();
        }
        catch (Exception)
        {
            return false;
        }
    }

    internal static ToastActivation? WaitForPending(TimeSpan timeout)
    {
        if (_pending is null)
        {
            ActivationSignal.Wait(timeout);
        }

        return TakePending();
    }

    internal static bool ForwardToRunningInstance(ToastActivation activation)
    {
        try
        {
            var directory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                AppConstants.AppDataFolderName);
            Directory.CreateDirectory(directory);
            var path = Path.Combine(directory, "toast-activation.tmp");
            File.WriteAllText(
                path,
                $"action={Uri.EscapeDataString(activation.Action)}" +
                (activation.IncidentId is { } id ? $"&id={id}" : string.Empty));
            return true;
        }
        catch (Exception ex)
        {
            LocalLog.Warning("[WAG-TOAST-002] Failed to forward a toast activation.", ex);
            return false;
        }
    }

    internal static ToastActivation? TryReadForwardedActivation()
    {
        try
        {
            var path = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                AppConstants.AppDataFolderName,
                "toast-activation.tmp");

            if (!File.Exists(path))
            {
                return null;
            }

            var text = File.ReadAllText(path);
            File.Delete(path);
            return Parse(text);
        }
        catch (Exception)
        {
            return null;
        }
    }

    internal static bool TryShowIncident(
        long incidentId,
        string title,
        string body)
    {
        try
        {
            Initialize();

            new ToastContentBuilder()
                .AddText("WinAppGuard 事件链")
                .AddText(title)
                .AddText(body)
                .AddButton(new ToastButton()
                    .SetContent("查看")
                    .AddArgument("action", "incident_view")
                    .AddArgument("id", incidentId.ToString(System.Globalization.CultureInfo.InvariantCulture)))
                .AddButton(new ToastButton()
                    .SetContent("标记误报")
                    .AddArgument("action", "incident_false_positive")
                    .AddArgument("id", incidentId.ToString(System.Globalization.CultureInfo.InvariantCulture)))
                .Show();

            return true;
        }
        catch (Exception ex)
        {
            LocalLog.Warning("[WAG-TOAST-001] Failed to show an incident toast.", ex);
            return false;
        }
    }

    internal static ToastActivation? TakePending()
    {
        lock (Gate)
        {
            var pending = _pending;
            _pending = null;
            ActivationSignal.Reset();
            return pending;
        }
    }

    private static void OnActivated(ToastNotificationActivatedEventArgsCompat args)
    {
        var activation = Parse(args.Argument);

        if (activation is null)
        {
            return;
        }

        lock (Gate)
        {
            _pending = activation;
            ActivationSignal.Set();
        }

        try
        {
            Activated?.Invoke(activation);
        }
        catch (Exception ex)
        {
            LocalLog.Warning("[WAG-TOAST-003] Toast activation handler failed.", ex);
        }
    }
    private static ToastActivation? Parse(string? argument)
    {
        if (string.IsNullOrWhiteSpace(argument))
        {
            return null;
        }

        string? action = null;
        long? id = null;

        foreach (var part in argument.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = part.IndexOf('=');

            if (separator <= 0)
            {
                continue;
            }

            var key = part[..separator];
            var value = Uri.UnescapeDataString(part[(separator + 1)..]);

            if (string.Equals(key, "action", StringComparison.OrdinalIgnoreCase))
            {
                action = value;
            }
            else if (string.Equals(key, "id", StringComparison.OrdinalIgnoreCase)
                     && long.TryParse(value, out var parsed))
            {
                id = parsed;
            }
        }

        return string.IsNullOrWhiteSpace(action)
            ? null
            : new ToastActivation(action, id);
    }
}
