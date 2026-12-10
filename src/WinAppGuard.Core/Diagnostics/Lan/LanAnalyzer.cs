namespace WinAppGuard.Core.Diagnostics.Lan;

/// <summary>
/// 4.2：ARP / DHCP 检测规则（纯逻辑，可离线测试）。
///
/// 设计原则：
///   - 基线学习期（启动后 10 分钟，或网关 + DHCP 都出现）内只学习、不告警；
///   - 同一（规则 + 关键值）10 分钟内只报一次；
///   - 用户“信任”后写基线，重启仍生效；
///   - 任何情况下都不修改系统（不做静态 ARP、不自动阻断）。
/// </summary>
public sealed class LanAnalyzer
{
    public const int MaxEvents = 1000;

    private static readonly TimeSpan LearningPeriod = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan MacClaimWindow = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan FlapWindow = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan GratuitousWindow = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan ServerWindow = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan BlockTtl = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan TrustedIpFreshness = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan RuntimeStateTtl = TimeSpan.FromMinutes(30);
    private const int MaxRuntimeEntries = 4096;
    private const int MaxMacsPerIp = 8;
    private const int MaxIpsPerMac = 256;
    private const int MaxFlapSamples = 64;
    private const int MaxGratuitousSamples = 256;
    private const int MaxServersPerAdapter = 64;

    private readonly object _gate = new();
    private readonly LanState _state;
    private readonly List<LanEvent> _events = new();
    private readonly Dictionary<string, DateTime> _cooldown = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IpState> _ips = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IpMacState> _ipToMac = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, MacState> _macs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<DateTime>> _gratuitous = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Dictionary<string, DateTime>> _serversByAdapter =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, GatewayMacState> _lastGatewayMac =
        new(StringComparer.OrdinalIgnoreCase);

    private List<LanGatewayHint> _gatewayHints = new();
    private DateTime _learningStartedUtc;

    public LanAnalyzer(LanState state, DateTime now)
    {
        _state = state;
        _learningStartedUtc = now;
    }

    /// <summary>每条新事件都会回调一次（宿主用它落盘 + 写日志 + 托盘提示）。</summary>
    public Action<LanEvent>? EventObserved { get; set; }

    /// <summary>基线 / 设置 / 阻断发生变化时回调（宿主用它保存 state.json）。</summary>
    public Action? StateChanged { get; set; }

    public bool BaselineReady
    {
        get { lock (_gate) { return _state.BaselineReadyUtc is not null; } }
    }

    public void UpdateGatewayHints(IEnumerable<LanGatewayHint> hints)
    {
        lock (_gate)
        {
            _gatewayHints = hints.ToList();
        }
    }

    public void ObserveArp(ArpFrame frame, DateTime now)
    {
        if (string.IsNullOrWhiteSpace(frame.SenderIp) || string.IsNullOrWhiteSpace(frame.SenderMac))
        {
            return;
        }

        lock (_gate)
        {
            ObserveIpMacLocked(frame.SenderIp, frame.SenderMac, now);
            ObserveArpLocked(frame, now);
            UpdateBaselineReadyLocked(now);
        }
    }

    public void ObserveDhcp(DhcpMessage message, DateTime now)
    {
        if (string.IsNullOrWhiteSpace(message.ServerIp))
        {
            return;
        }

        lock (_gate)
        {
            if (!string.IsNullOrWhiteSpace(message.SourceMac))
            {
                ObserveIpMacLocked(message.ServerIp, message.SourceMac, now);
            }

            ObserveDhcpLocked(message, now);
            UpdateBaselineReadyLocked(now);
        }
    }

    /// <summary>启动时把落盘的历史事件读回内存（新的在前）。</summary>
    public void SeedEvents(IEnumerable<LanEvent> items)
    {
        lock (_gate)
        {
            _events.Clear();
            _events.AddRange(items.Take(MaxEvents));
        }
    }

    /// <summary>6.0.4: merge scan results into the persisted device inventory.</summary>
    public void UpsertDevices(IEnumerable<LanDevice> devices, DateTime now)
    {
        var changed = false;

        lock (_gate)
        {
            foreach (var device in devices)
            {
                var mac = device.Mac?.Trim() ?? string.Empty;

                if (mac.Length == 0)
                {
                    continue;
                }

                var existing = _state.Devices.FirstOrDefault(
                    item => string.Equals(item.Mac, mac, StringComparison.OrdinalIgnoreCase));

                if (existing is null)
                {
                    device.Mac = mac;
                    device.FirstSeenUtc = device.FirstSeenUtc == default ? now : device.FirstSeenUtc;
                    device.LastSeenUtc = now;
                    _state.Devices.Add(device);
                    changed = true;
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(device.Ip))
                {
                    existing.Ip = device.Ip;
                }

                if (!string.IsNullOrWhiteSpace(device.Name))
                {
                    existing.Name = device.Name;
                }

                if (!string.IsNullOrWhiteSpace(device.Vendor))
                {
                    existing.Vendor = device.Vendor;
                }

                if (!string.IsNullOrWhiteSpace(device.Adapter))
                {
                    existing.Adapter = device.Adapter;
                }

                existing.LastSeenUtc = now;
                changed = true;
            }

            if (_state.Devices.Count > 512)
            {
                var remove = _state.Devices
                    .OrderBy(item => item.LastSeenUtc)
                    .Take(_state.Devices.Count - 512)
                    .ToList();

                foreach (var item in remove)
                {
                    _state.Devices.Remove(item);
                }
            }
        }

        if (changed)
        {
            StateChanged?.Invoke();
        }
    }

    /// <summary>6.0.4: current device inventory snapshot.</summary>
    public IReadOnlyList<LanDevice> Devices
    {
        get { lock (_gate) { return _state.Devices.ToList(); } }
    }

    /// <summary>6.5.4：仅用于诊断与测试的运行时字典条目数。</summary>
    internal int RuntimeStateEntryCount
    {
        get
        {
            lock (_gate)
            {
                return _ipToMac.Count
                       + _ips.Count
                       + _macs.Count
                       + _gratuitous.Count
                       + _serversByAdapter.Count
                       + _lastGatewayMac.Count
                       + _cooldown.Count;
            }
        }
    }

    public IReadOnlyList<string> TrustedDevices
    {
        get { lock (_gate) { return _state.TrustedDevices.ToList(); } }
    }

    public LanSnapshot Snapshot()    {
        lock (_gate)
        {
            PruneBlocksLocked(DateTime.UtcNow);

            return new LanSnapshot
            {
                Events = _events.Take(200).ToList(),
                Gateways = _state.Gateways.ToList(),
                DhcpServers = _state.DhcpServers.ToList(),
                Blocks = _state.Blocks.ToList(),
                BaselineReady = _state.BaselineReadyUtc is not null,
                BaselineUtc = _state.BaselineReadyUtc,
            };
        }
    }

    public LanSettings Settings
    {
        get { lock (_gate) { return Clone(_state.Settings); } }
    }

    /// <summary>4.3：网关基线副本（DNS 分析用，避免跨线程无锁读取）。</summary>
    public List<LanGateway> Gateways
    {
        get { lock (_gate) { return _state.Gateways.ToList(); } }
    }

    public void ApplySettings(LanSettings settings)
    {
        lock (_gate)
        {
            _state.Settings.RetentionDays = LanStateStore.NormalizeRetention(settings.RetentionDays);
            _state.Settings.DhcpBlockEnabled = settings.DhcpBlockEnabled;
            StateChanged?.Invoke();
        }
    }

    public bool Trust(string kind, string value, DateTime now)
    {
        lock (_gate)
        {
            if (string.Equals(kind, "gateway", StringComparison.OrdinalIgnoreCase))
            {
                var gateway = _state.Gateways.FirstOrDefault(item =>
                    string.Equals(item.Ip, value, StringComparison.OrdinalIgnoreCase));

                if (gateway is null)
                {
                    return false;
                }

                // 用“最后一次观测到的 MAC”更新基线：用户点的就是当前网络的样子。
                if (_lastGatewayMac.TryGetValue($"{gateway.Adapter}|{gateway.Ip}", out var last)
                    && !string.IsNullOrWhiteSpace(last.Mac))
                {
                    gateway.Mac = last.Mac;
                }

                gateway.LearnedUtc = now;
                gateway.Trusted = true;
                ClearCooldownLocked(LanEventKinds.ArpGatewayMacChanged, $"{gateway.Adapter}|{gateway.Ip}");
                ClearCooldownLocked(LanEventKinds.ArpGatewayCacheMismatch, $"{gateway.Adapter}|{gateway.Ip}");
            }
            else if (string.Equals(kind, "dhcp", StringComparison.OrdinalIgnoreCase))
            {
                var server = _state.DhcpServers.FirstOrDefault(item =>
                    string.Equals(item.ServerIp, value, StringComparison.OrdinalIgnoreCase));

                if (server is null)
                {
                    return false;
                }

                server.Trusted = true;
                ClearCooldownLocked(LanEventKinds.DhcpUnexpectedServer, server.ServerIp);
                ClearCooldownLocked(LanEventKinds.DhcpMultipleServers, server.Adapter);
            }
            else if (string.Equals(kind, "device", StringComparison.OrdinalIgnoreCase))
            {
                if (!_state.TrustedDevices.Contains(value, StringComparer.OrdinalIgnoreCase))
                {
                    _state.TrustedDevices.Add(value);
                }
            }
            else
            {
                return false;
            }

            StateChanged?.Invoke();
            return true;
        }
    }

    public bool Untrust(string kind, string value)
    {
        lock (_gate)
        {
            if (string.Equals(kind, "gateway", StringComparison.OrdinalIgnoreCase))
            {
                var gateway = _state.Gateways.FirstOrDefault(item =>
                    string.Equals(item.Ip, value, StringComparison.OrdinalIgnoreCase));

                if (gateway is null)
                {
                    return false;
                }

                gateway.Trusted = false;
            }
            else if (string.Equals(kind, "dhcp", StringComparison.OrdinalIgnoreCase))
            {
                var server = _state.DhcpServers.FirstOrDefault(item =>
                    string.Equals(item.ServerIp, value, StringComparison.OrdinalIgnoreCase));

                if (server is null)
                {
                    return false;
                }

                server.Trusted = false;
            }
            else if (string.Equals(kind, "device", StringComparison.OrdinalIgnoreCase))
            {
                var removed = _state.TrustedDevices.RemoveAll(
                    item => string.Equals(item, value, StringComparison.OrdinalIgnoreCase));

                if (removed == 0)
                {
                    return false;
                }
            }
            else
            {
                return false;
            }

            StateChanged?.Invoke();
            return true;
        }
    }

    /// <summary>6.0.4：这个地址是否属于已信任的局域网设备。</summary>
    public bool IsTrustedAddress(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            return false;
        }

        lock (_gate)
        {
            if (_ipToMac.TryGetValue(address, out var mapping))
            {
                foreach (var mac in mapping.Macs.Keys)
                {
                    if (_state.TrustedDevices.Contains(mac, StringComparer.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            var cutoff = DateTime.UtcNow - TrustedIpFreshness;

            return _state.Devices.Any(device =>
                device.LastSeenUtc >= cutoff
                && string.Equals(device.Ip, address, StringComparison.OrdinalIgnoreCase)
                && _state.TrustedDevices.Contains(device.Mac, StringComparer.OrdinalIgnoreCase));
        }
    }

    public void ResetBaseline(DateTime now)
    {
        lock (_gate)
        {
            _state.Gateways.Clear();
            _state.DhcpServers.Clear();
            _state.BaselineReadyUtc = null;
            _learningStartedUtc = now;
            _cooldown.Clear();
            _ips.Clear();
            _ipToMac.Clear();
            _macs.Clear();
            _gratuitous.Clear();
            _serversByAdapter.Clear();
            _lastGatewayMac.Clear();
            StateChanged?.Invoke();
        }
    }

    public void ClearEvents()
    {
        lock (_gate)
        {
            _events.Clear();
        }
    }

    public int PruneBlocks(DateTime now)
    {
        lock (_gate)
        {
            var removed = PruneBlocksLocked(now);

            if (removed > 0)
            {
                StateChanged?.Invoke();
            }

            return removed;
        }
    }

    /// <summary>
    /// 6.5.4：清理只在运行时使用的 ARP/DHCP 字典，避免长期运行时无限增长。
    /// 不修改已落盘的设备清单、网关基线和信任列表。
    /// </summary>
    public int PruneRuntimeState(DateTime now)
    {
        lock (_gate)
        {
            var cutoff = now - RuntimeStateTtl;
            var removed = 0;

            foreach (var key in _ipToMac.Keys.ToList())
            {
                var state = _ipToMac[key];

                foreach (var mac in state.Macs
                    .Where(pair => pair.Value < cutoff)
                    .Select(pair => pair.Key)
                    .ToList())
                {
                    state.Macs.Remove(mac);
                }

                if (state.Macs.Count == 0 || state.LastSeenUtc < cutoff)
                {
                    _ipToMac.Remove(key);
                    removed++;
                }
            }

            TrimOldest(_ipToMac, item => item.LastSeenUtc, ref removed);

            foreach (var key in _ips.Keys.ToList())
            {
                if (_ips[key].LastSeenUtc < cutoff)
                {
                    _ips.Remove(key);
                    removed++;
                }
            }

            TrimOldest(_ips, item => item.LastSeenUtc, ref removed);

            foreach (var key in _macs.Keys.ToList())
            {
                var state = _macs[key];

                foreach (var ip in state.Ips
                    .Where(pair => pair.Value < cutoff)
                    .Select(pair => pair.Key)
                    .ToList())
                {
                    state.Ips.Remove(ip);
                }

                if (state.Ips.Count == 0 || state.LastSeenUtc < cutoff)
                {
                    _macs.Remove(key);
                    removed++;
                }
            }

            TrimOldest(_macs, item => item.LastSeenUtc, ref removed);

            foreach (var key in _gratuitous.Keys.ToList())
            {
                var times = _gratuitous[key];
                times.RemoveAll(time => now - time > GratuitousWindow);

                if (times.Count == 0)
                {
                    _gratuitous.Remove(key);
                    removed++;
                }
            }

            TrimOldest(
                _gratuitous,
                times => times.Count == 0 ? DateTime.MinValue : times[^1],
                ref removed);

            foreach (var adapter in _serversByAdapter.Keys.ToList())
            {
                var servers = _serversByAdapter[adapter];

                foreach (var ip in servers
                    .Where(pair => pair.Value < cutoff)
                    .Select(pair => pair.Key)
                    .ToList())
                {
                    servers.Remove(ip);
                }

                if (servers.Count == 0)
                {
                    _serversByAdapter.Remove(adapter);
                    removed++;
                }
            }

            TrimOldest(
                _serversByAdapter,
                servers => servers.Count == 0 ? DateTime.MinValue : servers.Values.Max(),
                ref removed);

            foreach (var key in _lastGatewayMac.Keys.ToList())
            {
                if (_lastGatewayMac[key].LastSeenUtc < cutoff)
                {
                    _lastGatewayMac.Remove(key);
                    removed++;
                }
            }

            TrimOldest(_lastGatewayMac, item => item.LastSeenUtc, ref removed);

            foreach (var key in _cooldown.Keys.ToList())
            {
                if (_cooldown[key] <= now)
                {
                    _cooldown.Remove(key);
                    removed++;
                }
            }

            TrimOldest(_cooldown, until => until, ref removed);

            return removed;
        }
    }

    private static void TrimOldest<T>(
        Dictionary<string, T> items,
        Func<T, DateTime> lastSeen,
        ref int removed)
    {
        if (items.Count <= MaxRuntimeEntries)
        {
            return;
        }

        foreach (var key in items
            .OrderBy(pair => lastSeen(pair.Value))
            .Take(items.Count - MaxRuntimeEntries)
            .Select(pair => pair.Key)
            .ToList())
        {
            if (items.Remove(key))
            {
                removed++;
            }
        }
    }

    private static void EnforceLimit<T>(
        Dictionary<string, T> items,
        Func<T, DateTime> lastSeen,
        Func<string, T, bool>? keep = null)
    {
        if (items.Count <= MaxRuntimeEntries)
        {
            return;
        }

        // 一次清到 90%，避免每条新记录都触发排序。
        var target = MaxRuntimeEntries * 9 / 10;
        var overflow = items.Count - target;

        foreach (var key in items
            .OrderBy(pair => lastSeen(pair.Value))
            .Where(pair => keep is null || !keep(pair.Key, pair.Value))
            .Take(overflow)
            .Select(pair => pair.Key)
            .ToList())
        {
            items.Remove(key);
        }
    }

    private bool IsTrustedMacLocked(string mac)
        => _state.TrustedDevices.Contains(mac, StringComparer.OrdinalIgnoreCase);

    public bool AddBlock(string serverIp, DateTime now, string reason, string? eventId)
    {
        lock (_gate)
        {
            if (!_state.Settings.DhcpBlockEnabled)
            {
                return false;
            }

            var existing = _state.Blocks.FirstOrDefault(item =>
                string.Equals(item.ServerIp, serverIp, StringComparison.OrdinalIgnoreCase));

            if (existing is null)
            {
                _state.Blocks.Add(new LanBlock
                {
                    ServerIp = serverIp,
                    UntilUtc = now + BlockTtl,
                    Reason = reason,
                    EventId = eventId,
                });
            }
            else
            {
                existing.UntilUtc = now + BlockTtl;
                existing.Reason = reason;
                existing.EventId = eventId;
            }

            StateChanged?.Invoke();
            return true;
        }
    }

    public bool RemoveBlock(string serverIp)
    {
        lock (_gate)
        {
            var removed = _state.Blocks.RemoveAll(item =>
                string.Equals(item.ServerIp, serverIp, StringComparison.OrdinalIgnoreCase));

            if (removed > 0)
            {
                StateChanged?.Invoke();
                return true;
            }

            return false;
        }
    }

    public List<LanBlock> Blocks
    {
        get { lock (_gate) { return _state.Blocks.ToList(); } }
    }

    private void ObserveIpMacLocked(string ip, string mac, DateTime now)
    {
        if (!_ipToMac.TryGetValue(ip, out var state))
        {
            state = new IpMacState();
            _ipToMac[ip] = state;
            EnforceLimit(
                _ipToMac,
                item => item.LastSeenUtc,
                (_, item) => item.Macs.Keys.Any(IsTrustedMacLocked));
        }

        state.LastSeenUtc = now;
        state.Macs[mac] = now;

        if (state.Macs.Count > MaxMacsPerIp)
        {
            foreach (var stale in state.Macs
                .OrderBy(pair => pair.Value)
                .Take(state.Macs.Count - MaxMacsPerIp)
                .Select(pair => pair.Key)
                .ToList())
            {
                state.Macs.Remove(stale);
            }
        }
    }

    private void ObserveArpLocked(ArpFrame frame, DateTime now)
    {
        var adapter = frame.Adapter;
        var ipKey = $"{adapter}|{frame.SenderIp}";
        var nowReady = _state.BaselineReadyUtc is not null;

        // 同一 IP 频繁换 MAC。
        if (_ips.TryGetValue(ipKey, out var ipState))
        {
            ipState.LastSeenUtc = now;

            if (!string.Equals(ipState.LastMac, frame.SenderMac, StringComparison.OrdinalIgnoreCase))
            {
                ipState.Changes.Add(now);
                ipState.LastMac = frame.SenderMac;
            }

            ipState.Changes.RemoveAll(time => now - time > FlapWindow);

            if (ipState.Changes.Count > MaxFlapSamples)
            {
                ipState.Changes.RemoveRange(0, ipState.Changes.Count - MaxFlapSamples);
            }

            if (nowReady && ipState.Changes.Count >= 2)
            {
                RaiseLocked(
                    LanEventKinds.ArpIpMacFlapping,
                    LanSeverity.Medium,
                    adapter,
                    $"IP {frame.SenderIp} 在 60 秒内换了 {ipState.Changes.Count} 次 MAC（当前 {frame.SenderMac}）。",
                    ipKey,
                    frame.SenderMac,
                    frame.SenderIp,
                    frame.SenderMac,
                    now);
            }
        }
        else
        {
            _ips[ipKey] = new IpState { LastMac = frame.SenderMac, LastSeenUtc = now };
            EnforceLimit(
                _ips,
                item => item.LastSeenUtc,
                (_, item) => IsTrustedMacLocked(item.LastMac));
        }

        // 同一 MAC 声称多个 IP。
        var macKey = $"{adapter}|{frame.SenderMac}";

        if (!_macs.TryGetValue(macKey, out var macState))
        {
            macState = new MacState { Mac = frame.SenderMac };
            _macs[macKey] = macState;
            EnforceLimit(
                _macs,
                item => item.LastSeenUtc,
                (_, item) => IsTrustedMacLocked(item.Mac));
        }

        macState.LastSeenUtc = now;
        macState.Ips[frame.SenderIp] = now;
        foreach (var stale in macState.Ips.Where(pair => now - pair.Value > MacClaimWindow).Select(pair => pair.Key).ToList())
        {
            macState.Ips.Remove(stale);
        }

        if (macState.Ips.Count > MaxIpsPerMac)
        {
            foreach (var stale in macState.Ips
                .OrderBy(pair => pair.Value)
                .Take(macState.Ips.Count - MaxIpsPerMac)
                .Select(pair => pair.Key)
                .ToList())
            {
                macState.Ips.Remove(stale);
            }
        }

        if (nowReady && macState.Ips.Count >= 3)
        {
            RaiseLocked(
                LanEventKinds.ArpMacClaimsManyIps,
                LanSeverity.Medium,
                adapter,
                $"MAC {frame.SenderMac} 在 10 分钟内声称了 {macState.Ips.Count} 个 IP。",
                macKey,
                frame.SenderMac,
                frame.SenderIp,
                frame.SenderMac,
                now);
        }

        // 应答里的 sender MAC 与帧源 MAC 不一致。
        if (frame.IsReply && nowReady
            && !string.Equals(frame.EthernetSourceMac, frame.SenderMac, StringComparison.OrdinalIgnoreCase))
        {
            RaiseLocked(
                LanEventKinds.ArpSenderMismatch,
                LanSeverity.Medium,
                adapter,
                $"ARP 应答的 sender MAC {frame.SenderMac} 与以太网源 {frame.EthernetSourceMac} 不一致。",
                ipKey,
                frame.SenderMac,
                frame.SenderIp,
                frame.SenderMac,
                now);
        }

        // 网关基线。
        var isGateway = _gatewayHints.Any(hint =>
            string.Equals(hint.Ip, frame.SenderIp, StringComparison.OrdinalIgnoreCase)
            && (string.IsNullOrEmpty(hint.Adapter)
                || string.Equals(hint.Adapter, adapter, StringComparison.OrdinalIgnoreCase)));

        if (isGateway)
        {
            _lastGatewayMac[ipKey] = new GatewayMacState
            {
                Mac = frame.SenderMac,
                LastSeenUtc = now,
            };
            EnforceLimit(_lastGatewayMac, item => item.LastSeenUtc);

            var gateway = _state.Gateways.FirstOrDefault(item =>
                string.Equals(item.Adapter, adapter, StringComparison.OrdinalIgnoreCase)
                && string.Equals(item.Ip, frame.SenderIp, StringComparison.OrdinalIgnoreCase));

            if (gateway is null)
            {
                _state.Gateways.Add(new LanGateway
                {
                    Adapter = adapter,
                    Ip = frame.SenderIp,
                    Mac = frame.SenderMac,
                    LearnedUtc = now,
                    Trusted = false,
                });

                StateChanged?.Invoke();
            }
            else if (!string.Equals(gateway.Mac, frame.SenderMac, StringComparison.OrdinalIgnoreCase))
            {
                if (nowReady)
                {
                    RaiseLocked(
                        LanEventKinds.ArpGatewayMacChanged,
                        LanSeverity.High,
                        adapter,
                        $"网关 {frame.SenderIp} 的 MAC 从 {gateway.Mac} 变为 {frame.SenderMac}。",
                        ipKey,
                        frame.SenderMac,
                        frame.SenderIp,
                        gateway.Mac,
                        now);

                    if (LanEnvironment.TryGetArpCacheMac(frame.SenderIp, out var cached)
                        && !string.Equals(cached, gateway.Mac, StringComparison.OrdinalIgnoreCase))
                    {
                        RaiseLocked(
                            LanEventKinds.ArpGatewayCacheMismatch,
                            LanSeverity.High,
                            adapter,
                            $"本机 ARP 缓存里的网关 MAC 是 {cached}，基线是 {gateway.Mac}。",
                            ipKey,
                            frame.SenderMac,
                            frame.SenderIp,
                            cached,
                            now);
                    }
                }
            }
        }

        // 免费 ARP 突发。
        if (frame.IsGratuitous)
        {
            if (!_gratuitous.TryGetValue(macKey, out var times))
            {
                times = new List<DateTime>();
                _gratuitous[macKey] = times;
                EnforceLimit(
                    _gratuitous,
                    list => list.Count == 0 ? DateTime.MinValue : list[^1]);
            }

            times.Add(now);
            times.RemoveAll(time => now - time > GratuitousWindow);

            if (times.Count > MaxGratuitousSamples)
            {
                times.RemoveRange(0, times.Count - MaxGratuitousSamples);
            }

            if (nowReady && times.Count > 20)
            {
                RaiseLocked(
                    LanEventKinds.ArpGratuitousBurst,
                    LanSeverity.Low,
                    adapter,
                    $"MAC {frame.SenderMac} 在 10 秒内发了 {times.Count} 个免费 ARP。",
                    macKey,
                    frame.SenderMac,
                    frame.SenderIp,
                    frame.SenderMac,
                    now);
            }
        }
    }

    private void ObserveDhcpLocked(DhcpMessage message, DateTime now)
    {
        var nowReady = _state.BaselineReadyUtc is not null;

        var server = _state.DhcpServers.FirstOrDefault(item =>
            string.Equals(item.ServerIp, message.ServerIp, StringComparison.OrdinalIgnoreCase));

        if (server is null)
        {
            server = new LanDhcpServer
            {
                ServerIp = message.ServerIp,
                Mac = message.SourceMac,
                Adapter = message.Adapter,
                Gateway = message.Router,
                Dns = message.Dns,
                LeaseSeconds = message.LeaseSeconds,
                FirstSeenUtc = now,
                Trusted = false,
            };

            _state.DhcpServers.Add(server);
            StateChanged?.Invoke();

            if (nowReady)
            {
                RaiseLocked(
                    LanEventKinds.DhcpUnexpectedServer,
                    LanSeverity.High,
                    message.Adapter,
                    $"出现基线外的 DHCP 服务器 {message.ServerIp}（MAC {message.SourceMac}）。",
                    message.ServerIp,
                    message.SourceMac,
                    message.ServerIp,
                    null,
                    now);
            }
        }
        else
        {
            if (nowReady)
            {
                if (!string.IsNullOrEmpty(message.Router)
                    && !string.IsNullOrEmpty(server.Gateway)
                    && !string.Equals(server.Gateway, message.Router, StringComparison.OrdinalIgnoreCase))
                {
                    RaiseLocked(
                        LanEventKinds.DhcpOptionMismatch,
                        LanSeverity.Medium,
                        message.Adapter,
                        $"DHCP 服务器 {server.ServerIp} 下发的网关从 {server.Gateway} 变为 {message.Router}。",
                        server.ServerIp,
                        message.SourceMac,
                        server.ServerIp,
                        null,
                        now);
                }

                if (message.LeaseSeconds is > 0 and < 60)
                {
                    RaiseLocked(
                        LanEventKinds.DhcpShortLease,
                        LanSeverity.Medium,
                        message.Adapter,
                        $"DHCP 服务器 {server.ServerIp} 下发 {message.LeaseSeconds} 秒的租期。",
                        server.ServerIp,
                        message.SourceMac,
                        server.ServerIp,
                        null,
                        now);
                }

                var gateway = _state.Gateways.FirstOrDefault(item =>
                    string.Equals(item.Adapter, message.Adapter, StringComparison.OrdinalIgnoreCase));

                if (gateway is not null
                    && !string.IsNullOrEmpty(server.Mac)
                    && !string.Equals(gateway.Mac, server.Mac, StringComparison.OrdinalIgnoreCase))
                {
                    RaiseLocked(
                        LanEventKinds.DhcpServerNotGateway,
                        LanSeverity.Medium,
                        message.Adapter,
                        $"DHCP 服务器 MAC {server.Mac} 与网关 MAC {gateway.Mac} 不一致。",
                        server.ServerIp,
                        message.SourceMac,
                        server.ServerIp,
                        null,
                        now);
                }
            }

            // 更新“最近一次”看到的参数（基线以第一次为准，但界面要显示最新值）。
            server.Mac = message.SourceMac;
            server.Adapter = message.Adapter;
            server.Gateway = message.Router ?? server.Gateway;
            server.Dns = message.Dns ?? server.Dns;
            server.LeaseSeconds = message.LeaseSeconds > 0 ? message.LeaseSeconds : server.LeaseSeconds;
            StateChanged?.Invoke();
        }

        // 4.5：DHCP option 252 = WPAD URL；合法企业网络也可能用，所以是“中危告警”。
        if (!string.IsNullOrWhiteSpace(message.Wpad))
        {
            var wpad = message.Wpad!.Length > 120
                ? message.Wpad[..120] + "…"
                : message.Wpad;

            RaiseLocked(
                LanEventKinds.DhcpWpadOption,
                LanSeverity.Medium,
                message.Adapter,
                $"DHCP 服务器 {message.ServerIp} 下发 WPAD（option 252）：{wpad}",
                message.ServerIp,
                message.SourceMac,
                message.ServerIp,
                null,
                now);
        }

        // 同一网段出现多个 DHCP 服务器。
        if (!_serversByAdapter.TryGetValue(message.Adapter, out var servers))
        {
            servers = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            _serversByAdapter[message.Adapter] = servers;
            EnforceLimit(
                _serversByAdapter,
                items => items.Count == 0 ? DateTime.MinValue : items.Values.Max());
        }

        servers[message.ServerIp] = now;
        foreach (var stale in servers.Where(pair => now - pair.Value > ServerWindow).Select(pair => pair.Key).ToList())
        {
            servers.Remove(stale);
        }

        if (servers.Count > MaxServersPerAdapter)
        {
            foreach (var stale in servers
                .OrderBy(pair => pair.Value)
                .Take(servers.Count - MaxServersPerAdapter)
                .Select(pair => pair.Key)
                .ToList())
            {
                servers.Remove(stale);
            }
        }

        if (nowReady && servers.Count >= 2)
        {
            RaiseLocked(
                LanEventKinds.DhcpMultipleServers,
                LanSeverity.High,
                message.Adapter,
                $"同一网段出现 {servers.Count} 个 DHCP 服务器：{string.Join(", ", servers.Keys)}。",
                message.Adapter,
                message.SourceMac,
                message.ServerIp,
                null,
                now);
        }
    }

    private void RaiseLocked(
        string kind,
        string severity,
        string adapter,
        string detail,
        string key,
        string? sourceMac,
        string? targetIp,
        string? targetMac,
        DateTime now)
    {
        if (!string.IsNullOrWhiteSpace(sourceMac)
            && _state.TrustedDevices.Contains(sourceMac, StringComparer.OrdinalIgnoreCase))
        {
            return;
        }

        if (_state.BaselineReadyUtc is null)
        {
            return;
        }

        var cooldownKey = $"{kind}|{key}";

        if (_cooldown.TryGetValue(cooldownKey, out var until) && until > now)
        {
            return;
        }

        _cooldown[cooldownKey] = now + Cooldown;
        EnforceLimit(_cooldown, until => until);

        var item = new LanEvent
        {
            TimeUtc = now,
            Kind = kind,
            Severity = severity,
            Adapter = adapter,
            Detail = detail,
            SourceMac = sourceMac,
            TargetIp = targetIp,
            TargetMac = targetMac,
        };

        _events.Insert(0, item);

        if (_events.Count > MaxEvents)
        {
            _events.RemoveRange(MaxEvents, _events.Count - MaxEvents);
        }

        EventObserved?.Invoke(item);
    }

    private void UpdateBaselineReadyLocked(DateTime now)
    {
        if (_state.BaselineReadyUtc is not null)
        {
            return;
        }

        if (now - _learningStartedUtc >= LearningPeriod
            || (_state.Gateways.Count > 0 && _state.DhcpServers.Count > 0))
        {
            _state.BaselineReadyUtc = now;
            StateChanged?.Invoke();
        }
    }

    private void ClearCooldownLocked(string kind, string key)
    {
        _cooldown.Remove($"{kind}|{key}");
    }

    private int PruneBlocksLocked(DateTime now)
    {
        var removed = _state.Blocks.RemoveAll(item => item.UntilUtc <= now);

        if (removed > 0)
        {
            StateChanged?.Invoke();
        }

        return removed;
    }

    private static LanSettings Clone(LanSettings settings) => new()
    {
        RetentionDays = settings.RetentionDays,
        DhcpBlockEnabled = settings.DhcpBlockEnabled,
    };

    private sealed class IpState
    {
        public string LastMac = string.Empty;
        public DateTime LastSeenUtc;
        public List<DateTime> Changes = new();
    }

    private sealed class IpMacState
    {
        public Dictionary<string, DateTime> Macs = new(StringComparer.OrdinalIgnoreCase);
        public DateTime LastSeenUtc;
    }

    private sealed class MacState
    {
        public string Mac = string.Empty;
        public Dictionary<string, DateTime> Ips = new(StringComparer.OrdinalIgnoreCase);
        public DateTime LastSeenUtc;
    }

    private sealed class GatewayMacState
    {
        public string Mac = string.Empty;
        public DateTime LastSeenUtc;
    }
}
