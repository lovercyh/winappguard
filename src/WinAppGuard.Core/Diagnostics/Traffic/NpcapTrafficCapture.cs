using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using WinAppGuard.Core.Diagnostics.AntiScan;
using WinAppGuard.Core.Diagnostics.NetworkDetection;

namespace WinAppGuard.Core.Diagnostics.Traffic;

/// <summary>
/// 4.1：Npcap 精确流量采集（独立会话，与 4.0 的反扫描采集互不影响）。
///
/// 只做三件事：
///   - 用 libpcap 打开活动网卡，BPF 只保留 TCP/UDP；
///   - 解析 IP/TCP/UDP 头，算出「本机端点 / 方向 / 协议 / IP 载荷字节」；
///   - 多网卡去重后交给 <see cref="TrafficAggregator"/>。
///
/// 不读载荷内容（只读端口与长度）；不写盘；不注入/修改任何数据包。
/// </summary>
public sealed class NpcapTrafficCapture : IDisposable
{
    /// <summary>带 VLAN / IPv6 扩展头也够用的抓取长度；只解析头部。</summary>
    private const int SnapLength = 192;

    private const int ReadTimeoutMs = 100;
    private const string BpfFilter = "tcp or udp";
    private const int CaptureBufferBytes = 8 * 1024 * 1024;

    private readonly object _gate = new();
    private readonly List<CaptureHandle> _captures = new();
    private readonly ConcurrentDictionary<ulong, long> _dedup = new();
    private readonly ConcurrentDictionary<ulong, long> _dnsDedup = new();
    private HashSet<uint> _localV4 = new();
    private HashSet<(ulong High, ulong Low)> _localV6 = new();
    private long _dedupLastCleanupTicks;
    private long _dnsDedupLastCleanupTicks;

    private IntPtr _library;
    private bool _running;
    private long _nextLocalRefreshTicks;
    private DateTime _nextDeviceRefreshUtc = DateTime.MinValue;
    private long _packets;
    private long _dropped;
    private int _sampleFactor = 1;
    private int _activeThreads;
    private string? _lastError;
    private bool _defaultRouteOnly;
    private string? _manualDeviceName;

    public bool DefaultRouteOnly
    {
        get { lock (_gate) { return _defaultRouteOnly; } }
        set { lock (_gate) { _defaultRouteOnly = value; } }
    }

    public string? ManualDeviceName
    {
        get { lock (_gate) { return _manualDeviceName; } }
        set { lock (_gate) { _manualDeviceName = value; } }
    }

    public Action<TrafficPacket>? PacketObserved { get; set; }

    /// <summary>6.5.0：解析到的 DNS UDP 响应（TTL / A/AAAA）；在抓包线程执行。</summary>
    public Action<DnsResponseObservation>? DnsResponseObserved { get; set; }

    /// <summary>IP 分片的非首片：没有端口，交给聚合器记「未归属」。</summary>
    public Action<TrafficDirection, int>? FragmentObserved { get; set; }

    public Action<string>? Log { get; set; }

    public bool IsRunning
    {
        get
        {
            lock (_gate)
            {
                return _running && Volatile.Read(ref _activeThreads) > 0;
            }
        }
    }

    public long PacketsSeen => Interlocked.Read(ref _packets);

    public long DroppedPackets
    {
        get { lock (_gate) { return _dropped; } }
    }

    /// <summary>
    /// 采样倍数（1 = 不采样）。超过阈值时由宿主调高；此时字节数会按倍数放大，
    /// 界面必须标注「估算」。
    /// </summary>
    public int SampleFactor
    {
        get => Volatile.Read(ref _sampleFactor);
        set => Volatile.Write(ref _sampleFactor, Math.Clamp(value, 1, 16));
    }

    public string? LastError
    {
        get { lock (_gate) { return _lastError; } }
    }

    public bool Start()
    {
        lock (_gate)
        {
            if (_running)
            {
                if (IsRunning)
                {
                    return true;
                }

                CloseCapturesLocked();
                CleanupLocked();
            }

            _lastError = null;
            _captures.Clear();
            _dedup.Clear();
            _dnsDedup.Clear();
            Volatile.Write(ref _activeThreads, 0);

            var wpcapPath = NpcapLocator.FindWpcapPath();

            if (wpcapPath is null)
            {
                _lastError = "未找到 Npcap（wpcap.dll）。";
                return false;
            }

            try
            {
                _library = NativeLibrary.Load(wpcapPath);
                var api = new NpcapApi(_library);
                var devices = api.FindDevices(out var findError);

                if (devices.Count == 0)
                {
                    _lastError = findError ?? "Npcap 没有返回可用网卡。";
                    CleanupLocked();
                    return false;
                }

                var target = ResolveTargetDevice(devices);

                if (target is not null
                    && !devices.Any(device => string.Equals(
                        device.Name, target, StringComparison.OrdinalIgnoreCase)))
                {
                    // 手动/自动目标当前不在线：退回全部活动网卡，至少不要整页空白。
                    Log?.Invoke($"流量统计目标网卡不在线，回退到全部活动网卡：{target}");
                    target = null;
                }

                var opened = 0;

                RefreshLocalAddressesLocked();
                _running = true;

                foreach (var device in devices)
                {
                    if (!ShouldCapture(device, target))
                    {
                        continue;
                    }

                    if (TryOpenLocked(api, device, out var capture))
                    {
                        StartCaptureThread(capture);
                        opened++;
                    }
                }

                if (opened == 0)
                {
                    _lastError = "Npcap 没有成功打开任何活动网卡。";
                    _running = false;
                    CleanupLocked();
                    return false;
                }

                Log?.Invoke(
                    $"精确流量采集已启动：{opened} 张网卡，Npcap {NpcapLocator.GetVersion(wpcapPath)}。");

                return true;
            }
            catch (Exception ex)
            {
                _lastError = ex.Message;
                CloseCapturesLocked();
                CleanupLocked();
                return false;
            }
        }
    }

    /// <summary>
    /// 6.4.6：按网卡维护抓包。由宿主每秒调用一次：
    ///   - 网卡失败后单独重开（指数退避），不影响其它网卡
    ///   - 新出现/重新插回的网卡自动加入
    ///   - 已消失的网卡标记 Removed 并关闭
    /// </summary>
    public void Maintain()
    {
        if (!_running)
        {
            return;
        }

        if (DateTime.UtcNow < _nextDeviceRefreshUtc)
        {
            return;
        }

        _nextDeviceRefreshUtc = DateTime.UtcNow.AddSeconds(5);

        List<PcapDevice> devices;
        NpcapApi api;

        lock (_gate)
        {
            if (!_running || _library == IntPtr.Zero)
            {
                return;
            }

            api = new NpcapApi(_library);

            try
            {
                devices = api.FindDevices(out _);
            }
            catch (Exception ex)
            {
                _lastError = ex.Message;
                Log?.Invoke($"Npcap 枚举网卡失败：{ex.Message}");
                return;
            }
        }

        var target = ResolveTargetDevice(devices);
        var targetPresent = target is null
                            || devices.Any(device => string.Equals(
                                device.Name, target, StringComparison.OrdinalIgnoreCase));

        if (target is not null && !targetPresent)
        {
            Log?.Invoke($"流量统计目标网卡不在线，保留现有网卡：{target}");
            target = null;
        }

        lock (_gate)
        {
            if (!_running)
            {
                return;
            }

            var deviceNames = new HashSet<string>(
                devices.Select(device => device.Name), StringComparer.OrdinalIgnoreCase);

            // 1) 移除已经不在设备列表里的网卡。
            foreach (var capture in _captures.ToList())
            {
                if (!deviceNames.Contains(capture.DeviceName)
                    || !ShouldCapture(
                        devices.First(device => string.Equals(
                            device.Name, capture.DeviceName, StringComparison.OrdinalIgnoreCase)),
                        target))
                {
                    MarkRemovedLocked(capture);
                }
            }

            // 2) 重新打开失败/被移除的网卡，并加入新网卡。
            foreach (var device in devices)
            {
                if (!ShouldCapture(device, target))
                {
                    continue;
                }

                var existing = _captures.FirstOrDefault(capture =>
                    string.Equals(capture.DeviceName, device.Name, StringComparison.OrdinalIgnoreCase));

                if (existing is { State: TrafficAdapterState.Running })
                {
                    continue;
                }

                if (existing is not null)
                {
                    if (DateTime.UtcNow < existing.NextRetryUtc)
                    {
                        continue;
                    }

                    CloseCaptureLocked(existing);
                }

                if (TryOpenLocked(api, device, out var opened))
                {
                    StartCaptureThread(opened);
                }
            }
        }
    }

    public void Stop()
    {
        List<CaptureHandle> captures;

        lock (_gate)
        {
            _running = false;
            captures = _captures.ToList();
        }

        foreach (var capture in captures)
        {
            if (capture.Thread is not null)
            {
                capture.Api.BreakLoop(capture.Handle);
            }
        }

        var stillRunning = new HashSet<IntPtr>();

        foreach (var capture in captures)
        {
            if (capture.Thread is not null
                && !capture.Thread.Join(TimeSpan.FromSeconds(5)))
            {
                stillRunning.Add(capture.Handle);
            }
        }

        lock (_gate)
        {
            foreach (var capture in captures)
            {
                if (stillRunning.Contains(capture.Handle))
                {
                    Log?.Invoke($"精确流量采集线程未退出，保留句柄不关闭：{capture.DeviceName}");
                    continue;
                }

                try
                {
                    capture.State = TrafficAdapterState.Stopped;
                    capture.Api.Close(capture.Handle);
                }
                catch (Exception)
                {
                    // 关闭失败不影响服务停止。
                }
            }

            _captures.Clear();

            if (stillRunning.Count == 0)
            {
                CleanupLocked();
            }

            Log?.Invoke("精确流量采集已停止。");
        }
    }

    public void Dispose() => Stop();

    /// <summary>宿主每 5 秒调用：按网卡计算区间丢包，而不是累计值。</summary>
    public void RefreshStatistics()
    {
        lock (_gate)
        {
            long dropped = 0;

            foreach (var capture in _captures)
            {
                if (capture.State is TrafficAdapterState.Removed or TrafficAdapterState.Stopped)
                {
                    continue;
                }

                if (!capture.Api.TryGetStats(capture.Handle, out var stats))
                {
                    continue;
                }

                var receivedDelta = Delta((long)stats.Received, capture.LastReceived);
                var droppedDelta = Delta((long)stats.Dropped, capture.LastDropped);
                var interfaceDelta = Delta((long)stats.InterfaceDropped, capture.LastInterfaceDropped);

                capture.LastReceived = stats.Received;
                capture.LastDropped = stats.Dropped;
                capture.LastInterfaceDropped = stats.InterfaceDropped;
                capture.DeltaReceived = receivedDelta;
                capture.DeltaDropped = droppedDelta;
                capture.DeltaInterfaceDropped = interfaceDelta;

                var totalDelta = receivedDelta + droppedDelta + interfaceDelta;
                capture.DropPercent = totalDelta > 0
                    ? (droppedDelta + interfaceDelta) * 100.0 / totalDelta
                    : 0;

                dropped += droppedDelta + interfaceDelta;
            }

            _dropped = dropped;
        }
    }

    /// <summary>「清空」时把丢包基线移到当前值；不重启抓包。</summary>
    public void ResetStatistics()
    {
        lock (_gate)
        {
            foreach (var capture in _captures)
            {
                if (capture.Api.TryGetStats(capture.Handle, out var stats))
                {
                    capture.LastReceived = stats.Received;
                    capture.LastDropped = stats.Dropped;
                    capture.LastInterfaceDropped = stats.InterfaceDropped;
                }

                capture.DeltaReceived = 0;
                capture.DeltaDropped = 0;
                capture.DeltaInterfaceDropped = 0;
                capture.DropPercent = 0;
            }

            _dropped = 0;
        }
    }

    public TrafficCaptureHealth GetHealth()
    {
        lock (_gate)
        {
            var adapters = _captures
                .Select(capture => new TrafficAdapterHealth(
                    capture.DeviceName,
                    capture.DisplayName,
                    capture.State,
                    capture.LastError,
                    capture.DeltaReceived,
                    capture.DeltaDropped,
                    capture.DeltaInterfaceDropped,
                    capture.DropPercent))
                .ToList();

            var running = adapters.Count(adapter => adapter.Running);
            var failed = adapters.Count(adapter =>
                adapter.State is TrafficAdapterState.Failed
                    or TrafficAdapterState.Removed);

            return new TrafficCaptureHealth(
                running > 0,
                adapters.Count > 0 && running == adapters.Count,
                adapters.Count,
                failed,
                adapters);
        }
    }

    private void CloseCapturesLocked()
    {
        foreach (var capture in _captures)
        {
            try
            {
                capture.Api.Close(capture.Handle);
            }
            catch (Exception)
            {
                // 关闭失败不影响后续重试。
            }
        }

        _captures.Clear();
        _running = false;
    }

    private void CleanupLocked()
    {
        if (_library != IntPtr.Zero)
        {
            try
            {
                NativeLibrary.Free(_library);
            }
            catch (Exception)
            {
                // 释放失败不影响服务。
            }

            _library = IntPtr.Zero;
        }

        _running = false;
    }

    private string? ResolveTargetDevice(IReadOnlyList<PcapDevice> devices)
    {
        if (!string.IsNullOrWhiteSpace(_manualDeviceName))
        {
            return _manualDeviceName;
        }

        if (!_defaultRouteOnly)
        {
            return null;
        }

        try
        {
            var resolution = NetworkCaptureDevices.Resolve(
                null,
                NetworkCaptureDevices.Enumerate());

            return resolution.DevicePath;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static bool ShouldCapture(PcapDevice device, string? target)
        => !device.IsLoopback
           && device.IsUp
           && (target is null
               || string.Equals(device.Name, target, StringComparison.OrdinalIgnoreCase));

    private bool TryOpenLocked(NpcapApi api, PcapDevice device, out CaptureHandle capture)
    {
        capture = null!;

        var handle = api.OpenLive(device.Name, out var openError);

        if (handle == IntPtr.Zero)
        {
            Log?.Invoke($"Npcap 打开网卡失败：{device.Name}（{openError}）");
            return false;
        }

        if (!api.SetFilter(handle, out var filterError))
        {
            Log?.Invoke($"Npcap 设置流量过滤器失败：{device.Name}（{filterError}）");
            api.Close(handle);
            return false;
        }

        var linkType = api.DataLink(handle);
        capture = new CaptureHandle(device.Name, device.Description, handle, linkType, api);
        _captures.Add(capture);
        return true;
    }

    private void StartCaptureThread(CaptureHandle capture)
    {
        capture.State = TrafficAdapterState.Running;
        capture.LastError = null;
        capture.NextRetryUtc = DateTime.MinValue;
        capture.FailedAttempts = 0;

        var thread = new Thread(() => CaptureLoop(capture))
        {
            IsBackground = true,
            Name = "WinAppGuard-Traffic",
        };

        capture.Thread = thread;
        thread.Start();
        Interlocked.Increment(ref _activeThreads);
    }

    private void CloseCaptureLocked(CaptureHandle capture)
    {
        try
        {
            capture.Api.Close(capture.Handle);
        }
        catch (Exception)
        {
            // 关闭失败不影响重试。
        }

        capture.State = TrafficAdapterState.Stopped;
        _captures.Remove(capture);
    }

    private void MarkRemovedLocked(CaptureHandle capture)
    {
        if (capture.State is TrafficAdapterState.Removed or TrafficAdapterState.Stopped)
        {
            return;
        }

        capture.State = TrafficAdapterState.Removed;
        capture.LastError = "网卡已移除";
        capture.NextRetryUtc = DateTime.UtcNow.AddSeconds(2);

        try
        {
            capture.Api.BreakLoop(capture.Handle);
        }
        catch (Exception)
        {
            // 线程会自行退出。
        }

        Log?.Invoke($"流量采集网卡已移除：{capture.DisplayName}");
    }

    private void MarkFailed(CaptureHandle capture, string? error)
    {
        lock (_gate)
        {
            capture.State = TrafficAdapterState.Failed;
            capture.LastError = string.IsNullOrWhiteSpace(error)
                ? "Npcap 采集失败。"
                : error;
            capture.FailedAttempts++;

            var seconds = Math.Min(30, Math.Pow(2, Math.Min(5, capture.FailedAttempts)));
            capture.NextRetryUtc = DateTime.UtcNow.AddSeconds(seconds);
        }

        Log?.Invoke($"Npcap 流量采集失败：{capture.DisplayName}（{capture.LastError}）");
    }

    private static long Delta(long current, long previous)
        => current >= previous ? current - previous : 0;

    private void CaptureLoop(CaptureHandle capture)
    {
        var buffer = new byte[SnapLength];
        var dedupWindow = TimeSpan.FromSeconds(2);

        try
        {
            while (Volatile.Read(ref _running))
            {
                MaybeRefreshLocalAddresses();

                var rc = capture.Api.NextPacket(capture.Handle, out var header, out var data);

                if (rc == 0)
                {
                    continue;
                }

                if (rc < 0)
                {
                    var error = capture.Api.GetError(capture.Handle);
                    MarkFailed(capture, error);
                    break;
                }

                try
                {
                    var packetHeader = Marshal.PtrToStructure<PcapPacketHeader>(header);

                    if (packetHeader.CaptureLength == 0)
                    {
                        continue;
                    }

                    var length = (int)Math.Min(packetHeader.CaptureLength, (uint)buffer.Length);
                    Marshal.Copy(data, buffer, 0, length);

                    var index = Interlocked.Increment(ref _packets);
                    var factor = SampleFactor;
                    var now = DateTime.UtcNow;

                    // 采样：只解析 1/N 的包，字节数按 N 放大。
                    if (factor > 1 && index % factor != 0)
                    {
                        // 6.5.4：DNS TTL 统计不能被采样跳过；只对跳过的包做轻量 UDP/53 预解析。
                        if (TryParseDnsResponse(
                                buffer,
                                length,
                                capture.LinkType,
                                now,
                                out var sampledDns,
                                out var sampledDnsHash)
                            && !IsDnsDuplicate(sampledDnsHash, now, dedupWindow))
                        {
                            DnsResponseObserved?.Invoke(sampledDns);
                        }

                        continue;
                    }

                    if (!TryParse(buffer, length, capture.LinkType, out var parsed, out var hash))
                    {
                        continue;
                    }

                    if (IsDuplicate(hash, now, dedupWindow))
                    {
                        continue;
                    }

                    if (parsed.Dns is { } dns
                        && !IsDnsDuplicate(hash, now, dedupWindow))
                    {
                        DnsResponseObserved?.Invoke(dns);
                    }

                    if (parsed.FragmentBytes > 0)
                    {
                        FragmentObserved?.Invoke(parsed.Direction, parsed.FragmentBytes * factor);
                    }
                    else
                    {
                        PacketObserved?.Invoke(
                            parsed.Packet with { Bytes = parsed.Packet.Bytes * factor });
                    }
                }
                catch (Exception ex)
                {
                    Log?.Invoke($"Npcap 流量解析失败：{ex.Message}");
                }
            }
        }
        finally
        {
            Interlocked.Decrement(ref _activeThreads);
        }
    }

    private bool IsDuplicate(ulong hash, DateTime now, TimeSpan window)
        => IsDuplicate(_dedup, ref _dedupLastCleanupTicks, hash, now, window);

    private bool IsDnsDuplicate(ulong hash, DateTime now, TimeSpan window)
        => IsDuplicate(_dnsDedup, ref _dnsDedupLastCleanupTicks, hash, now, window);

    private static bool IsDuplicate(
        ConcurrentDictionary<ulong, long> dedup,
        ref long lastCleanupTicks,
        ulong hash,
        DateTime now,
        TimeSpan window)
    {
        var ticks = now.Ticks;

        if (dedup.TryGetValue(hash, out var seen)
            && now - new DateTime(seen, DateTimeKind.Utc) < window)
        {
            return true;
        }

        dedup[hash] = ticks;

        if (dedup.Count > 8192
            && ticks - Volatile.Read(ref lastCleanupTicks) > TimeSpan.TicksPerSecond)
        {
            Volatile.Write(ref lastCleanupTicks, ticks);
            var cutoff = now - window;

            foreach (var pair in dedup)
            {
                if (new DateTime(pair.Value, DateTimeKind.Utc) < cutoff)
                {
                    dedup.TryRemove(pair.Key, out _);
                }
            }
        }

        return false;
    }

    private void MaybeRefreshLocalAddresses()
    {
        var nowTicks = DateTime.UtcNow.Ticks;

        if (nowTicks < Volatile.Read(ref _nextLocalRefreshTicks))
        {
            return;
        }

        lock (_gate)
        {
            if (nowTicks < _nextLocalRefreshTicks)
            {
                return;
            }

            RefreshLocalAddressesLocked();
            Volatile.Write(ref _nextLocalRefreshTicks, DateTime.UtcNow.AddSeconds(30).Ticks);
        }
    }

    private void RefreshLocalAddressesLocked()
    {
        var localV4 = new HashSet<uint>();
        var localV6 = new HashSet<(ulong High, ulong Low)>();

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up
                    || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                foreach (var address in nic.GetIPProperties().UnicastAddresses)
                {
                    var ip = address.Address;

                    if (ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        localV4.Add(BinaryPrimitives.ReadUInt32LittleEndian(ip.GetAddressBytes()));
                    }
                    else if (ip.AddressFamily == AddressFamily.InterNetworkV6 && !ip.IsIPv6LinkLocal)
                    {
                        var bytes = ip.GetAddressBytes();
                        localV6.Add((
                            BinaryPrimitives.ReadUInt64LittleEndian(bytes),
                            BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(8))));
                    }
                }
            }
        }
        catch (Exception)
        {
            // 枚举失败时退化为「按目的地址无法判断」，不影响采集继续。
        }

        // 解析线程只读快照；这里整体替换引用，不加锁读取也不会看到半清空集合。
        _localV4 = localV4;
        _localV6 = localV6;
    }

    private bool IsLocalV4(ReadOnlySpan<byte> address)
    {
        if (_localV4.Count == 0)
        {
            return true;
        }

        return _localV4.Contains(BinaryPrimitives.ReadUInt32LittleEndian(address));
    }

    private bool IsLocalV6(ReadOnlySpan<byte> address)
    {
        if (_localV6.Count == 0)
        {
            return true;
        }

        return _localV6.Contains((
            BinaryPrimitives.ReadUInt64LittleEndian(address),
            BinaryPrimitives.ReadUInt64LittleEndian(address[8..])));
    }

    private static bool IsLoopback(ReadOnlySpan<byte> address)
    {
        if (address.Length == 4)
        {
            return address[0] == 127;
        }

        return address.Length == 16
               && address[..15].IndexOfAnyExcept((byte)0) < 0
               && address[15] == 1;
    }

    private static bool IsBroadcastOrMulticast(ReadOnlySpan<byte> address)
    {
        if (address.Length == 4)
        {
            return address[0] is >= 224 and <= 239 || (address[0] == 255 && address[1] == 255 && address[2] == 255 && address[3] == 255);
        }

        return address.Length == 16 && address[0] == 0xFF;
    }

    private readonly record struct ParsedPacket(
        TrafficPacket Packet,
        int FragmentBytes,
        TrafficDirection Direction,
        DnsResponseObservation? Dns = null);

    private bool TryParse(
        byte[] packet,
        int length,
        int linkType,
        out ParsedPacket parsed,
        out ulong dedupHash)
    {
        parsed = default;
        dedupHash = 0;

        if (length < 20)
        {
            return false;
        }

        var span = packet.AsSpan(0, length);
        var offset = 0;
        var etherType = -1;

        if (linkType == NpcapApi.DltEthernet)
        {
            if (length < 14)
            {
                return false;
            }

            etherType = (span[12] << 8) | span[13];
            offset = 14;

            while (etherType is 0x8100 or 0x88a8 or 0x9100)
            {
                if (length < offset + 4)
                {
                    return false;
                }

                etherType = (span[offset + 2] << 8) | span[offset + 3];
                offset += 4;
            }
        }
        else if (linkType == NpcapApi.DltRaw)
        {
            etherType = (span[0] >> 4) == 6 ? 0x86DD : 0x0800;
        }
        else
        {
            return false;
        }

        if (etherType == 0x0800)
        {
            if (length < offset + 20 || (span[offset] >> 4) != 4)
            {
                return false;
            }

            var ihl = (span[offset] & 0x0F) * 4;

            if (ihl < 20 || length < offset + ihl)
            {
                return false;
            }

            var totalLength = BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 2)..]);

            if (totalLength < ihl)
            {
                return false;
            }

            var protocol = span[offset + 9];

            if (protocol is not (6 or 17))
            {
                return false;
            }

            var fragmentField = BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 6)..]);
            var fragmentOffset = fragmentField & 0x1FFF;
            var moreFragments = (fragmentField & 0x2000) != 0;
            var source = span.Slice(offset + 12, 4);
            var destination = span.Slice(offset + 16, 4);
            var payloadBytes = totalLength - ihl;

            if (IsLoopback(source) || IsLoopback(destination))
            {
                return false;
            }

            var inbound = !IsBroadcastOrMulticast(destination) && IsLocalV4(destination);

            if (fragmentOffset != 0 || (moreFragments && length < offset + ihl + 8))
            {
                // 非首片：没有端口，记「未归属」。
                parsed = new ParsedPacket(
                    default,
                    payloadBytes,
                    inbound ? TrafficDirection.Inbound : TrafficDirection.Outbound);
                return true;
            }

            if (length < offset + ihl + 8)
            {
                return false;
            }

            var headerOffset = offset + ihl;
            var sourcePort = BinaryPrimitives.ReadUInt16BigEndian(span[headerOffset..]);
            var destinationPort = BinaryPrimitives.ReadUInt16BigEndian(span[(headerOffset + 2)..]);
            var flowProtocol = protocol == 6 ? TrafficProtocol.Tcp : TrafficProtocol.Udp;

            DnsResponseObservation? dns = null;

            if (protocol == 17
                && (sourcePort == 53 || destinationPort == 53)
                && length >= headerOffset + 8)
            {
                DnsResponseParser.TryParse(
                    span[(headerOffset + 8)..], DateTime.UtcNow, out dns);
            }

            var local = inbound
                ? TrafficEndpoint.FromIPv4(destination, destinationPort, flowProtocol)
                : TrafficEndpoint.FromIPv4(source, sourcePort, flowProtocol);

            dedupHash = BuildHash(
                protocol,
                BinaryPrimitives.ReadUInt32LittleEndian(source),
                BinaryPrimitives.ReadUInt32LittleEndian(destination),
                sourcePort,
                destinationPort,
                totalLength,
                BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 4)..]),
                protocol == 6
                    ? BinaryPrimitives.ReadUInt32BigEndian(span[(headerOffset + 4)..])
                    : BinaryPrimitives.ReadUInt16BigEndian(span[(headerOffset + 6)..]));

            parsed = new ParsedPacket(
                new TrafficPacket(
                    local,
                    inbound ? TrafficDirection.Inbound : TrafficDirection.Outbound,
                    flowProtocol,
                    payloadBytes),
                0,
                inbound ? TrafficDirection.Inbound : TrafficDirection.Outbound,
                dns);

            return true;
        }

        if (etherType == 0x86DD)
        {
            if (length < offset + 40 || (span[offset] >> 4) != 6)
            {
                return false;
            }

            var payloadLength = BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 4)..]);
            var nextHeader = span[offset + 6];
            var source = span.Slice(offset + 8, 16);
            var destination = span.Slice(offset + 24, 16);
            var cursor = offset + 40;

            if (IsLoopback(source) || IsLoopback(destination))
            {
                return false;
            }

            var guard = 0;

            while (nextHeader != 6 && nextHeader != 17 && guard++ < 8)
            {
                if (length < cursor + 2)
                {
                    return false;
                }

                if (nextHeader is 0 or 43 or 60)
                {
                    var headerLength = (span[cursor + 1] + 1) * 8;

                    if (length < cursor + headerLength)
                    {
                        return false;
                    }

                    nextHeader = span[cursor];
                    cursor += headerLength;
                    continue;
                }

                if (nextHeader == 44)
                {
                    if (length < cursor + 8)
                    {
                        return false;
                    }

                    var fragmentField = BinaryPrimitives.ReadUInt16BigEndian(span[(cursor + 2)..]);
                    nextHeader = span[cursor];
                    cursor += 8;

                    if ((fragmentField & 0xFFF8) != 0)
                    {
                        var inboundFragment = !IsBroadcastOrMulticast(destination) && IsLocalV6(destination);

                        parsed = new ParsedPacket(
                            default,
                            payloadLength,
                            inboundFragment
                                ? TrafficDirection.Inbound
                                : TrafficDirection.Outbound);

                        return true;
                    }

                    continue;
                }

                return false;
            }

            if (nextHeader is not (6 or 17) || length < cursor + 8)
            {
                return false;
            }

            var inbound = !IsBroadcastOrMulticast(destination) && IsLocalV6(destination);
            var sourcePort = BinaryPrimitives.ReadUInt16BigEndian(span[cursor..]);
            var destinationPort = BinaryPrimitives.ReadUInt16BigEndian(span[(cursor + 2)..]);
            var flowProtocol = nextHeader == 6 ? TrafficProtocol.Tcp : TrafficProtocol.Udp;

            DnsResponseObservation? dns = null;

            if (nextHeader == 17
                && (sourcePort == 53 || destinationPort == 53))
            {
                DnsResponseParser.TryParse(
                    span[(cursor + 8)..], DateTime.UtcNow, out dns);
            }

            var local = inbound
                ? TrafficEndpoint.FromIPv6(destination, destinationPort, flowProtocol)
                : TrafficEndpoint.FromIPv6(source, sourcePort, flowProtocol);

            var hash = BuildHash(
                nextHeader,
                BinaryPrimitives.ReadUInt64LittleEndian(source),
                BinaryPrimitives.ReadUInt64LittleEndian(destination),
                sourcePort,
                destinationPort,
                payloadLength,
                BinaryPrimitives.ReadUInt64LittleEndian(source[8..]),
                nextHeader == 6
                    ? BinaryPrimitives.ReadUInt32BigEndian(span[(cursor + 4)..])
                    : BinaryPrimitives.ReadUInt16BigEndian(span[(cursor + 6)..]));

            dedupHash = hash;

            parsed = new ParsedPacket(
                new TrafficPacket(
                    local,
                    inbound ? TrafficDirection.Inbound : TrafficDirection.Outbound,
                    flowProtocol,
                    payloadLength),
                0,
                inbound ? TrafficDirection.Inbound : TrafficDirection.Outbound,
                dns);

            return true;
        }

        return false;
    }

    /// <summary>
    /// 6.5.4：轻量 DNS 响应预解析。只走 Ethernet / VLAN / IP / UDP，
    /// 用于采样跳过的包，保证 UDP 53 响应完整进入 TTL 统计；
    /// 不计算本机端点，也不更新流量字节。
    /// </summary>
    internal static bool TryParseDnsResponse(
        byte[] packet,
        int length,
        int linkType,
        DateTime now,
        out DnsResponseObservation observation,
        out ulong dedupHash)
    {
        observation = null!;
        dedupHash = 0;

        if (length < 20)
        {
            return false;
        }

        var span = packet.AsSpan(0, length);
        var offset = 0;
        var etherType = -1;

        if (linkType == NpcapApi.DltEthernet)
        {
            if (length < 14)
            {
                return false;
            }

            etherType = (span[12] << 8) | span[13];
            offset = 14;

            while (etherType is 0x8100 or 0x88a8 or 0x9100)
            {
                if (length < offset + 4)
                {
                    return false;
                }

                etherType = (span[offset + 2] << 8) | span[offset + 3];
                offset += 4;
            }
        }
        else if (linkType == NpcapApi.DltRaw)
        {
            etherType = (span[0] >> 4) == 6 ? 0x86DD : 0x0800;
        }
        else
        {
            return false;
        }

        if (etherType == 0x0800)
        {
            if (length < offset + 20 || (span[offset] >> 4) != 4)
            {
                return false;
            }

            var ihl = (span[offset] & 0x0F) * 4;

            if (ihl < 20 || length < offset + ihl)
            {
                return false;
            }

            var totalLength = BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 2)..]);

            if (totalLength < ihl || span[offset + 9] != 17)
            {
                return false;
            }

            var fragmentField = BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 6)..]);

            if ((fragmentField & 0x1FFF) != 0)
            {
                return false;
            }

            var source = span.Slice(offset + 12, 4);
            var destination = span.Slice(offset + 16, 4);

            if (IsLoopback(source) || IsLoopback(destination))
            {
                return false;
            }

            if (length < offset + ihl + 8)
            {
                return false;
            }

            var headerOffset = offset + ihl;
            var sourcePort = BinaryPrimitives.ReadUInt16BigEndian(span[headerOffset..]);
            var destinationPort = BinaryPrimitives.ReadUInt16BigEndian(span[(headerOffset + 2)..]);

            if (sourcePort != 53 && destinationPort != 53)
            {
                return false;
            }

            if (!DnsResponseParser.TryParse(
                    span[(headerOffset + 8)..], now, out observation))
            {
                return false;
            }

            dedupHash = BuildHash(
                17,
                BinaryPrimitives.ReadUInt32LittleEndian(source),
                BinaryPrimitives.ReadUInt32LittleEndian(destination),
                sourcePort,
                destinationPort,
                totalLength,
                BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 4)..]),
                BinaryPrimitives.ReadUInt16BigEndian(span[(headerOffset + 6)..]));

            return true;
        }

        if (etherType == 0x86DD)
        {
            if (length < offset + 40 || (span[offset] >> 4) != 6)
            {
                return false;
            }

            var payloadLength = BinaryPrimitives.ReadUInt16BigEndian(span[(offset + 4)..]);
            var nextHeader = span[offset + 6];
            var source = span.Slice(offset + 8, 16);
            var destination = span.Slice(offset + 24, 16);
            var cursor = offset + 40;

            if (IsLoopback(source) || IsLoopback(destination))
            {
                return false;
            }

            var guard = 0;

            while (nextHeader != 6 && nextHeader != 17 && guard++ < 8)
            {
                if (length < cursor + 2)
                {
                    return false;
                }

                if (nextHeader is 0 or 43 or 60)
                {
                    var headerLength = (span[cursor + 1] + 1) * 8;

                    if (length < cursor + headerLength)
                    {
                        return false;
                    }

                    nextHeader = span[cursor];
                    cursor += headerLength;
                    continue;
                }

                if (nextHeader == 44)
                {
                    if (length < cursor + 8)
                    {
                        return false;
                    }

                    var fragmentField = BinaryPrimitives.ReadUInt16BigEndian(span[(cursor + 2)..]);
                    nextHeader = span[cursor];
                    cursor += 8;

                    if ((fragmentField & 0xFFF8) != 0)
                    {
                        return false;
                    }

                    continue;
                }

                return false;
            }

            if (nextHeader != 17 || length < cursor + 8)
            {
                return false;
            }

            var sourcePort = BinaryPrimitives.ReadUInt16BigEndian(span[cursor..]);
            var destinationPort = BinaryPrimitives.ReadUInt16BigEndian(span[(cursor + 2)..]);

            if (sourcePort != 53 && destinationPort != 53)
            {
                return false;
            }

            if (!DnsResponseParser.TryParse(
                    span[(cursor + 8)..], now, out observation))
            {
                return false;
            }

            dedupHash = BuildHash(
                17,
                BinaryPrimitives.ReadUInt64LittleEndian(source),
                BinaryPrimitives.ReadUInt64LittleEndian(destination),
                sourcePort,
                destinationPort,
                payloadLength,
                BinaryPrimitives.ReadUInt64LittleEndian(source[8..]),
                BinaryPrimitives.ReadUInt16BigEndian(span[(cursor + 6)..]));

            return true;
        }

        return false;
    }

    private static ulong BuildHash(
        int protocol,
        ulong sourceA,
        ulong destinationA,
        ushort sourcePort,
        ushort destinationPort,
        int length,
        ulong extra,
        uint discriminator)
    {
        var hash = 1469598103934665603UL;

        void Mix(ulong value)
        {
            hash ^= value;
            hash *= 1099511628211UL;
        }

        Mix((ulong)protocol);
        Mix(sourceA);
        Mix(destinationA);
        Mix(sourcePort);
        Mix(destinationPort);
        Mix((ulong)length);
        Mix(extra);
        Mix(discriminator);

        return hash;
    }

    private sealed class CaptureHandle
    {
        public CaptureHandle(
            string deviceName,
            string description,
            IntPtr handle,
            int linkType,
            NpcapApi api)
        {
            DeviceName = deviceName;
            DisplayName = string.IsNullOrWhiteSpace(description) ? deviceName : description;
            Handle = handle;
            LinkType = linkType;
            Api = api;
        }

        public string DeviceName { get; }

        public string DisplayName { get; }

        public IntPtr Handle { get; }

        public int LinkType { get; }

        public NpcapApi Api { get; }

        public Thread? Thread { get; set; }

        public TrafficAdapterState State { get; set; } = TrafficAdapterState.Opening;

        public string? LastError { get; set; }

        public DateTime NextRetryUtc { get; set; }

        public int FailedAttempts { get; set; }

        public long LastReceived { get; set; }

        public long LastDropped { get; set; }

        public long LastInterfaceDropped { get; set; }

        public long DeltaReceived { get; set; }

        public long DeltaDropped { get; set; }

        public long DeltaInterfaceDropped { get; set; }

        public double DropPercent { get; set; }
    }

    private readonly record struct PcapDevice(
        string Name,
        string Description,
        bool IsLoopback,
        bool IsUp);

    [StructLayout(LayoutKind.Sequential)]
    private struct PcapIf
    {
        public IntPtr Next;
        public IntPtr Name;
        public IntPtr Description;
        public IntPtr Addresses;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BpfProgram
    {
        public uint Length;
        public IntPtr Instructions;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PcapPacketHeader
    {
        public int TimestampSeconds;
        public int TimestampMicroseconds;
        public uint CaptureLength;
        public uint OriginalLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PcapStat
    {
        public uint Received;
        public uint Dropped;
        public uint InterfaceDropped;
    }

    /// <summary>wpcap.dll 导出函数（libpcap ABI，cdecl）。</summary>
    private sealed class NpcapApi
    {
        internal const int DltEthernet = 1;
        internal const int DltRaw = 12;

        private const uint PcapIfLoopback = 0x00000001;
        private const uint PcapIfUp = 0x00000002;
        private const uint PcapIfRunning = 0x00000004;

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int FindAllDevsDelegate(out IntPtr devices, byte[] errbuf);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void FreeAllDevsDelegate(IntPtr devices);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr OpenLiveDelegate(
            [MarshalAs(UnmanagedType.LPStr)] string device,
            int snapLength,
            int promiscuous,
            int timeoutMs,
            byte[] errbuf);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr CreateDelegate(
            [MarshalAs(UnmanagedType.LPStr)] string device,
            byte[] errbuf);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int SetIntDelegate(IntPtr handle, int value);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int ActivateDelegate(IntPtr handle);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int CompileDelegate(
            IntPtr handle,
            out BpfProgram program,
            [MarshalAs(UnmanagedType.LPStr)] string filter,
            int optimize,
            uint netmask);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int SetFilterDelegate(IntPtr handle, ref BpfProgram program);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void FreeCodeDelegate(ref BpfProgram program);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int NextExDelegate(IntPtr handle, out IntPtr header, out IntPtr data);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void BreakLoopDelegate(IntPtr handle);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void CloseDelegate(IntPtr handle);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr GetErrorDelegate(IntPtr handle);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int DataLinkDelegate(IntPtr handle);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int StatsDelegate(IntPtr handle, ref PcapStat stats);

        private readonly FindAllDevsDelegate _findAllDevs;
        private readonly FreeAllDevsDelegate _freeAllDevs;
        private readonly OpenLiveDelegate _openLive;
        private readonly CreateDelegate? _create;
        private readonly SetIntDelegate? _setSnapLength;
        private readonly SetIntDelegate? _setPromiscuous;
        private readonly SetIntDelegate? _setTimeout;
        private readonly SetIntDelegate? _setBufferSize;
        private readonly ActivateDelegate? _activate;
        private readonly CompileDelegate _compile;
        private readonly SetFilterDelegate _setFilter;
        private readonly FreeCodeDelegate _freeCode;
        private readonly NextExDelegate _nextEx;
        private readonly BreakLoopDelegate? _breakLoop;
        private readonly CloseDelegate _close;
        private readonly GetErrorDelegate _getError;
        private readonly DataLinkDelegate _dataLink;
        private readonly StatsDelegate _stats;

        internal NpcapApi(IntPtr library)
        {
            _findAllDevs = Load<FindAllDevsDelegate>(library, "pcap_findalldevs");
            _freeAllDevs = Load<FreeAllDevsDelegate>(library, "pcap_freealldevs");
            _openLive = Load<OpenLiveDelegate>(library, "pcap_open_live");
            _create = TryLoad<CreateDelegate>(library, "pcap_create");
            _setSnapLength = TryLoad<SetIntDelegate>(library, "pcap_set_snaplen");
            _setPromiscuous = TryLoad<SetIntDelegate>(library, "pcap_set_promisc");
            _setTimeout = TryLoad<SetIntDelegate>(library, "pcap_set_timeout");
            _setBufferSize = TryLoad<SetIntDelegate>(library, "pcap_set_buffer_size");
            _activate = TryLoad<ActivateDelegate>(library, "pcap_activate");
            _compile = Load<CompileDelegate>(library, "pcap_compile");
            _setFilter = Load<SetFilterDelegate>(library, "pcap_setfilter");
            _freeCode = Load<FreeCodeDelegate>(library, "pcap_freecode");
            _nextEx = Load<NextExDelegate>(library, "pcap_next_ex");
            _close = Load<CloseDelegate>(library, "pcap_close");
            _getError = Load<GetErrorDelegate>(library, "pcap_geterr");
            _dataLink = Load<DataLinkDelegate>(library, "pcap_datalink");

            try
            {
                _breakLoop = Load<BreakLoopDelegate>(library, "pcap_breakloop");
            }
            catch (Exception)
            {
                _breakLoop = null;
            }
            _stats = Load<StatsDelegate>(library, "pcap_stats");
        }

        internal List<PcapDevice> FindDevices(out string? error)
        {
            error = null;
            var errbuf = new byte[512];
            var devices = new List<PcapDevice>();

            if (_findAllDevs(out var head, errbuf) != 0 || head == IntPtr.Zero)
            {
                error = ReadErr(errbuf);
                return devices;
            }

            try
            {
                var current = head;

                while (current != IntPtr.Zero)
                {
                    var item = Marshal.PtrToStructure<PcapIf>(current);
                    var name = Marshal.PtrToStringAnsi(item.Name);
                    var description = item.Description == IntPtr.Zero
                        ? name
                        : Marshal.PtrToStringAnsi(item.Description) ?? name;

                    if (!string.IsNullOrEmpty(name))
                    {
                        devices.Add(new PcapDevice(
                            name,
                            description ?? name,
                            (item.Flags & PcapIfLoopback) != 0,
                            (item.Flags & (PcapIfUp | PcapIfRunning)) != 0 || item.Flags == 0));
                    }

                    current = item.Next;
                }
            }
            finally
            {
                _freeAllDevs(head);
            }

            return devices;
        }

        internal IntPtr OpenLive(string device, out string? error)
        {
            var errbuf = new byte[512];

            // 6.4.6：优先用 pcap_create + 显式缓冲区，减少高带宽下载时的抓包丢包。
            // 老版本 Npcap / 某些驱动不支持时回退到 pcap_open_live。
            if (_create is not null
                && _setSnapLength is not null
                && _setPromiscuous is not null
                && _setTimeout is not null
                && _setBufferSize is not null
                && _activate is not null)
            {
                var handle = _create(device, errbuf);

                if (handle != IntPtr.Zero)
                {
                    _setSnapLength(handle, SnapLength);
                    _setPromiscuous(handle, 0);
                    _setTimeout(handle, ReadTimeoutMs);
                    _setBufferSize(handle, CaptureBufferBytes);

                    var rc = _activate(handle);

                    if (rc >= 0)
                    {
                        error = null;
                        return handle;
                    }

                    _close(handle);
                }
            }

            var fallback = _openLive(device, SnapLength, 0, ReadTimeoutMs, errbuf);
            error = fallback == IntPtr.Zero ? ReadErr(errbuf) : null;
            return fallback;
        }

        internal bool SetFilter(IntPtr handle, out string? error)
        {
            error = null;

            if (_compile(handle, out var program, BpfFilter, 1, 0xffffffff) != 0)
            {
                error = GetError(handle);
                return false;
            }

            try
            {
                if (_setFilter(handle, ref program) != 0)
                {
                    error = GetError(handle);
                    return false;
                }
            }
            finally
            {
                _freeCode(ref program);
            }

            return true;
        }

        internal int NextPacket(IntPtr handle, out IntPtr header, out IntPtr data)
            => _nextEx(handle, out header, out data);

        internal int DataLink(IntPtr handle) => _dataLink(handle);

        internal bool TryGetStats(IntPtr handle, out PcapStat stats)
        {
            stats = default;
            return _stats(handle, ref stats) == 0;
        }

        internal string GetError(IntPtr handle)
        {
            var pointer = _getError(handle);
            return pointer == IntPtr.Zero ? string.Empty : Marshal.PtrToStringAnsi(pointer) ?? string.Empty;
        }

        internal void Close(IntPtr handle)
        {
            if (handle != IntPtr.Zero)
            {
                _close(handle);
            }
        }

        internal void BreakLoop(IntPtr handle)
        {
            if (handle == IntPtr.Zero || _breakLoop is null)
            {
                return;
            }

            try
            {
                _breakLoop(handle);
            }
            catch (Exception)
            {
                // 打断失败时由 Stop 的 Join 超时兜底。
            }
        }

        private static T Load<T>(IntPtr library, string name) where T : Delegate
            => Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library, name));

        private static T? TryLoad<T>(IntPtr library, string name) where T : Delegate
        {
            try
            {
                return Marshal.GetDelegateForFunctionPointer<T>(
                    NativeLibrary.GetExport(library, name));
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static string ReadErr(byte[] buf)
        {
            var end = Array.IndexOf(buf, (byte)0);
            var length = end < 0 ? buf.Length : end;
            return System.Text.Encoding.ASCII.GetString(buf, 0, length);
        }
    }
}
