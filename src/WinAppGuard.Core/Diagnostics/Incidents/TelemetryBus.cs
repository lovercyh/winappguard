using System.Runtime.CompilerServices;
using System.Threading.Channels;

namespace WinAppGuard.Core.Diagnostics.Incidents;

internal sealed record TelemetryBusStats(
    long Published,
    long Dropped,
    int Capacity,
    int QueueDepth);

/// <summary>
/// 6.6.0：Host → IncidentEngine 的有界事件总线。
/// 进程/告警/阻断/裁决走高优先级通道，Flow/DNS 走批量通道；
/// 批量流量再大也不能把进程启动事件挤掉。
/// </summary>
internal sealed class TelemetryBus
{
    private readonly Channel<TelemetryEvent> _priority;
    private readonly Channel<TelemetryEvent> _bulk;
    private readonly int _capacity;
    private long _published;
    private long _dropped;
    private long _sequence;

    internal TelemetryBus(int priorityCapacity = 2048, int bulkCapacity = 8192)
    {
        _capacity = Math.Clamp(priorityCapacity, 64, 65536)
                    + Math.Clamp(bulkCapacity, 64, 65536);

        _priority = CreateChannel(Math.Clamp(priorityCapacity, 64, 65536));
        _bulk = CreateChannel(Math.Clamp(bulkCapacity, 64, 65536));
    }

    internal long NextSequence() => Interlocked.Increment(ref _sequence);

    internal bool TryPublish(TelemetryEvent item)
    {
        var channel = IsPriority(item) ? _priority : _bulk;

        if (channel.Writer.TryWrite(item))
        {
            Interlocked.Increment(ref _published);
            return true;
        }

        Interlocked.Increment(ref _dropped);
        return false;
    }

    internal async IAsyncEnumerable<TelemetryEvent> ReadAllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            var received = false;

            while (_priority.Reader.TryRead(out var priorityItem))
            {
                received = true;
                yield return priorityItem;
            }

            while (_bulk.Reader.TryRead(out var bulkItem))
            {
                received = true;
                yield return bulkItem;
            }

            if (received)
            {
                continue;
            }

            var priorityWait = _priority.Reader.WaitToReadAsync(cancellationToken).AsTask();
            var bulkWait = _bulk.Reader.WaitToReadAsync(cancellationToken).AsTask();
            var completed = await Task.WhenAny(priorityWait, bulkWait).ConfigureAwait(false);

            if (completed == priorityWait)
            {
                if (!await priorityWait.ConfigureAwait(false))
                {
                    yield break;
                }
            }
            else if (!await bulkWait.ConfigureAwait(false))
            {
                yield break;
            }
        }
    }

    internal void Complete()
    {
        _priority.Writer.TryComplete();
        _bulk.Writer.TryComplete();
    }

    internal TelemetryBusStats Snapshot()
    {
        var depth = 0;

        if (_priority.Reader.CanCount)
        {
            depth += _priority.Reader.Count;
        }

        if (_bulk.Reader.CanCount)
        {
            depth += _bulk.Reader.Count;
        }

        return new TelemetryBusStats(
            Interlocked.Read(ref _published),
            Interlocked.Read(ref _dropped),
            _capacity,
            depth);
    }

    private static bool IsPriority(TelemetryEvent item)
        => item is ProcessStartEvent
            or ProcessStopEvent
            or AlertEvent
            or BlockEvent
            or VerdictEvent;

    private static Channel<TelemetryEvent> CreateChannel(int capacity)
        => Channel.CreateBounded<TelemetryEvent>(
            new BoundedChannelOptions(capacity)
            {
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleReader = true,
                SingleWriter = false,
                AllowSynchronousContinuations = false,
            });
}
