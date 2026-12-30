namespace WinAppGuard.Core.Diagnostics.Incidents;

internal readonly record struct IncidentPersistenceStats(
    long Enqueued,
    long Coalesced,
    long Written,
    long Failed,
    long Dropped,
    int Pending);

/// <summary>
/// 6.7.2：事件链异步持久化队列。
///
/// 设计要点：
///   - 引擎线程只做复制 + 入队，绝不直接写 SQLite；
///   - 同一链的多次更新按 ID 合并，队列满时覆盖旧快照而不是阻塞或丢弃；
///   - 写入在独立后台线程完成；
///   - 用户裁决等需要立即可读的写入走 WriteNow，通过修订号与后台写入串行，
///     不会出现旧快照覆盖新裁决。
/// </summary>
internal sealed class IncidentPersistenceQueue : IDisposable
{
    private readonly object _gate = new();
    private readonly object _writeGate = new();
    private readonly Dictionary<long, PendingEntry> _dirty = new();
    private readonly Dictionary<long, long> _revisions = new();
    private readonly SemaphoreSlim _signal = new(0, 1);
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _writer;
    private readonly Action<Incident> _write;
    private readonly Action<Exception>? _onError;

    private long _sequence;
    private long _enqueued;
    private long _coalesced;
    private long _written;
    private long _failed;
    private long _dropped;
    private bool _disposed;

    internal IncidentPersistenceQueue(Action<Incident> write, Action<Exception>? onError = null)
    {
        _write = write ?? throw new ArgumentNullException(nameof(write));
        _onError = onError;
        _writer = Task.Run(WriterLoopAsync);
    }

    internal IncidentPersistenceStats Stats
    {
        get
        {
            lock (_gate)
            {
                return new IncidentPersistenceStats(
                    Interlocked.Read(ref _enqueued),
                    Interlocked.Read(ref _coalesced),
                    Interlocked.Read(ref _written),
                    Interlocked.Read(ref _failed),
                    Interlocked.Read(ref _dropped),
                    _dirty.Count);
            }
        }
    }

    internal void Enqueue(Incident incident)
    {
        var clone = incident.Clone();
        long revision;

        lock (_gate)
        {
            revision = ++_sequence;
            _revisions[clone.Id] = revision;

            if (_dirty.ContainsKey(clone.Id))
            {
                Interlocked.Increment(ref _coalesced);
            }

            _dirty[clone.Id] = new PendingEntry(clone, revision);
            Interlocked.Increment(ref _enqueued);
        }

        Signal();
    }

    /// <summary>
    /// 立即在调用线程写入一份快照，并让同 ID 的旧后台快照失效。
    /// 只应由非引擎线程（例如协议线程的裁决持久化）调用。
    /// </summary>
    internal bool WriteNow(Incident incident)
    {
        var clone = incident.Clone();
        long revision;

        lock (_gate)
        {
            revision = ++_sequence;
            _revisions[clone.Id] = revision;
            _dirty.Remove(clone.Id);
            Interlocked.Increment(ref _enqueued);
        }

        return TryWrite(new PendingEntry(clone, revision), force: true);
    }

    internal void Stop(TimeSpan timeout)
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();

        try
        {
            _writer.Wait(timeout);
        }
        catch (Exception)
        {
            // 停止阶段超时由下面的最终 flush 兜底。
        }

        // 最终同步排空，最多重试 3 轮，避免服务停止时丢失最后一次状态。
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (!DrainBatch())
            {
                continue;
            }

            lock (_gate)
            {
                if (_dirty.Count == 0)
                {
                    break;
                }
            }
        }

        _cts.Dispose();
        _signal.Dispose();
    }

    public void Dispose()
    {
        Stop(TimeSpan.FromSeconds(3));
    }

    private async Task WriterLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                await _signal.WaitAsync(_cts.Token).ConfigureAwait(false);

                if (!DrainBatch())
                {
                    // 写失败时把快照放回 _dirty，等待下一次唤醒重试。
                    await Task.Delay(250, _cts.Token).ConfigureAwait(false);
                    Signal();
                }
            }
        }
        catch (OperationCanceledException)
        {
            // 停止。
        }
        catch (Exception ex)
        {
            _onError?.Invoke(ex);
        }
    }

    private bool DrainBatch()
    {
        while (true)
        {
            List<PendingEntry> batch;

            lock (_gate)
            {
                if (_dirty.Count == 0)
                {
                    return true;
                }

                batch = _dirty.Values.ToList();
                _dirty.Clear();
            }

            foreach (var entry in batch)
            {
                if (!TryWrite(entry, force: false))
                {
                    return false;
                }
            }
        }
    }

    private bool TryWrite(PendingEntry entry, bool force)
    {
        lock (_writeGate)
        {
            if (!force)
            {
                lock (_gate)
                {
                    if (_revisions.TryGetValue(entry.Incident.Id, out var latest)
                        && latest != entry.Revision)
                    {
                        // 已有更新的快照排队，旧快照直接跳过。
                        return true;
                    }
                }
            }

            try
            {
                _write(entry.Incident);
                Interlocked.Increment(ref _written);
                return true;
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _failed);
                _onError?.Invoke(ex);

                if (force)
                {
                    // 即时写入失败：把同一快照放回队列，后台 writer 稍后重试。
                    lock (_gate)
                    {
                        if (_revisions.TryGetValue(entry.Incident.Id, out var latest)
                            && latest == entry.Revision
                            && !_dirty.ContainsKey(entry.Incident.Id))
                        {
                            _dirty[entry.Incident.Id] = entry;
                        }
                    }

                    Signal();
                    return false;
                }

                lock (_gate)
                {
                    if (_revisions.TryGetValue(entry.Incident.Id, out var latest)
                        && latest == entry.Revision
                        && !_dirty.ContainsKey(entry.Incident.Id))
                    {
                        _dirty[entry.Incident.Id] = entry;
                    }
                    else
                    {
                        Interlocked.Increment(ref _dropped);
                    }
                }

                return false;
            }
            finally
            {
                lock (_gate)
                {
                    if (_revisions.TryGetValue(entry.Incident.Id, out var latest)
                        && latest == entry.Revision)
                    {
                        _revisions.Remove(entry.Incident.Id);
                    }
                }
            }
        }
    }

    private void Signal()
    {
        try
        {
            if (_signal.CurrentCount == 0)
            {
                _signal.Release();
            }
        }
        catch (SemaphoreFullException)
        {
            // 已有唤醒信号。
        }
        catch (ObjectDisposedException)
        {
            // 服务正在停止。
        }
    }

    private readonly record struct PendingEntry(Incident Incident, long Revision);
}
