namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.4：滑块窗口限流器（默认 10 次/60 秒）。
///
/// 这是“每次 HTTP 请求”的限流，不是“每个 exe”的限流：
/// YARAify 和 MalwareBazaar 各算一次；缓存命中不消耗令牌。
/// </summary>
public sealed class RequestRateLimiter
{
    private readonly object _gate = new();
    private readonly Queue<DateTime> _requests = new();
    private readonly int _maxRequests;
    private readonly TimeSpan _window;
    private readonly Func<DateTime> _now;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;

    public RequestRateLimiter(
        int maxRequests = 10,
        TimeSpan? window = null,
        Func<DateTime>? now = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        if (maxRequests <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxRequests));
        }

        _maxRequests = maxRequests;
        _window = window ?? TimeSpan.FromMinutes(1);
        _now = now ?? (() => DateTime.UtcNow);
        _delay = delay ?? ((duration, token) => Task.Delay(duration, token));
    }

    public int MaxRequests => _maxRequests;

    public TimeSpan Window => _window;

    public int CurrentCount
    {
        get
        {
            lock (_gate)
            {
                PruneLocked(_now());
                return _requests.Count;
            }
        }
    }

    public async Task WaitAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            TimeSpan wait;

            lock (_gate)
            {
                var now = _now();
                PruneLocked(now);

                if (_requests.Count < _maxRequests)
                {
                    _requests.Enqueue(now);
                    return;
                }

                wait = _requests.Peek() + _window - now;

                if (wait < TimeSpan.Zero)
                {
                    wait = TimeSpan.Zero;
                }
            }

            if (wait <= TimeSpan.Zero)
            {
                continue;
            }

            await _delay(wait, cancellationToken).ConfigureAwait(false);
        }
    }

    private void PruneLocked(DateTime now)
    {
        while (_requests.Count > 0 && now - _requests.Peek() >= _window)
        {
            _requests.Dequeue();
        }
    }
}
