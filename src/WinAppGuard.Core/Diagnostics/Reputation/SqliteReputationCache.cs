using Microsoft.Data.Sqlite;
using WinAppGuard.Core;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.4：SQLite 文件信誉缓存。
///
/// 单文件、按 (sha256, provider) 建主键；原生 e_sqlite3 随应用打包，
/// 用户不需要安装 SQLite 或任何数据库服务。
/// </summary>
public sealed class SqliteReputationCache : IReputationCache
{
    private const int MaxEntries = 100_000;

    private readonly object _gate = new();
    private readonly string _path;
    private bool _available;
    private int _writes;
    private int _count;
    private int _errorLogged;

    public SqliteReputationCache(string? path = null)
    {
        _path = path ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinAppGuard",
            "reputation-cache.db");

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            Initialize();
            _available = true;
        }
        catch (Exception ex)
        {
            _available = false;
            LogErrorOnce("初始化文件信誉缓存失败，缓存将被跳过。", ex);
        }
    }

    public string DatabasePath => _path;

    public bool IsAvailable
    {
        get { lock (_gate) { return _available; } }
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                if (!_available)
                {
                    return 0;
                }

                return _count;
            }
        }
    }

    public bool TryGet(string sha256, string provider, DateTime nowUtc, out string payload)
    {
        payload = string.Empty;

        if (string.IsNullOrWhiteSpace(sha256) || string.IsNullOrWhiteSpace(provider))
        {
            return false;
        }

        lock (_gate)
        {
            if (!_available)
            {
                return false;
            }

            try
            {
                using var connection = Open();
                using var command = connection.CreateCommand();
                command.CommandText =
                    "SELECT payload, expires_utc FROM file_reputation " +
                    "WHERE sha256 = @sha256 AND provider = @provider;";
                command.Parameters.AddWithValue("@sha256", sha256.Trim().ToLowerInvariant());
                command.Parameters.AddWithValue("@provider", provider.Trim().ToLowerInvariant());

                string? storedPayload = null;
                string? expiresText = null;

                using (var reader = command.ExecuteReader())
                {
                    if (!reader.Read())
                    {
                        return false;
                    }

                    storedPayload = reader.GetString(0);
                    expiresText = reader.GetString(1);
                }

                if (!DateTime.TryParse(
                        expiresText,
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.RoundtripKind,
                        out var expiresUtc)
                    || expiresUtc <= nowUtc)
                {
                    Delete(sha256, provider);
                    return false;
                }

                payload = storedPayload;
                return true;
            }
            catch (Exception ex)
            {
                LogErrorOnce("读取文件信誉缓存失败。", ex);
                return false;
            }
        }
    }

    public void Set(
        string sha256,
        string provider,
        string payload,
        DateTime checkedUtc,
        DateTime expiresUtc)
    {
        if (string.IsNullOrWhiteSpace(sha256)
            || string.IsNullOrWhiteSpace(provider)
            || string.IsNullOrEmpty(payload))
        {
            return;
        }

        lock (_gate)
        {
            if (!_available)
            {
                return;
            }

            try
            {
                using var connection = Open();

                var existed = false;

                using (var exists = connection.CreateCommand())
                {
                    exists.CommandText =
                        "SELECT 1 FROM file_reputation WHERE sha256 = @sha256 AND provider = @provider LIMIT 1;";
                    exists.Parameters.AddWithValue("@sha256", sha256.Trim().ToLowerInvariant());
                    exists.Parameters.AddWithValue("@provider", provider.Trim().ToLowerInvariant());
                    existed = exists.ExecuteScalar() is not null;
                }

                using var command = connection.CreateCommand();
                command.CommandText =
                    "INSERT OR REPLACE INTO file_reputation " +
                    "(sha256, provider, payload, checked_utc, expires_utc) " +
                    "VALUES (@sha256, @provider, @payload, @checked, @expires);";
                command.Parameters.AddWithValue("@sha256", sha256.Trim().ToLowerInvariant());
                command.Parameters.AddWithValue("@provider", provider.Trim().ToLowerInvariant());
                command.Parameters.AddWithValue("@payload", payload);
                command.Parameters.AddWithValue("@checked", checkedUtc.ToUniversalTime().ToString("O"));
                command.Parameters.AddWithValue("@expires", expiresUtc.ToUniversalTime().ToString("O"));
                command.ExecuteNonQuery();

                if (!existed)
                {
                    _count++;
                }

                if (++_writes % 64 == 0)
                {
                    TrimLocked(connection);
                }
            }
            catch (Exception ex)
            {
                LogErrorOnce("写入文件信誉缓存失败。", ex);
            }
        }
    }

    public void Clear(string? provider = null)
    {
        lock (_gate)
        {
            if (!_available)
            {
                return;
            }

            try
            {
                using var connection = Open();
                using var command = connection.CreateCommand();

                if (string.IsNullOrWhiteSpace(provider))
                {
                    command.CommandText = "DELETE FROM file_reputation;";
                }
                else
                {
                    command.CommandText = "DELETE FROM file_reputation WHERE provider = @provider;";
                    command.Parameters.AddWithValue("@provider", provider.Trim().ToLowerInvariant());
                }

                var deleted = command.ExecuteNonQuery();
                _count = Math.Max(0, _count - deleted);
            }
            catch (Exception ex)
            {
                LogErrorOnce("清理文件信誉缓存失败。", ex);
            }
        }
    }

    public int Prune(DateTime nowUtc)
    {
        lock (_gate)
        {
            if (!_available)
            {
                return 0;
            }

            try
            {
                using var connection = Open();
                using var command = connection.CreateCommand();
                command.CommandText = "DELETE FROM file_reputation WHERE expires_utc <= @now;";
                command.Parameters.AddWithValue("@now", nowUtc.ToUniversalTime().ToString("O"));
                var deleted = command.ExecuteNonQuery();
                _count = Math.Max(0, _count - deleted);
                return deleted;
            }
            catch (Exception ex)
            {
                LogErrorOnce("清理过期文件信誉缓存失败。", ex);
                return 0;
            }
        }
    }

    private void Initialize()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText =
            "PRAGMA journal_mode=WAL;" +
            "PRAGMA synchronous=NORMAL;" +
            "CREATE TABLE IF NOT EXISTS file_reputation (" +
            "  sha256 TEXT NOT NULL," +
            "  provider TEXT NOT NULL," +
            "  payload TEXT NOT NULL," +
            "  checked_utc TEXT NOT NULL," +
            "  expires_utc TEXT NOT NULL," +
            "  PRIMARY KEY (sha256, provider)" +
            ");" +
            "CREATE INDEX IF NOT EXISTS ix_file_reputation_expires " +
            "ON file_reputation (expires_utc);";
        command.ExecuteNonQuery();

        using var count = connection.CreateCommand();
        count.CommandText = "SELECT COUNT(*) FROM file_reputation;";
        _count = Convert.ToInt32(count.ExecuteScalar());
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = _path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            Pooling = false,
        }.ToString());

        connection.Open();
        return connection;
    }

    private void Delete(string sha256, string provider)
    {
        try
        {
            using var connection = Open();
            using var command = connection.CreateCommand();
            command.CommandText =
                "DELETE FROM file_reputation WHERE sha256 = @sha256 AND provider = @provider;";
            command.Parameters.AddWithValue("@sha256", sha256.Trim().ToLowerInvariant());
            command.Parameters.AddWithValue("@provider", provider.Trim().ToLowerInvariant());
            var deleted = command.ExecuteNonQuery();
            _count = Math.Max(0, _count - deleted);
        }
        catch (Exception)
        {
            // 过期行删不掉不影响本次读取。
        }
    }

    private void TrimLocked(SqliteConnection connection)
    {
        try
        {
            var excess = _count - MaxEntries;

            if (excess <= 0)
            {
                return;
            }

            using var deleteCommand = connection.CreateCommand();
            deleteCommand.CommandText =
                "DELETE FROM file_reputation WHERE rowid IN (" +
                "  SELECT rowid FROM file_reputation ORDER BY checked_utc ASC LIMIT @excess" +
                ");";
            deleteCommand.Parameters.AddWithValue("@excess", excess);
            deleteCommand.ExecuteNonQuery();
            _count = Math.Max(0, _count - excess);
        }
        catch (Exception)
        {
            // 超限清理失败不影响查询。
        }
    }

    private void LogErrorOnce(string message, Exception ex)
    {
        if (Interlocked.Exchange(ref _errorLogged, 1) == 0)
        {
            LocalLog.Warning(message, ex);
        }
    }
}
