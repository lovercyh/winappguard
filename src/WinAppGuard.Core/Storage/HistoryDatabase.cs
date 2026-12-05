using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Data.Sqlite;
using WinAppGuard.Contracts;
using WinAppGuard.Core.Audit;
using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Diagnostics.Traffic;

namespace WinAppGuard.Core.Storage;

internal sealed record AuditMigrationResult(int Imported, int BadRows, int BackupFailures)
{
    internal static readonly AuditMigrationResult Empty = new(0, 0, 0);
}

/// <summary>
/// 6.4.8：服务与界面共用的历史数据库（审计 / DNS / 流量累计）。
///
/// 分工：
///   - 服务（SYSTEM）是唯一写入者，通过 <see cref="Shared"/> 使用；
///   - 界面只以只读连接打开同一个文件，服务停止时也能离线查看；
///   - 数据库放在 %ProgramData%\WinAppGuard，覆盖升级不会删除。
///
/// 为什么用 rollback journal 而不是 WAL：
///   - 只读连接在服务运行时也能直接打开，不需要 <c>-wal</c>/<c>-shm</c> 的写权限；
///   - 服务崩溃后也不会留下没有 checkpoint 的 WAL，离线读取更省事。
/// </summary>
internal sealed class HistoryDatabase : IDisposable
{
    private static readonly object SharedGate = new();
    private static HistoryDatabase? _shared;

    /// <summary>服务端的共享写入实例。只在服务进程里使用。</summary>
    internal static HistoryDatabase Shared
    {
        get
        {
            lock (SharedGate)
            {
                return _shared ??= new HistoryDatabase();
            }
        }
    }

    private readonly object _gate = new();
    private readonly string _path;
    private readonly bool _readOnly;

    private SqliteConnection? _connection;
    private bool _disposed;

    internal HistoryDatabase(string? path = null, bool readOnly = false)
    {
        _path = path ?? ServicePaths.HistoryDatabaseFile;
        _readOnly = readOnly;

        if (!readOnly)
        {
            EnsureDirectory();
            lock (_gate)
            {
                OpenWriterLocked();
                EnsureSchemaLocked();
            }

            TryGrantReadAccess();
        }
    }

    internal string DatabasePath => _path;

    internal bool Exists => File.Exists(_path);

    // ------------------------------------------------------------------
    // 审计
    // ------------------------------------------------------------------

    internal void AppendAudit(AuditEvent auditEvent)
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText =
                "INSERT INTO audit_events(time_utc, kind, process_path, remote_address, payload) " +
                "VALUES (@time, @kind, @path, @remote, @payload);";
            command.Parameters.AddWithValue(
                "@time", auditEvent.TimeUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            command.Parameters.AddWithValue("@kind", (int)auditEvent.Kind);
            command.Parameters.AddWithValue("@path", auditEvent.ProcessPath);
            command.Parameters.AddWithValue("@remote", auditEvent.RemoteAddress);
            command.Parameters.AddWithValue("@payload", auditEvent.ToJsonLine());
            command.ExecuteNonQuery();
        }
    }

    /// <summary>按时间正序返回最近 <paramref name="maxCount"/> 条；0 或 int.MaxValue 表示全部。</summary>
    internal IReadOnlyList<AuditEvent> ReadAudit(int maxCount)
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();

            if (maxCount <= 0 || maxCount == int.MaxValue)
            {
                command.CommandText = "SELECT payload FROM audit_events ORDER BY id ASC;";
            }
            else
            {
                command.CommandText =
                    "SELECT payload FROM (" +
                    "  SELECT id, payload FROM audit_events ORDER BY id DESC LIMIT @max" +
                    ") ORDER BY id ASC;";
                command.Parameters.AddWithValue("@max", maxCount);
            }

            var result = new List<AuditEvent>();

            using var reader = command.ExecuteReader();

            while (reader.Read())
            {
                var parsed = AuditEvent.TryParse(reader.GetString(0));

                if (parsed is not null)
                {
                    result.Add(parsed);
                }
            }

            return result;
        }
    }

    internal int AuditCount
    {
        get
        {
            lock (_gate)
            {
                using var command = CreateCommandLocked();
                command.CommandText = "SELECT COUNT(*) FROM audit_events;";
                return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
            }
        }
    }

    internal int ClearAudit()
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText = "DELETE FROM audit_events;";
            return command.ExecuteNonQuery();
        }
    }

    internal int PruneAudit(DateTime cutoffUtc)
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText = "DELETE FROM audit_events WHERE time_utc < @cutoff;";
            command.Parameters.AddWithValue(
                "@cutoff", cutoffUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            return command.ExecuteNonQuery();
        }
    }

    /// <summary>只按条数保留最近的 <paramref name="maxRows"/> 条（“直到 5000 条上限”模式）。</summary>
    internal int PruneAuditToLimit(int maxRows)
    {
        if (maxRows <= 0)
        {
            return 0;
        }

        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText =
                "DELETE FROM audit_events WHERE id NOT IN (" +
                "  SELECT id FROM audit_events ORDER BY id DESC LIMIT @max" +
                ");";
            command.Parameters.AddWithValue("@max", maxRows);
            return command.ExecuteNonQuery();
        }
    }

    /// <summary>
    /// 把旧版 JSONL 审计记录一次性导入 SQLite。整个迁移在一个事务里，
    /// 中途失败会整体回滚，不会出现“导入一半、下次又从头导入”的重复记录。
    /// 成功后把旧文件移到备份目录（不删除），由用户手动清空记录时一并清理。
    /// </summary>
    internal AuditMigrationResult MigrateAuditJsonl(string auditDirectory, string? backupDirectory)
    {
        if (_readOnly)
        {
            return AuditMigrationResult.Empty;
        }

        lock (_gate)
        {
            using (var check = CreateCommandLocked())
            {
                check.CommandText = "SELECT value FROM meta WHERE key = 'audit_jsonl_migrated';";

                if (check.ExecuteScalar() is string value && value == "1")
                {
                    return AuditMigrationResult.Empty;
                }
            }

            var files = Directory.Exists(auditDirectory)
                ? Directory.GetFiles(auditDirectory, "audit-*.jsonl")
                    .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)
                    .ToList()
                : new List<string>();

            var imported = 0;
            var badRows = 0;

            using (var transaction = _connection!.BeginTransaction())
            {
                using (var insert = _connection.CreateCommand())
                {
                    insert.Transaction = transaction;
                    insert.CommandText =
                        "INSERT INTO audit_events(time_utc, kind, process_path, remote_address, payload) " +
                        "VALUES (@time, @kind, @path, @remote, @payload);";

                    var time = insert.Parameters.Add("@time", SqliteType.Text);
                    var kind = insert.Parameters.Add("@kind", SqliteType.Integer);
                    var path = insert.Parameters.Add("@path", SqliteType.Text);
                    var remote = insert.Parameters.Add("@remote", SqliteType.Text);
                    var payload = insert.Parameters.Add("@payload", SqliteType.Text);

                    foreach (var file in files)
                    {
                        try
                        {
                            foreach (var line in File.ReadLines(file))
                            {
                                var parsed = AuditEvent.TryParse(line);

                                if (parsed is null)
                                {
                                    badRows++;
                                    continue;
                                }

                                time.Value = parsed.TimeUtc.ToUniversalTime()
                                    .ToString("O", CultureInfo.InvariantCulture);
                                kind.Value = (int)parsed.Kind;
                                path.Value = parsed.ProcessPath;
                                remote.Value = parsed.RemoteAddress;
                                payload.Value = parsed.ToJsonLine();
                                insert.ExecuteNonQuery();
                                imported++;
                            }
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            // 单个旧文件坏掉不影响其它文件；坏文件仍然留在原处供人工检查。
                            badRows++;
                        }
                    }
                }

                using (var marker = _connection.CreateCommand())
                {
                    marker.Transaction = transaction;
                    marker.CommandText =
                        "INSERT OR REPLACE INTO meta(key, value) VALUES " +
                        "('audit_jsonl_migrated', '1'), " +
                        "('audit_bad_rows', @bad), " +
                        "('audit_migrated_utc', @now), " +
                        "('audit_backup_pending', '0');";
                    marker.Parameters.AddWithValue("@bad", badRows);
                    marker.Parameters.AddWithValue(
                        "@now", DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture));
                    marker.ExecuteNonQuery();
                }

                transaction.Commit();
            }

            var backupFailures = 0;

            if (!string.IsNullOrEmpty(backupDirectory) && files.Count > 0)
            {
                try
                {
                    Directory.CreateDirectory(backupDirectory);

                    foreach (var file in files)
                    {
                        try
                        {
                            File.Move(
                                file,
                                Path.Combine(backupDirectory, Path.GetFileName(file)),
                                overwrite: true);
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            // 移不走就留在原地：已经导入过，标记会阻止重复导入。
                            backupFailures++;
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // 备份目录建不了也不影响数据库里的记录。
                    backupFailures += files.Count;
                }
            }

            if (backupFailures > 0)
            {
                using var meta = CreateCommandLocked();
                meta.CommandText =
                    "INSERT OR REPLACE INTO meta(key, value) VALUES ('audit_backup_pending', '1');";
                meta.ExecuteNonQuery();
            }

            return new AuditMigrationResult(imported, badRows, backupFailures);
        }
    }

    /// <summary>
    /// 6.5.0：审计迁移健康状态；供健康度页显示坏行数和备份失败。
    /// </summary>
    internal (bool Migrated, int BadRows, bool BackupPending, DateTime? MigratedUtc) GetAuditMigrationState()
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText =
                "SELECT key, value FROM meta WHERE key IN " +
                "('audit_jsonl_migrated', 'audit_bad_rows', 'audit_backup_pending', 'audit_migrated_utc');";

            var values = new Dictionary<string, string>(StringComparer.Ordinal);

            using (var reader = command.ExecuteReader())
            {
                while (reader.Read())
                {
                    values[reader.GetString(0)] = reader.GetString(1);
                }
            }

            var migrated = values.TryGetValue("audit_jsonl_migrated", out var migratedValue)
                           && migratedValue == "1";

            var badRows = values.TryGetValue("audit_bad_rows", out var badValue)
                          && int.TryParse(badValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedBad)
                ? parsedBad
                : 0;

            var backupPending = values.TryGetValue("audit_backup_pending", out var backupValue)
                                && backupValue == "1";

            DateTime? migratedUtc = values.TryGetValue("audit_migrated_utc", out var migratedTime)
                ? ParseTime(migratedTime)
                : null;

            return (migrated, badRows, backupPending, migratedUtc);
        }
    }

    // ------------------------------------------------------------------
    // DNS
    // ------------------------------------------------------------------

    /// <summary>
    /// 批量写入 / 更新 DNS 记录。记录带稳定的 <see cref="DnsQueryRecord.EntryId"/>，
    /// 同一个查询的“发起/完成”两个事件会更新同一行，而不是插入两条。
    /// <paramref name="maxRows"/> 大于 0 时，同一事务里把超出上限的最旧记录删掉。
    /// </summary>
    internal void AppendDns(IReadOnlyList<DnsQueryRecord> records, int maxRows = 0)
    {
        if (records.Count == 0)
        {
            return;
        }

        lock (_gate)
        {
            using var transaction = _connection!.BeginTransaction();
            using var command = _connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText =
                "INSERT INTO dns_events(id, time_utc, pid, process_path, process_name, query_name, status, event_id) " +
                "VALUES (@id, @time, @pid, @path, @name, @query, @status, @event) " +
                "ON CONFLICT(id) DO UPDATE SET " +
                "  time_utc = excluded.time_utc," +
                "  process_path = excluded.process_path," +
                "  process_name = excluded.process_name," +
                "  status = excluded.status," +
                "  event_id = excluded.event_id;";

            var id = command.Parameters.Add("@id", SqliteType.Integer);
            var time = command.Parameters.Add("@time", SqliteType.Text);
            var pid = command.Parameters.Add("@pid", SqliteType.Integer);
            var path = command.Parameters.Add("@path", SqliteType.Text);
            var name = command.Parameters.Add("@name", SqliteType.Text);
            var query = command.Parameters.Add("@query", SqliteType.Text);
            var status = command.Parameters.Add("@status", SqliteType.Text);
            var eventId = command.Parameters.Add("@event", SqliteType.Integer);

            foreach (var record in records)
            {
                id.Value = record.EntryId > 0 ? record.EntryId : DBNull.Value;
                time.Value = record.TimeUtc.ToUniversalTime()
                    .ToString("O", CultureInfo.InvariantCulture);
                pid.Value = record.Pid;
                path.Value = record.ProcessPath ?? string.Empty;
                name.Value = record.ProcessName;
                query.Value = record.QueryName;
                status.Value = record.Status;
                eventId.Value = record.EventId;
                command.ExecuteNonQuery();
            }

            if (maxRows > 0)
            {
                using var prune = _connection.CreateCommand();
                prune.Transaction = transaction;
                prune.CommandText =
                    "DELETE FROM dns_events WHERE id NOT IN (" +
                    "  SELECT id FROM dns_events ORDER BY id DESC LIMIT @max" +
                    ");";
                prune.Parameters.AddWithValue("@max", maxRows);
                prune.ExecuteNonQuery();
            }

            transaction.Commit();
        }
    }

    /// <summary>最近记录（新的在前）。</summary>
    internal IReadOnlyList<DnsQueryRecord> ReadDns(int maxCount)
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText =
                "SELECT id, time_utc, pid, process_path, process_name, query_name, status, event_id " +
                "FROM dns_events ORDER BY id DESC";

            if (maxCount > 0 && maxCount != int.MaxValue)
            {
                command.CommandText += " LIMIT @max;";
                command.Parameters.AddWithValue("@max", maxCount);
            }
            else
            {
                command.CommandText += ";";
            }

            var result = new List<DnsQueryRecord>();

            using var reader = command.ExecuteReader();

            while (reader.Read())
            {
                result.Add(new DnsQueryRecord(
                    ParseTime(reader.GetString(1)),
                    reader.GetInt32(2),
                    reader.IsDBNull(3) ? null : reader.GetString(3),
                    reader.GetString(4),
                    reader.GetString(5),
                    reader.GetString(6),
                    reader.GetInt32(7))
                {
                    EntryId = reader.GetInt64(0),
                });
            }

            return result;
        }
    }

    internal int DnsCount
    {
        get
        {
            lock (_gate)
            {
                using var command = CreateCommandLocked();
                command.CommandText = "SELECT COUNT(*) FROM dns_events;";
                return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
            }
        }
    }

    internal int ClearDns()
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText = "DELETE FROM dns_events;";
            return command.ExecuteNonQuery();
        }
    }

    /// <summary>
    /// 删除超过保留期的记录；<paramref name="maxRows"/> 大于 0 时再按条数截断
    /// （DNS 页的“保留 N 天 / 最多 5000 条，先到先删”）。
    /// </summary>
    internal void PruneDns(DateTime cutoffUtc, int maxRows)
    {
        lock (_gate)
        {
            using var transaction = _connection!.BeginTransaction();

            using (var command = _connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText = "DELETE FROM dns_events WHERE time_utc < @cutoff;";
                command.Parameters.AddWithValue(
                    "@cutoff", cutoffUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
                command.ExecuteNonQuery();
            }

            if (maxRows > 0)
            {
                using var command = _connection.CreateCommand();
                command.Transaction = transaction;
                command.CommandText =
                    "DELETE FROM dns_events WHERE id NOT IN (" +
                    "  SELECT id FROM dns_events ORDER BY id DESC LIMIT @max" +
                    ");";
                command.Parameters.AddWithValue("@max", maxRows);
                command.ExecuteNonQuery();
            }

            transaction.Commit();
        }
    }

    /// <summary>只按条数保留最近的 <paramref name="maxRows"/> 条（“直到 5000 条上限”模式）。</summary>
    internal void PruneDnsToLimit(int maxRows)
    {
        if (maxRows <= 0)
        {
            return;
        }

        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText =
                "DELETE FROM dns_events WHERE id NOT IN (" +
                "  SELECT id FROM dns_events ORDER BY id DESC LIMIT @max" +
                ");";
            command.Parameters.AddWithValue("@max", maxRows);
            command.ExecuteNonQuery();
        }
    }

    // ------------------------------------------------------------------
    // 流量累计
    // ------------------------------------------------------------------

    internal void SaveTraffic(
        IReadOnlyList<TrafficProgramSnapshot> programs,
        DateTime startedUtc)
    {
        lock (_gate)
        {
            using var transaction = _connection!.BeginTransaction();

            using (var insert = _connection.CreateCommand())
            {
                insert.Transaction = transaction;
                insert.CommandText =
                    "INSERT INTO traffic_programs(" +
                    "key, name, path, is_path_known, pid, " +
                    "tcp_in, tcp_out, udp_in, udp_out, other_in, other_out, " +
                    "packets_in, packets_out, last_seen_utc) " +
                    "VALUES (@key, @name, @path, @known, @pid, " +
                    "@tcpIn, @tcpOut, @udpIn, @udpOut, @otherIn, @otherOut, " +
                    "@packetsIn, @packetsOut, @lastSeen) " +
                    "ON CONFLICT(key) DO UPDATE SET " +
                    "  name = excluded.name," +
                    "  path = excluded.path," +
                    "  is_path_known = excluded.is_path_known," +
                    "  pid = excluded.pid," +
                    "  tcp_in = excluded.tcp_in," +
                    "  tcp_out = excluded.tcp_out," +
                    "  udp_in = excluded.udp_in," +
                    "  udp_out = excluded.udp_out," +
                    "  other_in = excluded.other_in," +
                    "  other_out = excluded.other_out," +
                    "  packets_in = excluded.packets_in," +
                    "  packets_out = excluded.packets_out," +
                    "  last_seen_utc = excluded.last_seen_utc;";

                var pKey = insert.Parameters.Add("@key", SqliteType.Text);
                var pName = insert.Parameters.Add("@name", SqliteType.Text);
                var pPath = insert.Parameters.Add("@path", SqliteType.Text);
                var pKnown = insert.Parameters.Add("@known", SqliteType.Integer);
                var pPid = insert.Parameters.Add("@pid", SqliteType.Integer);
                var pTcpIn = insert.Parameters.Add("@tcpIn", SqliteType.Integer);
                var pTcpOut = insert.Parameters.Add("@tcpOut", SqliteType.Integer);
                var pUdpIn = insert.Parameters.Add("@udpIn", SqliteType.Integer);
                var pUdpOut = insert.Parameters.Add("@udpOut", SqliteType.Integer);
                var pOtherIn = insert.Parameters.Add("@otherIn", SqliteType.Integer);
                var pOtherOut = insert.Parameters.Add("@otherOut", SqliteType.Integer);
                var pPacketsIn = insert.Parameters.Add("@packetsIn", SqliteType.Integer);
                var pPacketsOut = insert.Parameters.Add("@packetsOut", SqliteType.Integer);
                var pLastSeen = insert.Parameters.Add("@lastSeen", SqliteType.Text);

                foreach (var program in programs)
                {
                    pKey.Value = program.Key;
                    pName.Value = program.Name;
                    pPath.Value = program.Path ?? string.Empty;
                    pKnown.Value = program.IsPathKnown ? 1 : 0;
                    pPid.Value = program.Pid;
                    pTcpIn.Value = program.TcpBytesIn;
                    pTcpOut.Value = program.TcpBytesOut;
                    pUdpIn.Value = program.UdpBytesIn;
                    pUdpOut.Value = program.UdpBytesOut;
                    pOtherIn.Value = program.OtherBytesIn;
                    pOtherOut.Value = program.OtherBytesOut;
                    pPacketsIn.Value = program.PacketsIn;
                    pPacketsOut.Value = program.PacketsOut;
                    pLastSeen.Value = program.LastSeenUtc == default
                        ? DBNull.Value
                        : program.LastSeenUtc.ToUniversalTime()
                            .ToString("O", CultureInfo.InvariantCulture);
                    insert.ExecuteNonQuery();
                }
            }

            using (var meta = _connection.CreateCommand())
            {
                meta.Transaction = transaction;
                meta.CommandText =
                    "INSERT OR REPLACE INTO traffic_meta(id, started_utc, saved_utc) " +
                    "VALUES (1, @started, @saved);";
                meta.Parameters.AddWithValue(
                    "@started", startedUtc.ToUniversalTime()
                        .ToString("O", CultureInfo.InvariantCulture));
                meta.Parameters.AddWithValue(
                    "@saved", DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture));
                meta.ExecuteNonQuery();
            }

            transaction.Commit();
        }
    }

    internal (List<TrafficProgramSnapshot> Programs, DateTime? StartedUtc) LoadTraffic()
    {
        lock (_gate)
        {
            var programs = new List<TrafficProgramSnapshot>();
            DateTime? startedUtc = null;

            using (var meta = CreateCommandLocked())
            {
                meta.CommandText = "SELECT started_utc FROM traffic_meta WHERE id = 1;";

                if (meta.ExecuteScalar() is string value)
                {
                    startedUtc = ParseTime(value);
                }
            }

            using (var command = CreateCommandLocked())
            {
                command.CommandText =
                    "SELECT key, name, path, is_path_known, pid, " +
                    "tcp_in, tcp_out, udp_in, udp_out, other_in, other_out, " +
                    "packets_in, packets_out, last_seen_utc FROM traffic_programs;";

                using var reader = command.ExecuteReader();

                while (reader.Read())
                {
                    programs.Add(new TrafficProgramSnapshot
                    {
                        Key = reader.GetString(0),
                        Name = reader.GetString(1),
                        Path = reader.IsDBNull(2) ? null : reader.GetString(2),
                        IsPathKnown = reader.GetInt32(3) != 0,
                        Pid = reader.GetInt32(4),
                        TcpBytesIn = reader.GetInt64(5),
                        TcpBytesOut = reader.GetInt64(6),
                        UdpBytesIn = reader.GetInt64(7),
                        UdpBytesOut = reader.GetInt64(8),
                        OtherBytesIn = reader.GetInt64(9),
                        OtherBytesOut = reader.GetInt64(10),
                        PacketsIn = reader.GetInt64(11),
                        PacketsOut = reader.GetInt64(12),
                        LastSeenUtc = reader.IsDBNull(13)
                            ? default
                            : ParseTime(reader.GetString(13)),
                    });
                }
            }

            return (programs, startedUtc);
        }
    }

    internal int ClearTraffic()
    {
        lock (_gate)
        {
            using var transaction = _connection!.BeginTransaction();
            var affected = 0;

            using (var command = _connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText = "DELETE FROM traffic_programs;";
                affected = command.ExecuteNonQuery();
            }

            using (var command = _connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText = "DELETE FROM traffic_meta;";
                command.ExecuteNonQuery();
            }

            transaction.Commit();
            return affected;
        }
    }

    // ------------------------------------------------------------------
    // 内部
    // ------------------------------------------------------------------

    private SqliteCommand CreateCommandLocked()
    {
        var connection = EnsureConnectionLocked();
        return connection.CreateCommand();
    }

    private SqliteConnection EnsureConnectionLocked()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        return _connection ??= _readOnly
            ? OpenConnection(SqliteOpenMode.ReadOnly)
            : OpenConnection(SqliteOpenMode.ReadWriteCreate);
    }

    private void OpenWriterLocked()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        _connection ??= OpenConnection(SqliteOpenMode.ReadWriteCreate);
    }

    private SqliteConnection OpenConnection(SqliteOpenMode mode)
    {
        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = _path,
            Mode = mode,
            Cache = SqliteCacheMode.Private,
            Pooling = false,
            DefaultTimeout = 5,
        };

        var connection = new SqliteConnection(builder.ToString());
        connection.Open();

        using var pragma = connection.CreateCommand();
        pragma.CommandText = "PRAGMA busy_timeout=5000;";
        pragma.ExecuteNonQuery();

        return connection;
    }

    private void EnsureDirectory()
    {
        var directory = Path.GetDirectoryName(_path);

        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }
    }

    private void EnsureSchemaLocked()
    {
        using var command = _connection!.CreateCommand();
        command.CommandText =
            "PRAGMA journal_mode=DELETE;" +
            "PRAGMA synchronous=NORMAL;" +
            "CREATE TABLE IF NOT EXISTS meta(" +
            "  key TEXT PRIMARY KEY, value TEXT NOT NULL);" +
            "CREATE TABLE IF NOT EXISTS audit_events(" +
            "  id INTEGER PRIMARY KEY," +
            "  time_utc TEXT NOT NULL," +
            "  kind INTEGER NOT NULL," +
            "  process_path TEXT NOT NULL DEFAULT ''," +
            "  remote_address TEXT NOT NULL DEFAULT ''," +
            "  payload TEXT NOT NULL);" +
            "CREATE INDEX IF NOT EXISTS ix_audit_time ON audit_events(time_utc);" +
            "CREATE TABLE IF NOT EXISTS dns_events(" +
            "  id INTEGER PRIMARY KEY," +
            "  time_utc TEXT NOT NULL," +
            "  pid INTEGER NOT NULL," +
            "  process_path TEXT," +
            "  process_name TEXT NOT NULL," +
            "  query_name TEXT NOT NULL," +
            "  status TEXT NOT NULL DEFAULT ''," +
            "  event_id INTEGER NOT NULL);" +
            "CREATE INDEX IF NOT EXISTS ix_dns_time ON dns_events(time_utc);" +
            "CREATE INDEX IF NOT EXISTS ix_dns_name ON dns_events(query_name);" +
            "CREATE TABLE IF NOT EXISTS traffic_programs(" +
            "  key TEXT PRIMARY KEY," +
            "  name TEXT NOT NULL," +
            "  path TEXT," +
            "  is_path_known INTEGER NOT NULL," +
            "  pid INTEGER NOT NULL," +
            "  tcp_in INTEGER NOT NULL, tcp_out INTEGER NOT NULL," +
            "  udp_in INTEGER NOT NULL, udp_out INTEGER NOT NULL," +
            "  other_in INTEGER NOT NULL, other_out INTEGER NOT NULL," +
            "  packets_in INTEGER NOT NULL, packets_out INTEGER NOT NULL," +
            "  last_seen_utc TEXT);" +
            "CREATE TABLE IF NOT EXISTS traffic_meta(" +
            "  id INTEGER PRIMARY KEY CHECK (id = 1)," +
            "  started_utc TEXT NOT NULL," +
            "  saved_utc TEXT NOT NULL);" +
            "PRAGMA user_version=1;";
        command.ExecuteNonQuery();
    }

    /// <summary>让普通用户也能只读打开数据库（界面离线查看）。</summary>
    private void TryGrantReadAccess()
    {
        try
        {
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var file = new FileInfo(_path);
            var security = file.GetAccessControl();

            security.AddAccessRule(new FileSystemAccessRule(
                users, FileSystemRights.Read, AccessControlType.Allow));
            file.SetAccessControl(security);
        }
        catch (Exception)
        {
            // 设置失败时服务仍可写；界面离线读取会失败并显示“服务未运行”。
        }
    }

    private static DateTime ParseTime(string value)
        => DateTime.Parse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind);

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _connection?.Dispose();
            _connection = null;
        }
    }
}
