using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Data.Sqlite;
using WinAppGuard.Contracts;
using WinAppGuard.Core.Audit;
using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Diagnostics.Incidents;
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
    private const int CurrentSchemaVersion = 3;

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
            using var transaction = _connection!.BeginTransaction();

            using (var command = CreateCommandLocked())
            {
                command.Transaction = transaction;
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

            if (auditEvent.Kind == AuditEventKind.Blocked && !string.IsNullOrWhiteSpace(auditEvent.RuleName))
            {
                using var stats = CreateCommandLocked();
                stats.Transaction = transaction;
                stats.CommandText =
                    "INSERT INTO rule_hit_stats(rule_name, action, hit_count, first_hit_utc, last_hit_utc, " +
                    "last_program, last_remote, last_filter_id, updated_utc) " +
                    "VALUES (@name, 'block', 1, @time, @time, @program, @remote, @fid, @time) " +
                    "ON CONFLICT(rule_name) DO UPDATE SET " +
                    "hit_count = hit_count + 1, " +
                    "last_hit_utc = excluded.last_hit_utc, " +
                    "last_program = excluded.last_program, " +
                    "last_remote = excluded.last_remote, " +
                    "last_filter_id = excluded.last_filter_id, " +
                    "updated_utc = excluded.updated_utc;";
                var time = auditEvent.TimeUtc.ToUniversalTime()
                    .ToString("O", CultureInfo.InvariantCulture);
                stats.Parameters.AddWithValue("@name", auditEvent.RuleName);
                stats.Parameters.AddWithValue("@time", time);
                stats.Parameters.AddWithValue("@program", auditEvent.ProcessPath);
                stats.Parameters.AddWithValue(
                    "@remote",
                    string.IsNullOrEmpty(auditEvent.RemoteAddress)
                        ? string.Empty
                        : $"{auditEvent.RemoteAddress}:{auditEvent.RemotePort}");
                stats.Parameters.AddWithValue("@fid", (long)auditEvent.FilterId);
                stats.ExecuteNonQuery();
            }

            transaction.Commit();
        }
    }

    internal IReadOnlyList<Contracts.RuleHitStatDto> ReadRuleHitStats(int max = 0)
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText =
                "SELECT rule_name, action, hit_count, first_hit_utc, last_hit_utc, last_program, last_remote " +
                "FROM rule_hit_stats ORDER BY hit_count DESC, last_hit_utc DESC" +
                (max > 0 ? " LIMIT @max;" : ";");

            if (max > 0)
            {
                command.Parameters.AddWithValue("@max", max);
            }

            var list = new List<Contracts.RuleHitStatDto>();
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new Contracts.RuleHitStatDto
                {
                    RuleName = reader.IsDBNull(0) ? string.Empty : reader.GetString(0),
                    Action = reader.IsDBNull(1) ? "block" : reader.GetString(1),
                    HitCount = reader.IsDBNull(2) ? 0 : reader.GetInt64(2),
                    FirstHitUtc = TryParseUtc(reader.IsDBNull(3) ? null : reader.GetString(3)),
                    LastHitUtc = TryParseUtc(reader.IsDBNull(4) ? null : reader.GetString(4)),
                    LastProgram = reader.IsDBNull(5) ? string.Empty : reader.GetString(5),
                    LastRemote = reader.IsDBNull(6) ? string.Empty : reader.GetString(6),
                });
            }
            return list;
        }
    }

    internal IReadOnlyList<Contracts.RecentBlockDto> ReadRecentBlocks(
        int max,
        string? programPath = null)
    {
        if (max <= 0) max = 200;
        if (max > 2000) max = 2000;

        lock (_gate)
        {
            using var command = CreateCommandLocked();
            var filterByProgram = !string.IsNullOrWhiteSpace(programPath);

            command.CommandText =
                "SELECT payload FROM audit_events WHERE kind = 1"
                + (filterByProgram ? " AND process_path = @path COLLATE NOCASE" : string.Empty)
                + " ORDER BY id DESC LIMIT @max;";

            if (filterByProgram)
            {
                command.Parameters.AddWithValue("@path", programPath!.Trim());
            }

            command.Parameters.AddWithValue("@max", max);
            var list = new List<Contracts.RecentBlockDto>();
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                var evt = AuditEvent.TryParse(reader.GetString(0));
                if (evt is null) continue;
                list.Add(new Contracts.RecentBlockDto
                {
                    TimeUtc = evt.TimeUtc,
                    ProcessPath = evt.ProcessPath,
                    RemoteAddress = evt.RemoteAddress,
                    RemotePort = evt.RemotePort,
                    Protocol = evt.Protocol,
                    Direction = evt.Direction,
                    RuleName = evt.RuleName,
                });
            }
            return list;
        }
    }

    internal void RemoveRuleHitStat(string ruleName)
    {
        if (string.IsNullOrWhiteSpace(ruleName)) return;
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText = "DELETE FROM rule_hit_stats WHERE rule_name = @name;";
            command.Parameters.AddWithValue("@name", ruleName);
            command.ExecuteNonQuery();
        }
    }

    internal void RemoveRuleHitStats(IEnumerable<string> ruleNames)
    {
        foreach (var name in ruleNames.Where(n => !string.IsNullOrWhiteSpace(n)))
        {
            RemoveRuleHitStat(name);
        }
    }

    internal IReadOnlyList<PolicyRecord> ReadPolicies()
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText =
                "SELECT id, name, description, created_utc, updated_utc FROM policies ORDER BY name;";
            var result = new List<PolicyRecord>();
            using (var reader = command.ExecuteReader())
            {
                while (reader.Read())
                {
                    result.Add(new PolicyRecord
                    {
                        Id = reader.GetString(0),
                        Name = reader.GetString(1),
                        Description = reader.IsDBNull(2) ? string.Empty : reader.GetString(2),
                        CreatedUtc = TryParseUtc(reader.GetString(3)) ?? DateTime.UtcNow,
                        UpdatedUtc = TryParseUtc(reader.GetString(4)) ?? DateTime.UtcNow,
                    });
                }
            }

            foreach (var policy in result)
            {
                using var rules = CreateCommandLocked();
                rules.CommandText = "SELECT rule_name FROM policy_rules WHERE policy_id = @id ORDER BY rule_name;";
                rules.Parameters.AddWithValue("@id", policy.Id);
                using var reader = rules.ExecuteReader();
                while (reader.Read())
                {
                    policy.RuleNames.Add(reader.GetString(0));
                }
            }

            return result;
        }
    }

    internal void SavePolicy(PolicyRecord policy)
    {
        lock (_gate)
        {
            using var tx = _connection!.BeginTransaction();
            using (var command = CreateCommandLocked())
            {
                command.Transaction = tx;
                command.CommandText =
                    "INSERT INTO policies(id, name, description, created_utc, updated_utc) " +
                    "VALUES (@id, @name, @desc, @created, @updated) " +
                    "ON CONFLICT(id) DO UPDATE SET name = excluded.name, description = excluded.description, " +
                    "updated_utc = excluded.updated_utc;";
                command.Parameters.AddWithValue("@id", policy.Id);
                command.Parameters.AddWithValue("@name", policy.Name);
                command.Parameters.AddWithValue("@desc", policy.Description ?? string.Empty);
                command.Parameters.AddWithValue("@created", policy.CreatedUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
                command.Parameters.AddWithValue("@updated", policy.UpdatedUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
                command.ExecuteNonQuery();
            }

            using (var clear = CreateCommandLocked())
            {
                clear.Transaction = tx;
                clear.CommandText = "DELETE FROM policy_rules WHERE policy_id = @id;";
                clear.Parameters.AddWithValue("@id", policy.Id);
                clear.ExecuteNonQuery();
            }

            foreach (var ruleName in policy.RuleNames.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                using var add = CreateCommandLocked();
                add.Transaction = tx;
                add.CommandText = "INSERT OR IGNORE INTO policy_rules(policy_id, rule_name) VALUES (@id, @rule);";
                add.Parameters.AddWithValue("@id", policy.Id);
                add.Parameters.AddWithValue("@rule", ruleName);
                add.ExecuteNonQuery();
            }

            tx.Commit();
        }
    }

    internal void DeletePolicy(string policyId)
    {
        lock (_gate)
        {
            using var tx = _connection!.BeginTransaction();
            using (var command = CreateCommandLocked())
            {
                command.Transaction = tx;
                command.CommandText = "DELETE FROM policy_rules WHERE policy_id = @id;";
                command.Parameters.AddWithValue("@id", policyId);
                command.ExecuteNonQuery();
            }
            using (var command = CreateCommandLocked())
            {
                command.Transaction = tx;
                command.CommandText = "DELETE FROM policies WHERE id = @id;";
                command.Parameters.AddWithValue("@id", policyId);
                command.ExecuteNonQuery();
            }
            using (var command = CreateCommandLocked())
            {
                command.Transaction = tx;
                command.CommandText = "UPDATE policy_state SET active_policy_id = NULL, base_rules_json = NULL WHERE active_policy_id = @id;";
                command.Parameters.AddWithValue("@id", policyId);
                command.ExecuteNonQuery();
            }
            tx.Commit();
        }
    }

    internal string? GetActivePolicyId()
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText = "SELECT active_policy_id FROM policy_state WHERE id = 1;";
            var value = command.ExecuteScalar();
            return value is null || value == DBNull.Value ? null : Convert.ToString(value, CultureInfo.InvariantCulture);
        }
    }

    internal string? GetPolicyBaseRulesJson()
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText = "SELECT base_rules_json FROM policy_state WHERE id = 1;";
            var value = command.ExecuteScalar();
            return value is null || value == DBNull.Value ? null : Convert.ToString(value, CultureInfo.InvariantCulture);
        }
    }

    internal void SetActivePolicyState(string? activePolicyId, string? baseRulesJson)
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText =
                "INSERT INTO policy_state(id, active_policy_id, base_rules_json) VALUES (1, @active, @base) " +
                "ON CONFLICT(id) DO UPDATE SET active_policy_id = excluded.active_policy_id, " +
                "base_rules_json = excluded.base_rules_json;";
            command.Parameters.AddWithValue("@active", (object?)activePolicyId ?? DBNull.Value);
            command.Parameters.AddWithValue("@base", (object?)baseRulesJson ?? DBNull.Value);
            command.ExecuteNonQuery();
        }
    }

    private static DateTime? TryParseUtc(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        return DateTime.TryParse(
            text,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out var parsed)
            ? parsed.ToUniversalTime()
            : null;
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
            using var transaction = _connection!.BeginTransaction();

            int deleted;
            using (var command = CreateCommandLocked())
            {
                command.Transaction = transaction;
                command.CommandText = "DELETE FROM audit_events;";
                deleted = command.ExecuteNonQuery();
            }

            using (var stats = CreateCommandLocked())
            {
                stats.Transaction = transaction;
                stats.CommandText = "DELETE FROM rule_hit_stats;";
                stats.ExecuteNonQuery();
            }

            transaction.Commit();
            return deleted;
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
    // 6.6.0：事件链
    // ------------------------------------------------------------------

    internal void AppendIncident(Incident incident)
    {
        lock (_gate)
        {
            using var transaction = _connection!.BeginTransaction();

            using (var command = _connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText =
                    "INSERT INTO incidents(" +
                    "id, version, story, title, status, confidence, root_pid, root_start_utc, " +
                    "first_utc, last_utc, truncated, dismiss_reason) VALUES (" +
                    "@id, @version, @story, @title, @status, @confidence, @root_pid, @root_start_utc, " +
                    "@first_utc, @last_utc, @truncated, @dismiss_reason) " +
                    "ON CONFLICT(id) DO UPDATE SET " +
                    "version = excluded.version, story = excluded.story, title = excluded.title, " +
                    "status = excluded.status, confidence = excluded.confidence, " +
                    "root_pid = excluded.root_pid, root_start_utc = excluded.root_start_utc, " +
                    "first_utc = excluded.first_utc, last_utc = excluded.last_utc, " +
                    "truncated = excluded.truncated, dismiss_reason = excluded.dismiss_reason;";
                command.Parameters.AddWithValue("@id", incident.Id);
                command.Parameters.AddWithValue("@version", incident.Version);
                command.Parameters.AddWithValue("@story", (int)incident.Story);
                command.Parameters.AddWithValue("@title", incident.Title);
                command.Parameters.AddWithValue("@status", (int)incident.Status);
                command.Parameters.AddWithValue("@confidence", incident.Confidence);
                command.Parameters.AddWithValue("@root_pid", incident.Root.Pid);
                command.Parameters.AddWithValue("@root_start_utc", FormatTime(incident.Root.StartUtc));
                command.Parameters.AddWithValue("@first_utc", FormatTime(incident.FirstUtc));
                command.Parameters.AddWithValue("@last_utc", FormatTime(incident.LastUtc));
                command.Parameters.AddWithValue("@truncated", incident.Truncated ? 1 : 0);
                command.Parameters.AddWithValue(
                    "@dismiss_reason",
                    (object?)incident.DismissReason ?? DBNull.Value);
                command.ExecuteNonQuery();
            }

            using (var deleteNodes = _connection.CreateCommand())
            {
                deleteNodes.Transaction = transaction;
                deleteNodes.CommandText = "DELETE FROM incident_nodes WHERE incident_id = @id;";
                deleteNodes.Parameters.AddWithValue("@id", incident.Id);
                deleteNodes.ExecuteNonQuery();
            }

            using (var deleteEdges = _connection.CreateCommand())
            {
                deleteEdges.Transaction = transaction;
                deleteEdges.CommandText = "DELETE FROM incident_edges WHERE incident_id = @id;";
                deleteEdges.Parameters.AddWithValue("@id", incident.Id);
                deleteEdges.ExecuteNonQuery();
            }

            using (var node = _connection.CreateCommand())
            {
                node.Transaction = transaction;
                node.CommandText =
                    "INSERT OR REPLACE INTO incident_nodes(" +
                    "id, incident_id, kind, observed_utc, source_time_utc, source, exe_path, pid, " +
                    "process_start_utc, parent_pid, parent_start_utc, attribution_exact, lolbin_rule, " +
                    "remote, remote_port, protocol, domain, signature_id, category, confidence, " +
                    "block_ref, verdict, uncertain) VALUES (" +
                    "@id, @incident_id, @kind, @observed_utc, @source_time_utc, @source, @exe_path, @pid, " +
                    "@process_start_utc, @parent_pid, @parent_start_utc, @attribution_exact, @lolbin_rule, " +
                    "@remote, @remote_port, @protocol, @domain, @signature_id, @category, @confidence, " +
                    "@block_ref, @verdict, @uncertain);";

                var id = node.Parameters.Add("@id", SqliteType.Integer);
                var incidentId = node.Parameters.Add("@incident_id", SqliteType.Integer);
                var kind = node.Parameters.Add("@kind", SqliteType.Integer);
                var observedUtc = node.Parameters.Add("@observed_utc", SqliteType.Text);
                var sourceTimeUtc = node.Parameters.Add("@source_time_utc", SqliteType.Text);
                var source = node.Parameters.Add("@source", SqliteType.Text);
                var exePath = node.Parameters.Add("@exe_path", SqliteType.Text);
                var pid = node.Parameters.Add("@pid", SqliteType.Integer);
                var processStartUtc = node.Parameters.Add("@process_start_utc", SqliteType.Text);
                var parentPid = node.Parameters.Add("@parent_pid", SqliteType.Integer);
                var parentStartUtc = node.Parameters.Add("@parent_start_utc", SqliteType.Text);
                var attributionExact = node.Parameters.Add("@attribution_exact", SqliteType.Integer);
                var lolbinRule = node.Parameters.Add("@lolbin_rule", SqliteType.Text);
                var remote = node.Parameters.Add("@remote", SqliteType.Text);
                var remotePort = node.Parameters.Add("@remote_port", SqliteType.Integer);
                var protocol = node.Parameters.Add("@protocol", SqliteType.Text);
                var domain = node.Parameters.Add("@domain", SqliteType.Text);
                var signatureId = node.Parameters.Add("@signature_id", SqliteType.Text);
                var category = node.Parameters.Add("@category", SqliteType.Text);
                var confidence = node.Parameters.Add("@confidence", SqliteType.Integer);
                var blockRef = node.Parameters.Add("@block_ref", SqliteType.Text);
                var verdict = node.Parameters.Add("@verdict", SqliteType.Integer);
                var uncertain = node.Parameters.Add("@uncertain", SqliteType.Integer);

                foreach (var item in incident.Nodes)
                {
                    id.Value = item.Id;
                    incidentId.Value = incident.Id;
                    kind.Value = (int)item.Kind;
                    observedUtc.Value = FormatTime(item.ObservedUtc);
                    sourceTimeUtc.Value = item.SourceTimeUtc is { } sourceTime
                        ? FormatTime(sourceTime)
                        : DBNull.Value;
                    source.Value = item.Source;
                    exePath.Value = (object?)item.ExePath ?? DBNull.Value;
                    pid.Value = item.Pid;
                    processStartUtc.Value = item.ProcessStartUtc == default
                        ? DBNull.Value
                        : FormatTime(item.ProcessStartUtc);
                    parentPid.Value = item.ParentPid;
                    parentStartUtc.Value = item.ParentStartUtc is { } parentStart
                        ? FormatTime(parentStart)
                        : DBNull.Value;
                    attributionExact.Value = item.AttributionExact ? 1 : 0;
                    lolbinRule.Value = (object?)item.LolbinRule ?? DBNull.Value;
                    remote.Value = (object?)item.Remote ?? DBNull.Value;
                    remotePort.Value = item.RemotePort;
                    protocol.Value = (object?)item.Protocol ?? DBNull.Value;
                    domain.Value = (object?)item.Domain ?? DBNull.Value;
                    signatureId.Value = (object?)item.SignatureId ?? DBNull.Value;
                    category.Value = (object?)item.Category ?? DBNull.Value;
                    confidence.Value = item.Confidence;
                    blockRef.Value = (object?)item.BlockRef ?? DBNull.Value;
                    verdict.Value = (int)item.Verdict;
                    uncertain.Value = item.Uncertain ? 1 : 0;
                    node.ExecuteNonQuery();
                }
            }

            using (var edge = _connection.CreateCommand())
            {
                edge.Transaction = transaction;
                edge.CommandText =
                    "INSERT INTO incident_edges(" +
                    "incident_id, from_node_id, to_node_id, relation, evidence_text, weight, " +
                    "uncertain, edge_time_utc) VALUES (" +
                    "@incident_id, @from_node_id, @to_node_id, @relation, @evidence_text, @weight, " +
                    "@uncertain, @edge_time_utc);";

                var incidentId = edge.Parameters.Add("@incident_id", SqliteType.Integer);
                var fromNodeId = edge.Parameters.Add("@from_node_id", SqliteType.Integer);
                var toNodeId = edge.Parameters.Add("@to_node_id", SqliteType.Integer);
                var relation = edge.Parameters.Add("@relation", SqliteType.Text);
                var evidenceText = edge.Parameters.Add("@evidence_text", SqliteType.Text);
                var weight = edge.Parameters.Add("@weight", SqliteType.Integer);
                var uncertain = edge.Parameters.Add("@uncertain", SqliteType.Integer);
                var edgeTimeUtc = edge.Parameters.Add("@edge_time_utc", SqliteType.Text);

                foreach (var item in incident.Edges)
                {
                    incidentId.Value = incident.Id;
                    fromNodeId.Value = item.FromNodeId;
                    toNodeId.Value = item.ToNodeId;
                    relation.Value = item.Relation;
                    evidenceText.Value = item.EvidenceText;
                    weight.Value = item.Weight;
                    uncertain.Value = item.Uncertain ? 1 : 0;
                    edgeTimeUtc.Value = FormatTime(item.EdgeTimeUtc);
                    edge.ExecuteNonQuery();
                }
            }

            transaction.Commit();
        }
    }

    /// <summary>
    /// 6.7.2：事件链与证据节点的当前最大 ID。
    /// 引擎重启后从水位之后分配，避免覆盖历史链。
    /// </summary>
    internal (long IncidentId, long NodeId) GetIncidentIdFloor()
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();
            command.CommandText =
                "SELECT " +
                "COALESCE((SELECT MAX(id) FROM incidents), 0), " +
                "COALESCE((SELECT MAX(id) FROM incident_nodes), 0);";
            using var reader = command.ExecuteReader();
            return reader.Read()
                ? (reader.GetInt64(0), reader.GetInt64(1))
                : (0, 0);
        }
    }

    internal IReadOnlyList<Incident> ReadIncidents(
        int maxCount,
        long? incidentId = null,
        bool includeDetails = true)
    {
        lock (_gate)
        {
            using var command = CreateCommandLocked();

            if (incidentId is { } id)
            {
                command.CommandText =
                    "SELECT id, version, story, title, status, confidence, root_pid, root_start_utc, " +
                    "first_utc, last_utc, truncated, dismiss_reason FROM incidents " +
                    "WHERE id = @incident_id;";
                command.Parameters.AddWithValue("@incident_id", id);
            }
            else
            {
                command.CommandText =
                    "SELECT id, version, story, title, status, confidence, root_pid, root_start_utc, " +
                    "first_utc, last_utc, truncated, dismiss_reason FROM incidents " +
                    "ORDER BY last_utc DESC, id DESC" +
                    (maxCount > 0 && maxCount != int.MaxValue ? " LIMIT @max" : ";");

                if (maxCount > 0 && maxCount != int.MaxValue)
                {
                    command.Parameters.AddWithValue("@max", maxCount);
                }
            }

            var incidents = new List<Incident>();
            var byId = new Dictionary<long, Incident>();

            using (var reader = command.ExecuteReader())
            {
                while (reader.Read())
                {
                    var incident = new Incident
                    {
                        Id = reader.GetInt64(0),
                        Version = reader.GetInt32(1),
                        Story = (StoryKind)reader.GetInt32(2),
                        Title = reader.GetString(3),
                        Status = (IncidentStatus)reader.GetInt32(4),
                        Confidence = reader.GetInt32(5),
                        Root = new IncidentProcessIdentity(
                            reader.GetInt32(6),
                            ParseTimeOrEmpty(reader.GetString(7))),
                        FirstUtc = ParseTime(reader.GetString(8)),
                        LastUtc = ParseTime(reader.GetString(9)),
                        Truncated = reader.GetInt32(10) != 0,
                    };

                    incident.DismissReason = reader.IsDBNull(11) ? null : reader.GetString(11);
                    incidents.Add(incident);
                    byId[incident.Id] = incident;
                }
            }

            if (incidents.Count == 0)
            {
                return incidents;
            }

            if (!includeDetails)
            {
                return incidents;
            }

            using (var nodes = CreateCommandLocked())
            {
                nodes.CommandText =
                    "SELECT id, incident_id, kind, observed_utc, source_time_utc, source, exe_path, pid, " +
                    "process_start_utc, parent_pid, parent_start_utc, attribution_exact, lolbin_rule, " +
                    "remote, remote_port, protocol, domain, signature_id, category, confidence, " +
                    "block_ref, verdict, uncertain FROM incident_nodes " +
                    "WHERE incident_id IN (";

                if (incidentId is { } nodeIncidentId)
                {
                    nodes.CommandText += "SELECT @incident_id";
                    nodes.Parameters.AddWithValue("@incident_id", nodeIncidentId);
                }
                else
                {
                    nodes.CommandText +=
                        "SELECT id FROM incidents ORDER BY last_utc DESC, id DESC" +
                        (maxCount > 0 && maxCount != int.MaxValue ? " LIMIT @max" : string.Empty);

                    if (maxCount > 0 && maxCount != int.MaxValue)
                    {
                        nodes.Parameters.AddWithValue("@max", maxCount);
                    }
                }

                nodes.CommandText += ") ORDER BY id;";
                using var reader = nodes.ExecuteReader();

                while (reader.Read())
                {
                    var nodeIncidentIdValue = reader.GetInt64(1);

                    if (!byId.TryGetValue(nodeIncidentIdValue, out var incident))
                    {
                        continue;
                    }

                    incident.AddNode(
                        new EvidenceNode
                        {
                            Id = reader.GetInt64(0),
                            Kind = (EvidenceKind)reader.GetInt32(2),
                            ObservedUtc = ParseTime(reader.GetString(3)),
                            SourceTimeUtc = reader.IsDBNull(4) ? null : ParseTime(reader.GetString(4)),
                            Source = reader.GetString(5),
                            ExePath = reader.IsDBNull(6) ? null : reader.GetString(6),
                            Pid = reader.GetInt32(7),
                            ProcessStartUtc = reader.IsDBNull(8) ? default : ParseTime(reader.GetString(8)),
                            ParentPid = reader.GetInt32(9),
                            ParentStartUtc = reader.IsDBNull(10) ? null : ParseTime(reader.GetString(10)),
                            AttributionExact = reader.GetInt32(11) != 0,
                            LolbinRule = reader.IsDBNull(12) ? null : reader.GetString(12),
                            Remote = reader.IsDBNull(13) ? null : reader.GetString(13),
                            RemotePort = reader.GetInt32(14),
                            Protocol = reader.IsDBNull(15) ? null : reader.GetString(15),
                            Domain = reader.IsDBNull(16) ? null : reader.GetString(16),
                            SignatureId = reader.IsDBNull(17) ? null : reader.GetString(17),
                            Category = reader.IsDBNull(18) ? null : reader.GetString(18),
                            Confidence = reader.GetInt32(19),
                            BlockRef = reader.IsDBNull(20) ? null : reader.GetString(20),
                            Verdict = (VerdictKind)reader.GetInt32(21),
                            Uncertain = reader.GetInt32(22) != 0,
                        },
                        int.MaxValue);
                }
            }

            using (var edges = CreateCommandLocked())
            {
                edges.CommandText =
                    "SELECT incident_id, from_node_id, to_node_id, relation, evidence_text, weight, " +
                    "uncertain, edge_time_utc FROM incident_edges " +
                    "WHERE incident_id IN (";

                if (incidentId is { } edgeIncidentId)
                {
                    edges.CommandText += "SELECT @incident_id";
                    edges.Parameters.AddWithValue("@incident_id", edgeIncidentId);
                }
                else
                {
                    edges.CommandText +=
                        "SELECT id FROM incidents ORDER BY last_utc DESC, id DESC" +
                        (maxCount > 0 && maxCount != int.MaxValue ? " LIMIT @max" : string.Empty);

                    if (maxCount > 0 && maxCount != int.MaxValue)
                    {
                        edges.Parameters.AddWithValue("@max", maxCount);
                    }
                }

                edges.CommandText += ") ORDER BY id;";
                using var reader = edges.ExecuteReader();

                while (reader.Read())
                {
                    if (!byId.TryGetValue(reader.GetInt64(0), out var incident))
                    {
                        continue;
                    }

                    incident.AddEdge(
                        new IncidentEdge
                        {
                            FromNodeId = reader.GetInt64(1),
                            ToNodeId = reader.GetInt64(2),
                            Relation = reader.GetString(3),
                            EvidenceText = reader.GetString(4),
                            Weight = reader.GetInt32(5),
                            Uncertain = reader.GetInt32(6) != 0,
                            EdgeTimeUtc = ParseTimeOrEmpty(reader.GetString(7)),
                        },
                        int.MaxValue);
                }
            }

            return incidents;
        }
    }

    internal Incident? ReadIncident(long id)
        => ReadIncidents(1, id).FirstOrDefault();

    internal int IncidentCount
    {
        get
        {
            lock (_gate)
            {
                using var command = CreateCommandLocked();
                command.CommandText = "SELECT COUNT(*) FROM incidents;";
                return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
            }
        }
    }

    internal int ClearIncidents()
    {
        lock (_gate)
        {
            using var transaction = _connection!.BeginTransaction();

            foreach (var table in new[] { "incident_edges", "incident_nodes", "incidents" })
            {
                using var command = _connection.CreateCommand();
                command.Transaction = transaction;
                command.CommandText = $"DELETE FROM {table};";
                command.ExecuteNonQuery();
            }

            transaction.Commit();
            return 1;
        }
    }

    internal void PruneIncidents(DateTime cutoffUtc, int maxRows)
    {
        lock (_gate)
        {
            using var transaction = _connection!.BeginTransaction();
            var cutoff = cutoffUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

            foreach (var table in new[] { "incident_edges", "incident_nodes" })
            {
                using var command = _connection.CreateCommand();
                command.Transaction = transaction;
                command.CommandText =
                    $"DELETE FROM {table} WHERE incident_id IN (" +
                    "SELECT id FROM incidents WHERE last_utc < @cutoff);";
                command.Parameters.AddWithValue("@cutoff", cutoff);
                command.ExecuteNonQuery();
            }

            using (var command = _connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText = "DELETE FROM incidents WHERE last_utc < @cutoff;";
                command.Parameters.AddWithValue("@cutoff", cutoff);
                command.ExecuteNonQuery();
            }

            if (maxRows > 0)
            {
                foreach (var table in new[] { "incident_edges", "incident_nodes" })
                {
                    using var command = _connection.CreateCommand();
                    command.Transaction = transaction;
                    command.CommandText =
                        $"DELETE FROM {table} WHERE incident_id NOT IN (" +
                        "SELECT id FROM incidents ORDER BY last_utc DESC, id DESC LIMIT @max);";
                    command.Parameters.AddWithValue("@max", maxRows);
                    command.ExecuteNonQuery();
                }

                using (var command = _connection.CreateCommand())
                {
                    command.Transaction = transaction;
                    command.CommandText =
                        "DELETE FROM incidents WHERE id NOT IN (" +
                        "SELECT id FROM incidents ORDER BY last_utc DESC, id DESC LIMIT @max);";
                    command.Parameters.AddWithValue("@max", maxRows);
                    command.ExecuteNonQuery();
                }
            }

            transaction.Commit();
        }
    }

    private static string FormatTime(DateTime utc)
        => utc == default
            ? string.Empty
            : utc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    private static DateTime ParseTimeOrEmpty(string value)
        => string.IsNullOrWhiteSpace(value) ? default : ParseTime(value);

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
        using (var pragma = _connection!.CreateCommand())
        {
            pragma.CommandText =
                "PRAGMA journal_mode=DELETE;" +
                "PRAGMA synchronous=NORMAL;";
            pragma.ExecuteNonQuery();
        }

        var version = ReadUserVersionLocked();

        if (version > CurrentSchemaVersion)
        {
            throw new InvalidOperationException(
                $"History database schema {version} is newer than this build ({CurrentSchemaVersion}).");
        }

        ExecuteSchemaLocked(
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
            "  saved_utc TEXT NOT NULL);");

        ExecuteSchemaLocked(IncidentSchemaSql);
        ExecuteSchemaLocked(PolicyAndStatsSchemaSql);

        if (version < CurrentSchemaVersion)
        {
            using var transaction = _connection!.BeginTransaction();
            ExecuteSchemaLocked($"PRAGMA user_version={CurrentSchemaVersion};", transaction);
            transaction.Commit();
        }
    }

    private int ReadUserVersionLocked()
    {
        using var command = CreateCommandLocked();
        command.CommandText = "PRAGMA user_version;";
        return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    private void ExecuteSchemaLocked(string sql, SqliteTransaction? transaction = null)
    {
        using var command = _connection!.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private const string IncidentSchemaSql =
        "CREATE TABLE IF NOT EXISTS incidents(" +
        "  id INTEGER PRIMARY KEY," +
        "  version INTEGER NOT NULL," +
        "  story INTEGER NOT NULL," +
        "  title TEXT NOT NULL," +
        "  status INTEGER NOT NULL," +
        "  confidence INTEGER NOT NULL," +
        "  root_pid INTEGER NOT NULL," +
        "  root_start_utc TEXT NOT NULL," +
        "  first_utc TEXT NOT NULL," +
        "  last_utc TEXT NOT NULL," +
        "  truncated INTEGER NOT NULL DEFAULT 0," +
        "  dismiss_reason TEXT);" +
        "CREATE INDEX IF NOT EXISTS ix_incidents_time ON incidents(last_utc);" +
        "CREATE INDEX IF NOT EXISTS ix_incidents_status ON incidents(status, last_utc);" +
        "CREATE TABLE IF NOT EXISTS incident_nodes(" +
        "  id INTEGER PRIMARY KEY," +
        "  incident_id INTEGER NOT NULL," +
        "  kind INTEGER NOT NULL," +
        "  observed_utc TEXT NOT NULL," +
        "  source_time_utc TEXT," +
        "  source TEXT NOT NULL," +
        "  exe_path TEXT," +
        "  pid INTEGER NOT NULL DEFAULT 0," +
        "  process_start_utc TEXT," +
        "  parent_pid INTEGER NOT NULL DEFAULT 0," +
        "  parent_start_utc TEXT," +
        "  attribution_exact INTEGER NOT NULL DEFAULT 0," +
        "  lolbin_rule TEXT," +
        "  remote TEXT," +
        "  remote_port INTEGER NOT NULL DEFAULT 0," +
        "  protocol TEXT," +
        "  domain TEXT," +
        "  signature_id TEXT," +
        "  category TEXT," +
        "  confidence INTEGER NOT NULL DEFAULT 0," +
        "  block_ref TEXT," +
        "  verdict INTEGER NOT NULL DEFAULT 0," +
        "  uncertain INTEGER NOT NULL DEFAULT 0);" +
        "CREATE INDEX IF NOT EXISTS ix_incident_nodes_incident ON incident_nodes(incident_id);" +
        "CREATE TABLE IF NOT EXISTS incident_edges(" +
        "  id INTEGER PRIMARY KEY AUTOINCREMENT," +
        "  incident_id INTEGER NOT NULL," +
        "  from_node_id INTEGER NOT NULL," +
        "  to_node_id INTEGER NOT NULL," +
        "  relation TEXT NOT NULL," +
        "  evidence_text TEXT NOT NULL," +
        "  weight INTEGER NOT NULL," +
        "  uncertain INTEGER NOT NULL," +
        "  edge_time_utc TEXT NOT NULL);" +
        "CREATE INDEX IF NOT EXISTS ix_incident_edges_incident ON incident_edges(incident_id);";

    private const string PolicyAndStatsSchemaSql =
        "CREATE TABLE IF NOT EXISTS rule_hit_stats(" +
        "  rule_name TEXT PRIMARY KEY," +
        "  action TEXT NOT NULL DEFAULT 'block'," +
        "  hit_count INTEGER NOT NULL DEFAULT 0," +
        "  first_hit_utc TEXT," +
        "  last_hit_utc TEXT," +
        "  last_program TEXT NOT NULL DEFAULT ''," +
        "  last_remote TEXT NOT NULL DEFAULT ''," +
        "  last_filter_id INTEGER NOT NULL DEFAULT 0," +
        "  updated_utc TEXT);" +
        "CREATE TABLE IF NOT EXISTS policies(" +
        "  id TEXT PRIMARY KEY," +
        "  name TEXT NOT NULL UNIQUE," +
        "  description TEXT NOT NULL DEFAULT ''," +
        "  created_utc TEXT NOT NULL," +
        "  updated_utc TEXT NOT NULL);" +
        "CREATE TABLE IF NOT EXISTS policy_rules(" +
        "  policy_id TEXT NOT NULL," +
        "  rule_name TEXT NOT NULL," +
        "  PRIMARY KEY(policy_id, rule_name));" +
        "CREATE TABLE IF NOT EXISTS policy_state(" +
        "  id INTEGER PRIMARY KEY CHECK(id=1)," +
        "  active_policy_id TEXT," +
        "  base_rules_json TEXT);";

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
