namespace WinAppGuard.Contracts.Protocol;

/// <summary>
/// 5.11：全部命令 → 22 个请求载荷 / 9 个响应载荷的唯一映射。
///
/// 这里只做类型映射；服务端按类型序列化，客户端按同一类型反序列化。
/// </summary>
public static class PayloadCatalog
{
    public static Type RequestTypeFor(string command) => command switch
    {
        ServiceProtocol.Commands.Status or ServiceProtocol.Commands.Ping
            or ServiceProtocol.Commands.AuthCheck or ServiceProtocol.Commands.AuthChallenge
            or ServiceProtocol.Commands.FilterMap or ServiceProtocol.Commands.AllowTargets
            or ServiceProtocol.Commands.QueryDns or ServiceProtocol.Commands.QueryIdsAlerts
            or ServiceProtocol.Commands.QueryNetworkDetection
            or ServiceProtocol.Commands.QueryAntiScan
            or ServiceProtocol.Commands.QueryLan
            or ServiceProtocol.Commands.ScanLan
            or ServiceProtocol.Commands.StopLanScan
            or ServiceProtocol.Commands.QueryDnsSecurity
            or ServiceProtocol.Commands.QueryIpv6Security
            or ServiceProtocol.Commands.QueryConfigIntegrity
            or ServiceProtocol.Commands.QueryNameResolution
            or ServiceProtocol.Commands.QueryTraffic
            or ServiceProtocol.Commands.QueryIncidents
            or ServiceProtocol.Commands.QueryPolicies
            or ServiceProtocol.Commands.PurgeExpiredRules
            => typeof(EmptyPayload),

        ServiceProtocol.Commands.QueryDiagnose
            => typeof(DiagnoseRequest),

        ServiceProtocol.Commands.QueryRuleStats
            => typeof(RuleStatsQuery),

        ServiceProtocol.Commands.QueryRecentBlocks
            => typeof(RecentBlocksQuery),

        ServiceProtocol.Commands.PolicySave
            or ServiceProtocol.Commands.PolicyDelete
            or ServiceProtocol.Commands.PolicyActivate
            or ServiceProtocol.Commands.PolicyDeactivate
            => typeof(PolicyCommand),

        ServiceProtocol.Commands.ListRules
            => typeof(RulesQuery),

        ServiceProtocol.Commands.AddProgramRule or ServiceProtocol.Commands.AddIpRule
            => typeof(RuleAdd),

        ServiceProtocol.Commands.DeleteRule
            => typeof(RuleDelete),

        ServiceProtocol.Commands.DeleteRulesForProgram
            => typeof(RuleDeleteForProgram),

        ServiceProtocol.Commands.DeleteRulesForGroup
            => typeof(RuleDeleteForProgram),

        ServiceProtocol.Commands.ClearBlocklist or ServiceProtocol.Commands.ClearWhitelist
            or ServiceProtocol.Commands.ClearAllRules
            => typeof(RuleClear),

        ServiceProtocol.Commands.SetGroup
            => typeof(RuleSetGroup),

        ServiceProtocol.Commands.ImportRules or ServiceProtocol.Commands.ImportGroups
            => typeof(RuleImport),

        ServiceProtocol.Commands.StrictEnable or ServiceProtocol.Commands.StrictDisable
            or ServiceProtocol.Commands.StrictRefresh or ServiceProtocol.Commands.StrictRecoverLegacy
            or ServiceProtocol.Commands.StrictLockdown
            => typeof(StrictCommand),

        ServiceProtocol.Commands.QueryProcessPaths
            => typeof(PidsQuery),

        ServiceProtocol.Commands.AuditConfigure or ServiceProtocol.Commands.AuditClear
            => typeof(AuditSettings),

        ServiceProtocol.Commands.ConfigureTraffic
            => typeof(TrafficConfig),

        ServiceProtocol.Commands.IdsConfigure or ServiceProtocol.Commands.IdsAck
            or ServiceProtocol.Commands.IdsSuppress or ServiceProtocol.Commands.IdsClear
            or ServiceProtocol.Commands.IdsBlock
            or ServiceProtocol.Commands.AlertIdsAck or ServiceProtocol.Commands.AlertIdsAckAll
            or ServiceProtocol.Commands.AlertIdsSuppress or ServiceProtocol.Commands.AlertIdsClear
            => typeof(IdsCommand),

        ServiceProtocol.Commands.NetworkDetectionConfigure
            or ServiceProtocol.Commands.NetworkDetectionAck
            or ServiceProtocol.Commands.NetworkDetectionClear
            or ServiceProtocol.Commands.NetworkDetectionBlock
            or ServiceProtocol.Commands.NetworkDetectionRelease
            or ServiceProtocol.Commands.NetworkDetectionReleaseAll
            or ServiceProtocol.Commands.AlertNetworkAck
            or ServiceProtocol.Commands.AlertNetworkAckAll
            or ServiceProtocol.Commands.AlertNetworkClear
            => typeof(NetworkSettings),

        ServiceProtocol.Commands.GuardNewProgramBlock
            or ServiceProtocol.Commands.GuardNewProgramRelease
            => typeof(GuardDecision),

        ServiceProtocol.Commands.ConfigureAntiScan
            or ServiceProtocol.Commands.ReleaseAntiScanBlock
            or ServiceProtocol.Commands.ClearAntiScan
            => typeof(AntiScanCommand),

        ServiceProtocol.Commands.ConfigureLan or ServiceProtocol.Commands.ClearLan
            or ServiceProtocol.Commands.TrustLan
            or ServiceProtocol.Commands.UntrustLan or ServiceProtocol.Commands.BlockLanDhcp
            or ServiceProtocol.Commands.ResetLanBaseline
            => typeof(LanCommand),

        ServiceProtocol.Commands.TrustDnsServer
            => typeof(DnsTrust),

        ServiceProtocol.Commands.TrustIpv6 or ServiceProtocol.Commands.BlockIpv6
            or ServiceProtocol.Commands.ResetIpv6Baseline
            => typeof(Ipv6Trust),

        ServiceProtocol.Commands.BlockNameSource
            => typeof(NameBlock),

        ServiceProtocol.Commands.ClearTraffic or ServiceProtocol.Commands.ClearDns
            or ServiceProtocol.Commands.ClearDnsSecurity
            or ServiceProtocol.Commands.ClearIpv6Security
            or ServiceProtocol.Commands.ClearConfigIntegrity
            or ServiceProtocol.Commands.ClearNameResolution
            => typeof(ClearOnly),

        ServiceProtocol.Commands.RebaselineConfigIntegrity
            => typeof(Rebaseline),

        ServiceProtocol.Commands.QueryIncident or ServiceProtocol.Commands.IncidentVerdict
            or ServiceProtocol.Commands.IncidentConfigure
            => typeof(IncidentCommand),

        _ => throw new InvalidOperationException($"命令没有声明 v4 请求载荷：{command}"),
    };

    public static Type ResponseTypeFor(string command) => command switch
    {
        ServiceProtocol.Commands.Status or ServiceProtocol.Commands.Ping
            => typeof(StatusView),

        ServiceProtocol.Commands.ListRules or ServiceProtocol.Commands.PurgeExpiredRules
            => typeof(RulesView),

        ServiceProtocol.Commands.FilterMap
            => typeof(FilterMapView),

        ServiceProtocol.Commands.AllowTargets
            => typeof(AllowTargetsView),

        ServiceProtocol.Commands.QueryProcessPaths
            => typeof(ProcessPathsView),

        ServiceProtocol.Commands.QueryTraffic
            or ServiceProtocol.Commands.ConfigureTraffic
            or ServiceProtocol.Commands.ClearTraffic
            => typeof(TrafficView),

        ServiceProtocol.Commands.StrictEnable
            or ServiceProtocol.Commands.StrictDisable
            or ServiceProtocol.Commands.StrictRefresh
            or ServiceProtocol.Commands.StrictRecoverLegacy
            or ServiceProtocol.Commands.StrictLockdown
            or ServiceProtocol.Commands.AuditConfigure
            or ServiceProtocol.Commands.AuditClear
            => typeof(StatusView),

        // 检测/记录类写命令会回显修改后的状态，统一用 QueryView。
        ServiceProtocol.Commands.IdsConfigure
            or ServiceProtocol.Commands.IdsAck
            or ServiceProtocol.Commands.IdsSuppress
            or ServiceProtocol.Commands.IdsBlock
            or ServiceProtocol.Commands.IdsClear
            or ServiceProtocol.Commands.AlertIdsAck
            or ServiceProtocol.Commands.AlertIdsAckAll
            or ServiceProtocol.Commands.AlertIdsSuppress
            or ServiceProtocol.Commands.AlertIdsClear
            or ServiceProtocol.Commands.NetworkDetectionConfigure
            or ServiceProtocol.Commands.NetworkDetectionAck
            or ServiceProtocol.Commands.NetworkDetectionClear
            or ServiceProtocol.Commands.NetworkDetectionBlock
            or ServiceProtocol.Commands.NetworkDetectionRelease
            or ServiceProtocol.Commands.NetworkDetectionReleaseAll
            or ServiceProtocol.Commands.IncidentVerdict
            or ServiceProtocol.Commands.IncidentConfigure
            or ServiceProtocol.Commands.PolicySave
            or ServiceProtocol.Commands.PolicyDelete
            or ServiceProtocol.Commands.PolicyActivate
            or ServiceProtocol.Commands.PolicyDeactivate
            or ServiceProtocol.Commands.AlertNetworkAck
            or ServiceProtocol.Commands.AlertNetworkAckAll
            or ServiceProtocol.Commands.AlertNetworkClear
            or ServiceProtocol.Commands.ConfigureAntiScan
            or ServiceProtocol.Commands.ReleaseAntiScanBlock
            or ServiceProtocol.Commands.ClearAntiScan
            or ServiceProtocol.Commands.ConfigureLan
            or ServiceProtocol.Commands.ScanLan
            or ServiceProtocol.Commands.StopLanScan
            or ServiceProtocol.Commands.ClearLan
            or ServiceProtocol.Commands.TrustLan
            or ServiceProtocol.Commands.UntrustLan
            or ServiceProtocol.Commands.BlockLanDhcp
            or ServiceProtocol.Commands.ResetLanBaseline
            or ServiceProtocol.Commands.TrustDnsServer
            or ServiceProtocol.Commands.ClearDnsSecurity
            or ServiceProtocol.Commands.TrustIpv6
            or ServiceProtocol.Commands.BlockIpv6
            or ServiceProtocol.Commands.ResetIpv6Baseline
            or ServiceProtocol.Commands.ClearIpv6Security
            or ServiceProtocol.Commands.BlockNameSource
            or ServiceProtocol.Commands.ClearNameResolution
            or ServiceProtocol.Commands.RebaselineConfigIntegrity
            or ServiceProtocol.Commands.ClearConfigIntegrity
            => typeof(QueryView),

        _ when command.StartsWith("query.", StringComparison.OrdinalIgnoreCase)
            => typeof(QueryView),

        _ => typeof(WriteResult),
    };

    public static IReadOnlyList<Type> RequestTypes { get; } = new[]
    {
        typeof(EmptyPayload), typeof(RulesQuery), typeof(RuleAdd), typeof(RuleDelete),
        typeof(RuleDeleteForProgram), typeof(RuleClear), typeof(RuleImport),
        typeof(RuleSetGroup), typeof(StrictCommand), typeof(PidsQuery),
        typeof(AuditSettings), typeof(TrafficConfig), typeof(IdsCommand),
        typeof(NetworkSettings), typeof(GuardDecision), typeof(AntiScanCommand),
        typeof(LanCommand), typeof(DnsTrust), typeof(Ipv6Trust), typeof(NameBlock),
        typeof(ClearOnly), typeof(Rebaseline), typeof(IncidentCommand),
        typeof(DiagnoseRequest), typeof(RuleStatsQuery), typeof(RecentBlocksQuery),
        typeof(PolicyCommand),
    };

    public static IReadOnlyList<Type> ResponseTypes { get; } = new[]
    {
        typeof(QueryView), typeof(WriteResult), typeof(StatusView),
        typeof(RulesView), typeof(FilterMapView), typeof(AllowTargetsView),
        typeof(ProcessPathsView), typeof(TrafficView), typeof(ErrorView),
    };
}
