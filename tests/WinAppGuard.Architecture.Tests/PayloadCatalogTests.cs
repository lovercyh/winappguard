using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;

namespace WinAppGuard.Architecture.Tests;

public sealed class PayloadCatalogTests
{
    [Fact]
    public void EveryDeclaredCommandHasRequestAndResponsePayload()
    {
        var commands = CommandPolicyTable.DeclaredCommands();

        Assert.NotEmpty(commands);

        foreach (var command in commands)
        {
            var request = PayloadCatalog.RequestTypeFor(command);
            var response = PayloadCatalog.ResponseTypeFor(command);

            Assert.True(typeof(RequestPayload).IsAssignableFrom(request));
            Assert.True(typeof(ResponsePayload).IsAssignableFrom(response));
        }
    }

    [Fact]
    public void CatalogHasTwentyThreeRequestAndNineResponseTypes()
    {
        Assert.Equal(23, PayloadCatalog.RequestTypes.Count);
        Assert.Equal(9, PayloadCatalog.ResponseTypes.Count);
        Assert.Equal(
            23,
            PayloadCatalog.RequestTypes.Distinct().Count());
        Assert.Equal(
            9,
            PayloadCatalog.ResponseTypes.Distinct().Count());
    }

    [Fact]
    public void LanScanReturnsQueryView()
    {
        Assert.Equal(
            typeof(EmptyPayload),
            PayloadCatalog.RequestTypeFor(ServiceProtocol.Commands.ScanLan));
        Assert.Equal(
            typeof(QueryView),
            PayloadCatalog.ResponseTypeFor(ServiceProtocol.Commands.ScanLan));
    }

    [Fact]
    public void IdsBlockReturnsQueryView()
    {
        Assert.Equal(
            typeof(IdsCommand),
            PayloadCatalog.RequestTypeFor(ServiceProtocol.Commands.IdsBlock));
        Assert.Equal(
            typeof(QueryView),
            PayloadCatalog.ResponseTypeFor(ServiceProtocol.Commands.IdsBlock));
    }

    [Fact]
    public void StopLanScanReturnsQueryView()
    {
        Assert.Equal(
            typeof(EmptyPayload),
            PayloadCatalog.RequestTypeFor(ServiceProtocol.Commands.StopLanScan));
        Assert.Equal(
            typeof(QueryView),
            PayloadCatalog.ResponseTypeFor(ServiceProtocol.Commands.StopLanScan));
    }

    [Fact]
    public void IncidentCommandsMapToIncidentCommand()
    {
        Assert.Equal(
            typeof(IncidentCommand),
            PayloadCatalog.RequestTypeFor(ServiceProtocol.Commands.QueryIncident));
        Assert.Equal(
            typeof(IncidentCommand),
            PayloadCatalog.RequestTypeFor(ServiceProtocol.Commands.IncidentVerdict));
        Assert.Equal(
            typeof(IncidentCommand),
            PayloadCatalog.RequestTypeFor(ServiceProtocol.Commands.IncidentConfigure));
        Assert.Equal(
            typeof(QueryView),
            PayloadCatalog.ResponseTypeFor(ServiceProtocol.Commands.QueryIncidents));
        Assert.Equal(
            typeof(QueryView),
            PayloadCatalog.ResponseTypeFor(ServiceProtocol.Commands.IncidentVerdict));
        Assert.Equal(
            typeof(QueryView),
            PayloadCatalog.ResponseTypeFor(ServiceProtocol.Commands.IncidentConfigure));
    }

    [Fact]
    public void UnknownCommandIsNotMappedToReadPayload()
    {
        Assert.Throws<InvalidOperationException>(
            () => PayloadCatalog.RequestTypeFor("not.a.real.command"));
    }
}
