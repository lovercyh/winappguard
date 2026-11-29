using System.Text.Json;
using WinAppGuard.Core.Diagnostics.Lan;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.0.4：ET Open 规则集与分类清单必须自洽。</summary>
public sealed class EtOpenRulesTests
{
    [Fact]
    public void CategoryCountsMatchFiles()
    {
        var root = FindRepoRoot();

        if (root is null)
        {
            return;
        }

        var directory = Path.Combine(root, "third_party", "et-open");
        var categoriesPath = Path.Combine(directory, "standard", "categories.json");

        if (!File.Exists(categoriesPath))
        {
            return;
        }

        using var document = JsonDocument.Parse(File.ReadAllText(categoriesPath));
        var version = document.RootElement.GetProperty("version").GetString();

        Assert.Equal("ET Open", version);

        var total = 0;
        var phishing = 0;

        foreach (var category in document.RootElement.GetProperty("categories").EnumerateArray())
        {
            var file = category.GetProperty("file").GetString()!;
            var expected = category.GetProperty("count").GetInt32();
            var path = Path.Combine(directory, "standard", file);

            Assert.True(File.Exists(path), $"missing category file: {file}");

            var actual = CountAlerts(path);
            Assert.Equal(expected, actual);

            total += actual;

            if (string.Equals(file, "phishing.rules", StringComparison.OrdinalIgnoreCase))
            {
                phishing = actual;
            }
        }

        var standard = CountAlerts(Path.Combine(directory, "standard.rules"));
        Assert.Equal(total - phishing, standard);

        var all = Path.Combine(directory, "all.rules");
        Assert.True(File.Exists(all));

        foreach (var line in File.ReadLines(all))
        {
            Assert.DoesNotContain("file.magic", line);
        }
    }

    [Fact]
    public void OuiLookupNormalizesMac()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wag-oui-{Guid.NewGuid():N}.csv");

        try
        {
            File.WriteAllText(
                path,
                "Registry,Assignment,Organization Name,Organization Address\n" +
                "MA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",\"Shanghai\"\n" +
                "MA-L,38E2CA,Katun Corporation,\"Bloomington\"\n");

            OuiDatabase.Load(path);

            Assert.Equal("Nokia Shanghai Bell Co., Ltd.", OuiDatabase.Lookup("28-6f-b9-aa-bb-cc"));
            Assert.Equal("Katun Corporation", OuiDatabase.Lookup("38E2CA112233"));
            Assert.Equal(string.Empty, OuiDatabase.Lookup("00:00:00:00:00:00"));
            Assert.Equal(string.Empty, OuiDatabase.Lookup("not-a-mac"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static int CountAlerts(string path)
    {
        var count = 0;

        foreach (var line in File.ReadLines(path))
        {
            if (line.StartsWith("alert ", StringComparison.Ordinal))
            {
                count++;
            }
        }

        return count;
    }

    private static string? FindRepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);

        for (var i = 0; i < 8 && directory is not null; i++)
        {
            if (File.Exists(Path.Combine(directory.FullName, "third_party", "et-open", "all.rules")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        return null;
    }
}
