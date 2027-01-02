using System.Collections.Generic;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;

namespace SafePortal.Services;

public class ProductEntity
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Summary { get; set; } = string.Empty;
}

public sealed record ProductFilterDto(string Category, int Limit);

public sealed record ProductViewModel(int Id, string Name, string EncodedSummary);

public class CatalogDbContext : DbContext
{
    public CatalogDbContext(DbContextOptions<CatalogDbContext> options) : base(options)
    {
    }

    public DbSet<ProductEntity> Products { get; set; } = null!;
}

public interface ICatalogService
{
    Task<List<ProductViewModel>> SearchCatalogAsync(string filterJson);
}

public class CatalogService : ICatalogService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly CatalogDbContext _db;

    public CatalogService(CatalogDbContext db)
    {
        _db = db;
    }

    public async Task<List<ProductViewModel>> SearchCatalogAsync(string filterJson)
    {
        var filter = JsonSerializer.Deserialize<ProductFilterDto>(filterJson, JsonOptions)
            ?? new ProductFilterDto("general", 20);
        var rows = await _db.Products
            .FromSqlInterpolated($"SELECT Id, Name, Category, Summary FROM Products WHERE Category = {filter.Category}")
            .AsNoTracking()
            .ToListAsync();

        var results = new List<ProductViewModel>(rows.Count);
        foreach (var row in rows)
        {
            results.Add(new ProductViewModel(
                row.Id,
                HtmlEncoder.Default.Encode(row.Name),
                HtmlEncoder.Default.Encode(row.Summary)));
        }
        return results;
    }
}
