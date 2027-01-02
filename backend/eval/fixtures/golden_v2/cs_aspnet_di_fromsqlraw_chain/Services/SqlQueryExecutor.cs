using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;

namespace OrderPortal.Services;

public class OrderRecord
{
    public int Id { get; set; }
    public string CustomerEmail { get; set; } = string.Empty;
    public decimal TotalAmount { get; set; }
}

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
    {
    }

    public DbSet<OrderRecord> Orders { get; set; } = null!;
}

public interface ISqlQueryExecutor
{
    Task<List<OrderRecord>> ExecuteCustomerOrderSearchAsync(string customerEmail);
}

public class SqlQueryExecutor : ISqlQueryExecutor
{
    private readonly AppDbContext _db;

    public SqlQueryExecutor(AppDbContext db)
    {
        _db = db;
    }

    public Task<List<OrderRecord>> ExecuteCustomerOrderSearchAsync(string customerEmail)
    {
        return _db.Orders
            .FromSqlRaw($"SELECT Id, CustomerEmail, TotalAmount FROM Orders WHERE CustomerEmail = '{customerEmail}'")
            .ToListAsync();
    }
}
