using System.Collections.Generic;
using System.Threading.Tasks;

namespace OrderPortal.Services;

public interface IOrderRepository
{
    Task<List<OrderRecord>> QueryCustomerOrdersAsync(string customerEmail);
}

public class OrderRepository : IOrderRepository
{
    private readonly ISqlQueryExecutor _queryExecutor;

    public OrderRepository(ISqlQueryExecutor queryExecutor)
    {
        _queryExecutor = queryExecutor;
    }

    public Task<List<OrderRecord>> QueryCustomerOrdersAsync(string customerEmail)
    {
        return _queryExecutor.ExecuteCustomerOrderSearchAsync(customerEmail);
    }
}
