using System.Collections.Generic;
using System.Threading.Tasks;

namespace OrderPortal.Services;

public interface IOrderSearchService
{
    Task<List<OrderRecord>> FindByCustomerEmailAsync(string customerEmail);
}

public class OrderSearchService : IOrderSearchService
{
    private readonly IOrderRepository _repository;

    public OrderSearchService(IOrderRepository repository)
    {
        _repository = repository;
    }

    public Task<List<OrderRecord>> FindByCustomerEmailAsync(string customerEmail)
    {
        return _repository.QueryCustomerOrdersAsync(customerEmail);
    }
}
