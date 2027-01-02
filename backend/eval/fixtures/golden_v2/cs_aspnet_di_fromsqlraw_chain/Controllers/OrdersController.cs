using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OrderPortal.Services;

namespace OrderPortal.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class OrdersController : ControllerBase
{
    private readonly IOrderSearchService _orderSearchService;

    public OrdersController(IOrderSearchService orderSearchService)
    {
        _orderSearchService = orderSearchService;
    }

    [HttpGet("search")]
    public async Task<IActionResult> SearchByCustomer([FromQuery] string customerEmail)
    {
        var results = await _orderSearchService.FindByCustomerEmailAsync(customerEmail);
        return Ok(results);
    }
}
