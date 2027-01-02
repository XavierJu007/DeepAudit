import { searchCustomerOrders } from "./actions";

export function OrdersSearchPage() {
  return (
    <main>
      <h1>Department Orders</h1>
      <form action={searchCustomerOrders}>
        <label htmlFor="department">Department</label>
        <input id="department" name="department" type="text" required />
        <button type="submit">Search Orders</button>
      </form>
    </main>
  );
}
