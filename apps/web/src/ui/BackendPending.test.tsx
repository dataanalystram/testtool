import { render, screen } from "@testing-library/react";
import { BackendPending, MockBanner } from "@axiom/ui";


test("BackendPending names the owning workstream and shows no data", () => {
  render(<BackendPending module="Data Catalog" workstream="E" contract="GET /api/v1/catalog/assets" />);
  expect(screen.getByRole("heading", { name: "Not available yet" })).toBeInTheDocument();
  expect(screen.getByText("E")).toBeInTheDocument();
  expect(screen.getByText("GET /api/v1/catalog/assets")).toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

test("MockBanner states the data is not connected", () => {
  render(<MockBanner />);
  expect(screen.getByTestId("mock-banner")).toHaveTextContent("MOCK DATA — not connected");
});
