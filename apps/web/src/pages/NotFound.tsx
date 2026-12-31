import { PageHeader } from "@axiom/ui";
import { Link } from "react-router";

export function NotFound() {
  return (
    <>
      <PageHeader title="Page not found" description="This address does not match any Axiom module." />
      <Link to="/">Go to Executive Overview</Link>
    </>
  );
}
