import { Link } from "react-router";
import { Card, PageTitle } from "../components/ui";

// Shown for unknown routes.
export default function NotFound() {
  return (
    <>
      <PageTitle title="Page not found" />
      <Card>
        <p className="text-sm text-slate-300">This page does not exist.</p>
        <Link to="/" className="text-accent mt-3 inline-block text-xs hover:underline">
          Back to the dashboard
        </Link>
      </Card>
    </>
  );
}
