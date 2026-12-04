import { Link } from "react-router";
import { Card, PageTitle } from "../components/ui";

// Fallback page for unknown routes.
export default function Upcoming({ title, description }: { title: string; description: string }) {
  return (
    <>
      <PageTitle title={title} />
      <Card>
        <p className="text-sm text-slate-300">{description}</p>
        <Link to="/" className="text-accent mt-3 inline-block text-xs hover:underline">
          Back to the dashboard
        </Link>
      </Card>
    </>
  );
}
