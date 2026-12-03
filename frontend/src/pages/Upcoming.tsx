import { Card, PageTitle } from "../components/ui";

// Shown for modules that are built in later phases.
export default function Upcoming({ title, phase, description }: { title: string; phase: number; description: string }) {
  return (
    <>
      <PageTitle title={title} />
      <Card>
        <p className="text-sm text-slate-300">{description}</p>
        <p className="mt-3 font-mono text-xs text-slate-500">Built in Phase {phase}.</p>
      </Card>
    </>
  );
}
