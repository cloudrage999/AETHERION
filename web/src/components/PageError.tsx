import { useEffect } from "react";
import { useRouteError } from "react-router";
import { Button } from "./ui";

/** What a person sees when a page breaks: the rest of the console stays usable. */
export function PageError() {
  const error = useRouteError();
  useEffect(() => console.error(error), [error]);
  return (
    <div role="alert" className="panel mx-auto mt-16 max-w-lg space-y-3 p-6 text-center">
      <h1 className="text-lg font-semibold text-white">This page stopped working</h1>
      <p className="text-[13px] text-ink-300">Nothing you saved is lost. Load it again; if that does not help, tell your administrator what you were doing.</p>
      <p className="break-words font-mono text-[11.5px] text-ink-400">{error instanceof Error ? error.message : String(error)}</p>
      <Button variant="primary" onClick={() => window.location.reload()}>Load again</Button>
    </div>
  );
}
