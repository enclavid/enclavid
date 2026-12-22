// Reached when the page's address names no session (`…/<session id>`).
// We don't run anything else — just explain that this page is opened
// via a link from the integrating partner.

import { Card } from "@/components/Frame";

export function SessionRequired() {
  return (
    <Card className="items-center overflow-y-auto px-6 py-8 text-center">
      <div className="m-auto max-w-sm space-y-4">
        <h1 className="text-xl font-semibold">Session ID required</h1>
        <p className="text-sm leading-relaxed text-muted-foreground">
          This page is opened via a link from your bank or exchange.
          Please use the link they provided to continue.
        </p>
      </div>
    </Card>
  );
}
