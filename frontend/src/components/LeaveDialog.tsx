// Asked before a link of the policy's opens: where it goes, and what the site
// will see. The words are the page's, never the policy's. The address can be
// copied here too: the link on the page is a button, so the browser offers no
// way to open or copy it past this.

import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

type Props = {
  /// An https address with no user or password in it.
  url: URL;
  open: boolean;
  onOpenChange: (open: boolean) => void;
};

export function LeaveDialog({ url, open, onOpenChange }: Props) {
  const [copied, setCopied] = useState(false);

  // A new tab, which neither learns this page nor is told where it came from.
  const go = () => {
    window.open(url.href, "_blank", "noopener,noreferrer");
    onOpenChange(false);
  };

  const copy = () => {
    navigator.clipboard.writeText(url.href).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setCopied(false);
        onOpenChange(next);
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="break-all">Go to {url.host}?</DialogTitle>
          <DialogDescription>
            The link opens in a new tab. Like any website, {url.host} will see
            your IP address and the time of your visit. The link itself may
            also carry information from this verification.
          </DialogDescription>
        </DialogHeader>
        <div className="flex items-start gap-1 rounded-md border border-border bg-muted/30 py-1 pr-1 pl-2.5">
          <p
            dir="ltr"
            className="min-w-0 flex-1 py-1.5 font-mono text-xs break-all text-muted-foreground select-all"
          >
            {url.href}
          </p>
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label={copied ? "Copied" : "Copy the link"}
            onClick={copy}
          >
            {copied ? <Check /> : <Copy />}
          </Button>
        </div>
        <DialogFooter>
          <DialogClose>Stay</DialogClose>
          <Button onClick={go}>Go</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
