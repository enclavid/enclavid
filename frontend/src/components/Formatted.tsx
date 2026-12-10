// A text of the policy's that takes formatting: a subset of Markdown, read
// here and drawn as React elements, never as HTML — bold, italic, links,
// paragraphs and lists. Anything else shows as written: an image, a link that
// is not to an https address or that has a user or password in it, and every
// rule this reader leaves off. A link is a button that asks before it opens
// (see `LeaveDialog`).

import { Fragment, type ReactNode, useMemo, useState } from "react";
import MarkdownIt from "markdown-it";
import { ArrowUpRight } from "lucide-react";
import { LeaveDialog } from "@/components/LeaveDialog";
import { cn } from "@/lib/utils";

type Token = ReturnType<MarkdownIt["parse"]>[number];

// Paragraphs, lists, emphasis, links, images, escapes and line breaks; every
// other rule is off, so what it would read stays text. Images are read only to
// be shown as written.
const markdown = new MarkdownIt("zero").enable([
  "list",
  "emphasis",
  "link",
  "image",
  "escape",
  "newline",
]);

type Props = {
  text: string;
  className?: string;
};

export function Formatted({ text, className }: Props) {
  const tokens = useMemo(() => markdown.parse(text, {}), [text]);
  return (
    <div dir="auto" className={cn("space-y-2", className)}>
      {draw(tokens)}
    </div>
  );
}

/// What `tokens` show, their open and close tokens nested.
function draw(tokens: Token[]): ReactNode[] {
  const stack: { open: Token | null; children: ReactNode[] }[] = [
    { open: null, children: [] },
  ];
  tokens.forEach((token, i) => {
    const top = stack[stack.length - 1];
    if (token.nesting === 1) {
      stack.push({ open: token, children: [] });
    } else if (token.nesting === -1) {
      const { open, children } = stack.pop()!;
      stack[stack.length - 1].children.push(element(open!, children, i));
    } else if (token.type === "inline") {
      top.children.push(<Fragment key={i}>{draw(token.children ?? [])}</Fragment>);
    } else {
      top.children.push(leaf(token, i));
    }
  });
  return stack[0].children;
}

/// What an open token and its close show around `children`.
function element(open: Token, children: ReactNode[], key: number): ReactNode {
  switch (open.type) {
    case "paragraph_open":
      return open.hidden ? (
        <Fragment key={key}>{children}</Fragment>
      ) : (
        <p key={key}>{children}</p>
      );
    case "bullet_list_open":
      return (
        <ul key={key} className="list-disc space-y-1 pl-5 text-left">
          {children}
        </ul>
      );
    case "ordered_list_open":
      return (
        <ol
          key={key}
          start={Number(open.attrGet("start") ?? 1)}
          className="list-decimal space-y-1 pl-5 text-left"
        >
          {children}
        </ol>
      );
    case "list_item_open":
      return <li key={key}>{children}</li>;
    case "strong_open":
      return open.markup === "**" ? (
        <strong key={key} className="font-semibold text-foreground">
          {children}
        </strong>
      ) : (
        <Fragment key={key}>{asWritten(open.markup, children, open.markup)}</Fragment>
      );
    case "em_open":
      return open.markup === "*" ? (
        <em key={key}>{children}</em>
      ) : (
        <Fragment key={key}>{asWritten(open.markup, children, open.markup)}</Fragment>
      );
    case "link_open": {
      const href = open.attrGet("href") ?? "";
      const url = target(href);
      return url ? (
        <LinkButton key={key} url={url}>
          {children}
        </LinkButton>
      ) : (
        <Fragment key={key}>{asWritten("[", children, `](${href})`)}</Fragment>
      );
    }
    default:
      return <Fragment key={key}>{children}</Fragment>;
  }
}

/// What a token with nothing inside it shows.
function leaf(token: Token, key: number): ReactNode {
  switch (token.type) {
    case "softbreak":
    case "hardbreak":
      return <br key={key} />;
    case "image":
      return (
        <Fragment key={key}>{`![${token.content}](${token.attrGet("src") ?? ""})`}</Fragment>
      );
    default:
      return <Fragment key={key}>{token.content}</Fragment>;
  }
}

function asWritten(before: string, children: ReactNode[], after: string): ReactNode {
  return (
    <>
      {before}
      {children}
      {after}
    </>
  );
}

/// The address a link opens: an https one with no user or password in it,
/// else none, and the link shows as written.
function target(href: string): URL | null {
  try {
    const url = new URL(href);
    if (url.protocol !== "https:" || url.username !== "" || url.password !== "") {
      return null;
    }
    return url;
  } catch {
    return null;
  }
}

function LinkButton({ url, children }: { url: URL; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="inline cursor-pointer text-foreground underline decoration-muted-foreground underline-offset-4 hover:decoration-foreground"
      >
        {children}
        <ArrowUpRight aria-hidden className="ml-0.5 inline size-3.5 align-text-top" />
      </button>
      <LeaveDialog url={url} open={open} onOpenChange={setOpen} />
    </>
  );
}
