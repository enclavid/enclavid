# The platform's WIT

What a policy and its plugins are built against, and what the platform serves:
`enclavid:host`, `enclavid:host-capture`, `enclavid:host-disclosure`,
`enclavid:host-form`, `enclavid:host-icons`,
`enclavid:host-prompt`, `enclavid:host-session` and `enclavid:policy`.

`enclavid:host` is what every other package uses, so it moves as seldom as
possible: a `use` names an exact version, and a new version of it moves every
package that uses it. A new capability of the host is a package of its own,
`enclavid:host-*`, which nothing else needs to move for.

## Versions

A package's line is its version up to its first number that is not zero:
`0.1` for every `0.1.x`, `1` for every `1.x`. The platform's linker matches an
import by its line, so a component built against `0.1.0` runs on a platform
that serves `0.1.5`.

Within a line a version only adds: interfaces, types, functions, resource
methods. An item once released keeps its shape — its name, a function's
parameters and results, a record's fields, an enum's or a variant's cases —
since components built against it rely on that shape, and the Component Model
matches records, enums and variants exactly. Changing one starts a new line.
Doc comments may change at any time.

An interface a component exports — `enclavid:policy`'s `lifecycle` and
`policy` — gains nothing within a line: the host looks up every function of
it, and a component built before the addition lacks the new one. A new
function there is a new interface.

Every item says which version it is there since, as WASI's do:

```wit
@since(version = 0.1.3)
frames-count: func() -> u32;
```

and its package takes that version in the same change. A `use` needs none: the
type it names says it where it is defined. A new line's items say its first
version: every item of `0.2.0` says `@since(version = 0.2.0)`.

    cargo test -p xtask --test since

checks that every interface, type, function and resource method says it.

## Values and handles

A set of kinds only the platform interprets — icons, texts, disclosure fields
— is handed out as handles its functions mint, so a new kind is a new function
and the line goes on. A type a component reads — a guide, which a plugin checks
frames against, or an event, which a policy matches — is a value, and a new
case or field in it starts a new line. The looks of a form — an action's
style, how options are drawn — are enums all the same: they change seldom, and
a new one starts a new line of `enclavid:host-form`, which moves the policies
that make forms and the plugins whose contracts use it, `enclavid:well-known`
among them — never the policy's contract.

A record a component passes to the host borrows its handles where it only goes
in — a form's texts, icons and fields, a prompt's navigation, a form's errors,
a consent screen's fields and texts — so the component keeps them and may pass
one again. A record that also comes out — returned by a function, as
`enclavid:well-known`'s `media-spec` is — owns its handles, and passing it
gives them away. An action carries a handle the host made from such records —
a prompt, a disclosure — never a record itself.

## Prompts

A policy makes the prompts a round may render in `init`, the round's first
call, before anything of the session reaches it: a capture's by
`enclavid:host-capture`'s `create`, a form's by `enclavid:host-form`'s. `init`
knows no step, so it makes every prompt the policy may render. It is handed an
`on-init-token`, which every function that makes a prompt, a field of one or an
error under a field takes: no other call holds one, and it is spent when
`init` returns, so such a call given it after traps. `init` may draw the
round's random values — a liveness check's guides — read the round's time and
the consumer's props, mint texts and icons, and call plugins, a plugin that
makes prompts taking the token too; what reads the session or the applicant's
material traps there. `handle` then returns one of the prompts in
`action::render`, as `init` made it or filled in with the applicant's answers.
The page shows a prompt on as many screens as it takes: a capture's
instructions, its camera, its review.

A form's fields are made by the `create` of their kind's interface, one
interface for each kind, with the rules the kind takes. Its actions are the
buttons that send it, each with a key and a style. The platform checks every
answer against its field — required, its length, its range, an email's or a
phone's shape — before the policy sees it; a field left empty is checked only
for being required, and any format of its own is the policy's. A form's reply
is `event::form`, a `form-submission`: the key of the action that sent it, and
a `field-value` for each field answered, read with a method for each kind of
value. A `field-value`'s hash, kept in the policy's `state`, brings the answer
back in a later round. What a prompt says is fixed in `init`, its errors too:
for each check of its own that a field may fail, `init` makes a `field-error`
for the form, and `handle`'s `with-errors` shows under the fields the ones it
found failing. `with-values` fills a form in with answers the applicant gave,
in it or in another form of the session. The policy picks the errors and the
answers; it writes neither.

A form's description, a field's description and a capture's instructions take
formatting, a subset of Markdown: bold, italic, links, paragraphs and lists.
Every other text shows as written: titles, labels, buttons, errors, and the
whole consent screen. A link comes from the catalog, which is fixed before the
session, so nothing of the applicant's can be written into it; it goes to an
https address, and before it opens the page tells the applicant what the site
will see, the link itself included. `enclavid:host-prompt` gives the rules.

`enclavid:policy` takes its prompts and their answers from
`enclavid:host-prompt`, a capture's reply from `enclavid:host-capture`, and its
consent screen from `enclavid:host-disclosure`; it never refers to
`enclavid:host-form`:

| What is added | How | A new line |
| --- | --- | --- |
| a kind of prompt | a `create` in its own package, its reply a case `event` has | no; a reply of its own is a new case of `event`, a new line of `enclavid:policy` |
| a kind of field | an interface of `enclavid:host-form` | no |
| a kind of value | a method of `field-value` | no |
| a rule of a kind, or something every field, option, action or form has | a field of its record, in `enclavid:host-form` | of `enclavid:host-form`, and of the plugins that use it |
| a style of an action or of options, or a name the browser autocompletes | a case of its enum, in `enclavid:host-form` | of `enclavid:host-form`, and of the plugins that use it |
| a guide, or something every capture has | a case or a field in `enclavid:host-capture` | of `enclavid:host-capture`, and so of `enclavid:policy` and the plugins that use it |
| something every submission has | a field of `form-submission` | of `enclavid:policy` |
| something every consent screen or its field has | a field of its record, in `enclavid:host-disclosure` | of `enclavid:host-disclosure`, and so of `enclavid:policy` and the plugins that use it |
| a field of `navigation` or `calendar-date` | a field of the record | of `enclavid:host-prompt`, and so of every package that uses it: `enclavid:policy`, `enclavid:host-capture`, `enclavid:host-form` |

The consent screen is the one thing `handle` makes: its fields carry the
session's values. `enclavid:host-disclosure`'s `create` makes it from a
`disclosure-spec`, as a form is made from its `form-spec`, and it goes out as
`action::disclose`, which the platform draws as its own and seals to the
consumer only on the applicant's accept.
