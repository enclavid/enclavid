# create-enclavid

Start an enclavid policy from one of its templates:

```
npm create enclavid@latest my-policy
```

It asks for the template; `-- --template <name>` names it instead. `pnpm
create enclavid`, `yarn create enclavid` and `bun create enclavid` do the same.

The templates are those of the release this package is: each names the
versions of the SDK and the WIT released with it. The project gets the
template's files, its `README.md` on how to build and push it, and
`AGENTS.md` on how a policy works and how to change one.

The project's `npm install` brings the `enclavid` CLI its build runs,
`@enclavid/cli`, built for macOS and Linux, then fetches the WIT it builds
against with [wkg](https://github.com/bytecodealliance/wasm-pkg-tools/releases)
0.16.3 or later, which it needs on the path.

wkg finds enclavid's packages through `enclavid.com`, so the project is made
with the namespace `enclavid` mapped to it in wkg's config —
`~/.config/wasm-pkg/config.toml`, `%APPDATA%\wasm-pkg\config.toml` on Windows,
or the file `WKG_CONFIG_FILE` names — where it maps to nothing yet. wkg reads
the file `WKG_CONFIG_FILE` names alone, without the registry it gives `wasi` by
itself, so that file also gets `wasi` mapped to `wasi.dev`, where it maps
`wasi` to nothing and names no default registry. The rest of the file stays
as it is written; a file the lines cannot be added to is left alone, and the
command says what to add.

## In this repository

`npm pack` copies the templates in `templates/typescript/` into the package
before packing, as committed: it refuses a templates tree with changes git
does not hold, so nothing that only lies beside them is published. `npm
test` builds and tests the package.
