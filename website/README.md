# Ghostunnel Website

This directory contains the [Hugo](https://gohugo.io/) source for the
Ghostunnel project website.

## Prerequisites

Install Hugo. CI pins the version in `.github/workflows/website.yml`; use that
version or newer locally (the extended edition no longer exists since 0.170.0):

```bash
# macOS
brew install hugo

# Linux (snap)
snap install hugo

# From source
go install github.com/gohugoio/hugo@latest
```

## Local Development

From the repository root:

```bash
go tool mage website:serve
```

This builds the site, indexes it for search with Pagefind (needs `npx`, i.e.
Node.js), then starts a local Hugo server at http://localhost:1313/ with live
reload.

The server listens on localhost only. To check the site from another device,
such as a phone on the same network, bind it to all interfaces and open
`http://<your-ip>:1313/` on the device:

```bash
GHOSTUNNEL_WEBSITE_BIND=0.0.0.0 go tool mage website:serve
```

## Building

```bash
go tool mage website:build
```

This generates the contributors page and builds the site into `website/public/`.

## Available Mage Targets

```bash
go tool mage website:contrib   # Generate contributors page from git history
go tool mage website:build     # Generate contributors + build Hugo site
go tool mage website:serve     # Build site + search index, start dev server
```

## Content

The site pulls content from existing repository files via Hugo module mounts:

- **Homepage**: `website/content/_index.md`
- **Documentation**: `docs/` directory (mounted into the site automatically)
- **Releases**: `releases/` directory (mounted into the site automatically)
- **Contributors**: Generated at build time from Git history (not checked in)

To add or edit documentation, modify the files in `docs/` directly. To add a
new release, add a Markdown file to `releases/` with the appropriate YAML
frontmatter (see existing files for the format).

## Documentation Versions

The site carries the documentation of every minor release since the website
launched (v1.10), plus the upcoming release while it is being prepared. A
version picker in the docs sidebar switches between them, staying on the same
page where the other version has it.

| Version | Built from | Served at |
|---------|------------|-----------|
| Latest stable release | `docs/` in the working tree, unreleased content hidden | `/docs/`, and `/vX.Y/docs/` through redirects |
| Older minor releases | `docs/` as of the tag of their newest patch release | `/vX.Y/docs/` |
| Upcoming release | `docs/` in the working tree, unreleased content included | `/vX.Y/docs/` |

So `/docs/...` always shows the latest stable release, while `/vX.Y/docs/...`
is a permanent link to a specific version. Release notes, release candidates
in particular, should link to their own version, e.g.
`https://ghostunnel.dev/v1.12/docs/networking/timeouts/`.

The versions are worked out from `releases/`: the newest non-prerelease is the
latest release, and the upcoming release is the newest release candidate or
`since` version (see below) that is newer than it. Older releases are read from
their git tags, so the build needs the tags fetched (the website workflow
checks out the full history).

Only the latest documentation is in the search index and open to search
engines; the other versions carry a `noindex` robots tag and a notice linking
to the latest version. A page that exists only in the upcoming release
redirects from its `/docs/` URL to the upcoming version.

## Unreleased Documentation

Documentation for a feature that has not shipped yet is kept out of the latest
documentation until the release that ships it, so that master can carry the
docs alongside the code. It appears in the upcoming release's documentation
instead.

Pages declare the release they belong to with a `since` field in their front
matter:

```yaml
---
title: Software Bill of Materials
since: v1.12.0
---
```

For a paragraph on a page that is otherwise released, use the `since`
shortcode instead. Note the `{{%` delimiters, which keep the enclosed Markdown
part of the surrounding page:

```markdown
{{% since "v1.12.0" %}}
Every published image carries an SBOM attestation.
{{% /since %}}
```

Both are compared against the newest non-prerelease version in `releases/`, so
nothing has to be flipped by hand: adding `releases/v1.12.0.md` for the release
makes the pages and paragraphs gated on `v1.12.0` part of the latest
documentation on the next build.

An unreleased page is dropped from the latest documentation entirely, so
anything there that links to it has to be gated too, otherwise the link check
in the website workflow fails on the dangling link. Such a link also has to be
a plain relative link rather than the usual `ref` shortcode, because `ref`
resolves at build time and fails on a page that is not in the build.

To review unreleased documentation locally, either open the upcoming version
in a full build, or serve the latest version with it included:

```bash
GHOSTUNNEL_DOCS_PREVIEW=1 go tool mage website:serve
```

`website:build` prints the pages it hides on every run, and generates the Hugo
config overlays `website/hugo.generated*.json` (not checked in) that pass the
version information to Hugo. Build the site through mage rather than calling
`hugo` directly, or those files will be stale or missing. `website:serve` only
serves the latest version; the other versions are in `website/public/` after a
build.

## Deployment

The site is automatically deployed to GitHub Pages via the
`.github/workflows/website.yml` workflow on push to `master`. The workflow
triggers when changes are made to `website/`, `docs/`, or `releases/`.
The contributors page is generated fresh during each build.
