# 0xdead-babe.github.io

Personal writing and work site based on [Astro Cactus](https://github.com/chrismwilliams/astro-theme-cactus) (MIT license). The site uses a dark first teal palette and keeps the Bugv CTF writeup at `/posts/bugv-ctf/`. The original `/bugvctf.html` URL redirects there.

The animated sleeping cat and cat favicon use existing artwork from [Desktop-Cat](https://github.com/1ilit/Desktop-Cat) by day, under its MIT license. The license notice is in `public/cat/LICENSE`.

## Local preview

Use Node 24, then run:

```sh
npm install
npm run dev
```

Open the URL printed by Astro. For a production preview, run `npm run build` and `npm run preview`.

## Publishing

The workflow in `.github/workflows/deploy.yml` builds and deploys on pushes to `main`. In the repository's **Settings → Pages**, set **Source** to **GitHub Actions** once. Astro's `site` URL is configured for the root `0xdead-babe.github.io` domain.

## Writing

Add a Markdown or MDX file to `content/posts/`. For example:

```yaml
---
title: "A useful post title"
description: "A short summary of the article for the blog index and search results."
publishDate: 2026-12-02
tags: [engineering, systems]
---
```

Posts appear on the Blog and Archive pages automatically. Tags create topic pages. Put article images in `public/images/` and reference them as `/images/name.png`.

## Work

Add a Markdown file to `content/projects/` with `title`, `summary`, and `date` front matter. An optional `url` can point to the source or a demo. Projects appear on the Work page, linked from Home.
