# Zweb consumer site

Run `bun run site` from the repository root to build a preview on <http://localhost:4181/>. Set `SITE_PORT` to select a different port. Restart after editing. The static site runs independently of the wallet and local services.

Run `bun run build:site` for the static output in `apps/site/dist`. The build uses Bun 1.4.5, bundles `src/main.ts` as `app.js`, copies `src/style.css` and `index.html`, and includes the assets from `public`. Keep links relative so the site works at a project subpath. Everything under `public` is intended for public distribution.

## Publishing

Select **GitHub Actions** as the source in **Settings → Pages**. The [Pages workflow](../../.github/workflows/pages.yml) builds every push to `main` and uploads only the generated site. To republish, select **Actions → Publish Zweb site → Run workflow** on `main`. The deployment job reports the final URL. The build has read-only repository access and the deploy job has permission to publish the artifact.

See [GitHub’s custom Pages workflow documentation](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages) for deployment permissions and environment setup.
