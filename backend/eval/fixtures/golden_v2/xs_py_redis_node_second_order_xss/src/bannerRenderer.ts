export function renderBannerDocument(bannerHtml: string): string {
  return `<!doctype html>
<html>
  <body>
    <section id="featured-banner">${bannerHtml}</section>
  </body>
</html>`;
}
