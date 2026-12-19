/**
 * scanboard's icon: websolute's cyan disc (#01C0F6, its GitHub avatar) with a white shield holding rising bars, a
 * board of security findings, drawn at the weight of the avatar's "w". docs/icon.svg is this file's copy (a test keeps
 * them the same), for the README and the GitHub social preview (docs/social-preview.html).
 */
export const ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <title>scanboard</title>
  <circle cx="256" cy="256" r="256" fill="#01C0F6"/>
  <g fill="none" stroke="#fff" stroke-linecap="round" stroke-linejoin="round">
    <path stroke-width="40" d="M256 118 366 154V250C366 324 318 370 256 398 194 370 146 324 146 250V154Z"/>
    <path stroke-width="34" d="M208 306V276M256 306V238M304 306V204"/>
  </g>
</svg>
`;

/** The icon as a data: URL, for an HTML page's favicon. */
export const ICON_DATA_URL = `data:image/svg+xml;base64,${Buffer.from(ICON_SVG).toString('base64')}`;

/**
 * scanboard's mark at the top of a page (the report, the assessment): the icon, inline (the page is one file and its
 * CSP takes data: images only), and the name beside it, so the image needs no text of its own. Each page's style has
 * a `.brand` rule.
 */
export const BRAND_HTML = `<p class="brand"><img src="${ICON_DATA_URL}" alt="" width="28" height="28"><span>scanboard</span></p>`;
