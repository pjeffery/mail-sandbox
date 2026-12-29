/**
 * Convert hostile email HTML into a separate preview document.
 *
 * Three defenses work together: an allowlist removes dangerous markup, a Content
 * Security Policy (CSP) blocks active/remote content, and React embeds the result in
 * an iframe with an empty sandbox attribute. Do not inject this into the app DOM.
 */
import sanitize from "sanitize-html";
// CSP and iframe sandbox are independent of sanitization. Links are inert.
export const previewCsp =
  "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; sandbox";
/**
 * Produce a full HTML document for an authorized message. cids maps Content-ID values
 * to data URLs built from that message's captured raster attachments by the API.
 * This function never reads files or fetches URLs; it only transforms supplied strings.
 */
export function safeHtml(html: string, cids: Map<string, string> = new Map()) {
  const clean = sanitize(html, {
    allowedTags: [
      "html",
      "head",
      "body",
      "title",
      "style",
      "p",
      "div",
      "span",
      "br",
      "hr",
      "strong",
      "b",
      "em",
      "i",
      "u",
      "s",
      "h1",
      "h2",
      "h3",
      "h4",
      "h5",
      "h6",
      "blockquote",
      "pre",
      "code",
      "ul",
      "ol",
      "li",
      "table",
      "thead",
      "tbody",
      "tfoot",
      "tr",
      "td",
      "th",
      "img",
      "a",
      "center",
      "font",
    ],
    // Keep common email layout attributes, but omit events (onclick, onerror),
    // link href/target, forms, scripts, frames and anything that can navigate the app.
    allowedAttributes: {
      "*": ["style", "class", "dir", "lang"],
      // A missing CID or remote image becomes an empty src. Existing data images
      // are limited to raster formats; SVG is excluded because it can contain active content.
      img: ["src", "alt", "width", "height"],
      td: [
        "colspan",
        "rowspan",
        "width",
        "height",
        "align",
        "valign",
        "bgcolor",
      ],
      table: [
        "width",
        "cellpadding",
        "cellspacing",
        "border",
        "align",
        "bgcolor",
      ],
      font: ["color", "face", "size"],
    },
    allowedSchemes: ["data"],
    allowedSchemesByTag: { img: ["data"] },
    allowProtocolRelative: false,
    // Permit the explicitly allowlisted style element for email layouts. Styles
    // can contain resource URLs, so CSP must continue blocking remote loads/imports.
    allowVulnerableTags: true,
    transformTags: {
      img: (_tag, attrs) => {
        const src = attrs.src ?? "";
        const local = src.startsWith("cid:")
          ? cids.get(src.slice(4).replace(/^<|>$/g, ""))
          : undefined;
        return {
          tagName: "img",
          attribs: {
            ...attrs,
            src:
              local ??
              (/^data:image\/(png|jpeg|gif|webp);base64,/i.test(src)
                ? src
                : ""),
          },
        };
      },
    },
  });
  return `<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="${previewCsp}"><meta name="referrer" content="no-referrer"></head><body>${clean}</body></html>`;
}
