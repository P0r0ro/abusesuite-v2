// navigator.clipboard only exists in secure contexts (HTTPS or localhost). On
// plain HTTP (EDGE_MODE=http, e.g. an mDNS .local name) fall back to execCommand.

function execCopy(fill: (el: HTMLElement) => void): boolean {
  const el = document.createElement("div");
  el.contentEditable = "true";
  el.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0;white-space:pre";
  fill(el);
  document.body.appendChild(el);
  const sel = window.getSelection();
  const range = document.createRange();
  range.selectNodeContents(el);
  sel?.removeAllRanges();
  sel?.addRange(range);
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } finally {
    sel?.removeAllRanges();
    el.remove();
  }
  return ok;
}

export async function copyText(text: string): Promise<void> {
  if (window.isSecureContext && navigator.clipboard?.writeText) {
    return navigator.clipboard.writeText(text);
  }
  if (!execCopy((el) => (el.textContent = text))) throw new Error("copy failed");
}

/** Copies rich HTML (with a plain-text alternative) so it pastes formatted. */
export async function copyHtml(html: string, plain: string): Promise<void> {
  if (window.isSecureContext && navigator.clipboard?.write && typeof ClipboardItem !== "undefined") {
    return navigator.clipboard.write([
      new ClipboardItem({
        "text/html": new Blob([html], { type: "text/html" }),
        "text/plain": new Blob([plain], { type: "text/plain" }),
      }),
    ]);
  }
  if (!execCopy((el) => (el.innerHTML = html))) throw new Error("copy failed");
}
