/**
 * Unified & Side-by-Side Diff Renderer for ClauseFork v2.0.
 */

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderUnifiedDiff(container, diffText) {
  if (!diffText || !diffText.trim()) {
    container.innerHTML = `<div class="diff-box" style="padding:16px;color:var(--ink-muted);">No diff content available for this attempt.</div>`;
    return;
  }
  const lines = diffText.replace(/\r\n/g, "\n").split("\n");
  const rows = lines
    .map((line, i) => {
      let cls = "";
      if (line.startsWith("@@")) cls = "hunk";
      else if (line.startsWith("+") && !line.startsWith("+++")) cls = "add";
      else if (line.startsWith("-") && !line.startsWith("---")) cls = "del";
      return `<div class="diff-line ${cls}"><span class="diff-ln">${i + 1}</span><span>${esc(line)}</span></div>`;
    })
    .join("");
  container.innerHTML = `<div class="diff-box">${rows}</div>`;
}

export function renderSideBySideDiff(container, diffText) {
  if (!diffText || !diffText.trim()) {
    container.innerHTML = `<div class="diff-box" style="padding:16px;color:var(--ink-muted);">No diff content available for this attempt.</div>`;
    return;
  }
  const lines = diffText.replace(/\r\n/g, "\n").split("\n");
  const cells = [];
  for (const line of lines) {
    if (line.startsWith("---") || line.startsWith("+++") || line.startsWith("@@")) {
      cells.push(
        `<div class="diff-sbs-cell left" style="background:var(--bg-inset);color:var(--ink-secondary);">${esc(line)}</div>` +
          `<div class="diff-sbs-cell" style="background:var(--bg-inset);color:var(--ink-secondary);">${esc(line)}</div>`
      );
    } else if (line.startsWith("-")) {
      cells.push(
        `<div class="diff-sbs-cell left del">${esc(line)}</div>` +
          `<div class="diff-sbs-cell"></div>`
      );
    } else if (line.startsWith("+")) {
      cells.push(
        `<div class="diff-sbs-cell left"></div>` +
          `<div class="diff-sbs-cell add">${esc(line)}</div>`
      );
    } else {
      cells.push(
        `<div class="diff-sbs-cell left">${esc(line)}</div>` +
          `<div class="diff-sbs-cell">${esc(line)}</div>`
      );
    }
  }
  container.innerHTML = `<div class="diff-sbs">${cells.join("")}</div>`;
}