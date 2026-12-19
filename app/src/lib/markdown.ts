/** Tiny, safe Markdown subset for notes. All input is HTML-escaped first; only our own tags are emitted.
 *  Supports: # headings, **bold**, *italic*, `code`, - / 1. lists, > quotes, links shown as text. */
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

// Lengths are capped so that a long line of unmatched markers cannot freeze the window.
const format = (s: string) =>
  esc(s)
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/(^|[^*])\*([^*\s][^*]*)\*/g, '$1<em>$2</em>')
    .replace(/\[([^[\]]{1,500})\]\([^)]{1,2000}\)/g, '<span class="md-link">$1</span>');

/** Code spans are split off first: their contents are shown exactly as typed. */
const inline = (s: string) =>
  s.split(/`([^`]+)`/).map((part, i) => (i % 2 ? `<code>${esc(part)}</code>` : format(part))).join('');

export function renderMarkdown(src: string): string {
  const out: string[] = [];
  let list: 'ul' | 'ol' | null = null;
  let n = 0; // number of the last item in the open numbered list
  const close = () => { if (list) { out.push(`</${list}>`); list = null; } };
  for (const raw of src.split(/\r?\n/)) {
    const line = raw.trimEnd();
    let m: RegExpMatchArray | null;
    if ((m = line.match(/^(#{1,3})\s+(.*)$/))) { close(); out.push(`<h${m[1].length + 3}>${inline(m[2])}</h${m[1].length + 3}>`); }
    else if ((m = line.match(/^\s*[-*]\s+(.*)$/))) { if (list !== 'ul') { close(); out.push('<ul>'); list = 'ul'; } out.push(`<li>${inline(m[1])}</li>`); }
    else if ((m = line.match(/^\s*(\d+)[.)]\s+(.*)$/)) && (m[1] === '1' || (list === 'ol' && m[1] === String(n + 1)))) { if (list !== 'ol') { close(); out.push('<ol>'); list = 'ol'; n = 0; } n++; out.push(`<li>${inline(m[2])}</li>`); } // any other number would be shown renumbered, so it stays plain text
    else if ((m = line.match(/^>\s?(.*)$/))) { close(); out.push(`<blockquote>${inline(m[1])}</blockquote>`); }
    else if (!line.trim()) { close(); out.push('<div class="md-gap"></div>'); }
    else { close(); out.push(`<p>${inline(line)}</p>`); }
  }
  close();
  return out.join('');
}
