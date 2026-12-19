/** RFC 4180 CSV parser: quoted fields, escaped quotes, commas and newlines inside quotes, CRLF, BOM.
 *  A quote only opens a quoted field at the start of a cell; elsewhere it is ordinary text. */
export function parseCSV(text: string, delim = ','): string[][] {
  const s = text.replace(/^﻿/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let q = false;
  let closed = false; // just after a closing quote: padding before the delimiter is not data
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '"') {
        if (s[i + 1] === '"') { cell += '"'; i++; }
        else { q = false; closed = true; }
      } else cell += c;
    } else if (c === delim) { row.push(cell); cell = ''; closed = false; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++;
      row.push(cell); rows.push(row); row = []; cell = ''; closed = false;
    } else if (c === '"' && !closed && cell.trim() === '') { q = true; cell = ''; }
    else if (!closed || (c !== ' ' && c !== '\t')) cell += c;
  }
  if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
  return rows.filter(r => r.some(c => c.trim() !== ''));
}

/** Removes the apostrophe toCSV puts in front of formula-like values. */
export const unguard = (s: string) => s.replace(/^'(?='*[=+\-@\t\r])/, '');

/** guard = false writes every value exactly as it is, for programs that do not run formulas. */
export function toCSV(rows: string[][], guard = true): string {
  const esc = (v: string) => {
    let s = v ?? '';
    // Stop spreadsheet apps from executing cell contents as formulas. Values that already look
    // guarded get one more apostrophe, so unguard() always gives back exactly the original.
    if (guard && /^'*[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]|^\s|\s$/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return rows.map(r => r.map(esc).join(',')).join('\r\n') + '\r\n';
}
