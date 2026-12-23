export interface TextSegment {
  kind: 'plain' | 'token' | 'surface';
  text: string;
}

const TOKEN_RE =
  /\[(\\*)(PER|SSN|CLM|DOB|PHN|EMAIL|ADDR|BANK|MED)_([0-9]{2,})\]/g;

export function tokenizeHighlightSegments(text: string): TextSegment[] {
  const segments: TextSegment[] = [];
  let cursor = 0;
  TOKEN_RE.lastIndex = 0;
  let match: RegExpExecArray | null = TOKEN_RE.exec(text);
  while (match !== null) {
    if (match.index > cursor) {
      segments.push({ kind: 'plain', text: text.slice(cursor, match.index) });
    }
    segments.push({ kind: 'token', text: match[0] });
    cursor = match.index + match[0].length;
    match = TOKEN_RE.exec(text);
  }
  if (cursor < text.length) {
    segments.push({ kind: 'plain', text: text.slice(cursor) });
  }
  return segments.length > 0 ? segments : [{ kind: 'plain', text }];
}

export function sliceSurfaceSegments(
  text: string,
  surfaces: ReadonlyArray<string>,
): TextSegment[] {
  const unique = [...new Set(surfaces.filter((s) => s.length > 0))].sort(
    (a, b) => b.length - a.length,
  );
  if (unique.length === 0) {
    return [{ kind: 'plain', text }];
  }
  const hits: Array<{ start: number; end: number }> = [];
  for (const surf of unique) {
    let from = 0;
    while (from < text.length) {
      const idx = text.indexOf(surf, from);
      if (idx < 0) break;
      const end = idx + surf.length;
      const overlaps = hits.some((h) => idx < h.end && end > h.start);
      if (!overlaps) {
        hits.push({ start: idx, end });
      }
      from = idx + 1;
    }
  }
  hits.sort((a, b) => a.start - b.start);
  const out: TextSegment[] = [];
  let cursor = 0;
  for (const h of hits) {
    if (h.start > cursor) {
      out.push({ kind: 'plain', text: text.slice(cursor, h.start) });
    }
    out.push({ kind: 'surface', text: text.slice(h.start, h.end) });
    cursor = h.end;
  }
  if (cursor < text.length) {
    out.push({ kind: 'plain', text: text.slice(cursor) });
  }
  return out.length > 0 ? out : [{ kind: 'plain', text }];
}
