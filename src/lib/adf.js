// Atlassian Document Format helpers: extract plain text, build a doc.

const BLOCK_TYPES = new Set([
  'paragraph', 'heading', 'listItem', 'blockquote', 'codeBlock',
  'tableRow', 'tableCell', 'tableHeader', 'panel', 'expand',
]);

export function adfToText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  let out = '';
  if (node.type === 'text') out += node.text ?? '';
  if (node.type === 'hardBreak') out += '\n';
  if (node.type === 'mention') out += node.attrs?.text ?? '';
  if (node.type === 'inlineCard' || node.type === 'blockCard') {
    out += node.attrs?.url ?? '';
  }
  for (const child of node.content ?? []) out += adfToText(child);
  if (BLOCK_TYPES.has(node.type)) out += '\n';
  return out;
}

export function textToAdf(text) {
  const paragraphs = String(text ?? '')
    .split(/\n{2,}/)
    .map((p) => p.trim())
    .filter(Boolean);
  return {
    type: 'doc',
    version: 1,
    content: (paragraphs.length ? paragraphs : ['']).map((p) => ({
      type: 'paragraph',
      content: p ? [{ type: 'text', text: p }] : [],
    })),
  };
}
