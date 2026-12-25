export function sanitizeArchiveFilenameHeader(rawName: string): string {
  const leaf = rawName.split(/[/\\]/).pop() ?? ''
  let ascii = ''
  for (let i = 0; i < leaf.length; i += 1) {
    const code = leaf.charCodeAt(i)
    if (code >= 0x20 && code <= 0x7e && leaf[i] !== '/' && leaf[i] !== '\\') {
      ascii += leaf[i]
    }
  }
  const clean = ascii.trim().slice(0, 128)
  if (!clean || clean === '.' || clean === '..') return 'uploaded-archive.zip'
  const stem = clean.toLowerCase().endsWith('.zip') ? clean.slice(0, -4) : clean
  if (!stem.replace(/[. ]/g, '')) return 'uploaded-archive.zip'
  return clean
}
