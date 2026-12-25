import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { sanitizeArchiveFilenameHeader } from './sanitize.ts'

describe('sanitizeArchiveFilenameHeader (STUDIO-029)', () => {
  it('strips traversal paths and backslashes', () => {
    assert.equal(sanitizeArchiveFilenameHeader('../../evil\\demo.zip'), 'demo.zip')
    assert.equal(sanitizeArchiveFilenameHeader('C:\\tmp\\pkg.zip'), 'pkg.zip')
  })

  it('falls back to uploaded-archive.zip for empty or dot-only names', () => {
    assert.equal(sanitizeArchiveFilenameHeader(''), 'uploaded-archive.zip')
    assert.equal(sanitizeArchiveFilenameHeader('.zip'), 'uploaded-archive.zip')
    assert.equal(sanitizeArchiveFilenameHeader('...zip'), 'uploaded-archive.zip')
    assert.equal(sanitizeArchiveFilenameHeader('..'), 'uploaded-archive.zip')
  })

  it('strips non-ASCII bytes and enforces 128-char cap', () => {
    assert.equal(sanitizeArchiveFilenameHeader('ünîçödé.zip'), 'nd.zip')
    const longName = `${'a'.repeat(200)}.zip`
    assert.equal(sanitizeArchiveFilenameHeader(longName).length, 128)
  })
})
