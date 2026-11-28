import { describe, expect, it, vi } from 'vitest'

import {
  makeDirectoryEntry,
  makeDropData,
  makeFileEntry,
  makeFileWithPath,
  makeUnreadableDirectoryEntry,
} from '../__tests__/folderEntries'
import {
  collectDroppedFolderCandidates,
  getDroppedFolderItems,
  getFolderPickerCandidates,
  planFolderUpload,
  secureFilename,
  storedFilename,
  type FolderUploadCandidate,
} from './folderUpload'

/** Inputs and outputs of `werkzeug.utils.secure_filename` from Werkzeug 3.1.3 on POSIX, as in the backend image */
const WERKZEUG_SECURE_FILENAME_CASES: Array<[string, string]> = [
  ['r1 core.cfg', 'r1_core.cfg'],
  ['r1_core.cfg', 'r1_core.cfg'],
  ['_r1.cfg', 'r1.cfg'],
  ['r1.cfg', 'r1.cfg'],
  ['\u{6771}\u{4eac}_core01.cfg', 'core01.cfg'],
  ['\u{5927}\u{962a}_core01.cfg', 'core01.cfg'],
  ['\u{6771}\u{4eac}.cfg', 'cfg'],
  ['My cool movie.mov', 'My_cool_movie.mov'],
  ['../../../etc/passwd', 'etc_passwd'],
  ['i contain cool \u{fc}ml\u{e4}uts.txt', 'i_contain_cool_umlauts.txt'],
  ['caf\u{e9}.cfg', 'cafe.cfg'],
  ['cafe\u{301}.cfg', 'cafe.cfg'],
  ['\u{fb01}le.cfg', 'file.cfg'],
  ['\u{ff32}\u{ff11}.cfg', 'R1.cfg'],
  ['a\u{3000}b.cfg', 'a_b.cfg'],
  ['a\u{a0}b.cfg', 'a_b.cfg'],
  ['a\\b.cfg', 'ab.cfg'],
  ['a/b.cfg', 'a_b.cfg'],
  ['  lead and  trail  .cfg', 'lead_and_trail_.cfg'],
  ['tab\there.cfg', 'tab_here.cfg'],
  ['line\nbreak.cfg', 'line_break.cfg'],
  ['x\u001cy.cfg', 'x_y.cfg'],
  ['x\u001fy.cfg', 'x_y.cfg'],
  ['x\u0000y.cfg', 'xy.cfg'],
  ['r1 (copy).cfg', 'r1_copy.cfg'],
  ['semi;colon&amp.cfg', 'semicolonamp.cfg'],
  ['.hidden.cfg', 'hidden.cfg'],
  ['__init__.cfg', 'init__.cfg'],
  ['r1.cfg.', 'r1.cfg'],
  ['r-1.CFG', 'r-1.CFG'],
  ['\u{1f600}r1.cfg', 'r1.cfg'],
  ['...', ''],
  ['', ''],
]

describe('secureFilename', () => {
  it.each(WERKZEUG_SECURE_FILENAME_CASES)('stores %j as %j like Werkzeug', (input, expected) => {
    expect(secureFilename(input)).toBe(expected)
  })
})

/**
 * Names sent as browsers encode them, parsed by Werkzeug 3.1.3 `parse_form_data` and passed through `secure_filename`
 * in the backend image
 */
const WERKZEUG_STORED_FILENAME_CASES: Array<[string, string]> = [
  ['r1%22.cfg', 'r1.cfg'],
  ['r122.cfg', 'r122.cfg'],
  ['a"b.cfg', 'ab.cfg'],
  ['a " b.cfg', 'a__b.cfg'],
  ['%2"2.cfg', '22.cfg'],
  ['%%22.cfg', 'cfg'],
  ['%22%22.cfg', 'cfg'],
  ['"%22.cfg', 'cfg'],
  ['a\\b.cfg', 'ab.cfg'],
  ['a\\\\b.cfg', 'ab.cfg'],
  ['a \\ b.cfg', 'a__b.cfg'],
  ['a\\"b.cfg', 'ab.cfg'],
  ['line\nbreak.cfg', 'line0Abreak.cfg'],
  ['line\rbreak.cfg', 'line0Dbreak.cfg'],
  ['a\r\nb.cfg', 'a0D0Ab.cfg'],
]

describe('storedFilename', () => {
  it.each(WERKZEUG_STORED_FILENAME_CASES)('predicts that %j is stored as %j', (input, expected) => {
    expect(storedFilename(input)).toBe(expected)
  })
})

const candidate = (relativePath: string): FolderUploadCandidate => {
  const name = relativePath.split('/').pop() ?? relativePath
  return { file: new File(['x'], name), relativePath }
}

const fileNames = (files: File[]) => files.map((file) => file.name)

describe('planFolderUpload', () => {
  it('keeps .cfg, .conf, .txt and .log files in any case, including files in sub-folders', () => {
    const plan = planFolderUpload(
      ['root/r1.cfg', 'root/R2.CFG', 'root/site/r3.conf', 'root/site/a/b/notes.txt', 'root/show.Log'].map(candidate)
    )

    expect(plan).toEqual({ status: 'ready', files: expect.any(Array), skippedCount: 0 })
    expect(plan.status === 'ready' && fileNames(plan.files)).toEqual(['r1.cfg', 'R2.CFG', 'r3.conf', 'notes.txt', 'show.Log'])
  })

  it('skips other extensions, hidden files and files in hidden sub-folders, and counts them', () => {
    const plan = planFolderUpload(
      [
        'root/r1.cfg',
        'root/r1.cfg.bak',
        'root/README',
        'root/diagram.png',
        'root/.hidden.cfg',
        'root/._r1.cfg',
        'root/.git/config.txt',
        'root/site/.svn/deep/r9.cfg',
        'root/site/r2.cfg',
      ].map(candidate)
    )

    expect(plan.status).toBe('ready')
    expect(plan.status === 'ready' && fileNames(plan.files)).toEqual(['r1.cfg', 'r2.cfg'])
    expect(plan.skippedCount).toBe(7)
  })

  it('does not treat the chosen folder itself as a hidden folder', () => {
    const plan = planFolderUpload(['.configs/r1.cfg', '.configs/.cache/r2.cfg'].map(candidate))

    expect(plan.status === 'ready' && fileNames(plan.files)).toEqual(['r1.cfg'])
    expect(plan.skippedCount).toBe(1)
  })

  it('reports kept files that share a name, sorted, and returns no files to send', () => {
    const plan = planFolderUpload(
      ['root/a/r10.cfg', 'root/b/r10.cfg', 'root/a/r2.cfg', 'root/b/r2.cfg', 'root/c/r2.cfg', 'root/r3.cfg', 'root/a/r3.bak'].map(
        candidate
      )
    )

    expect(plan).toEqual({ status: 'duplicates', duplicateNames: ['r2.cfg', 'r10.cfg'], skippedCount: 1 })
  })

  it('reports files whose names differ but would be stored under the same name, by their original names', () => {
    const plan = planFolderUpload(
      [
        'root/a/r1 core.cfg',
        'root/b/r1_core.cfg',
        'root/a/_r1.cfg',
        'root/b/r1.cfg',
        'root/tokyo/\u{6771}\u{4eac}_core01.cfg',
        'root/osaka/\u{5927}\u{962a}_core01.cfg',
        'root/r2.cfg',
      ].map(candidate)
    )

    expect(plan.status).toBe('duplicates')
    expect(plan.status === 'duplicates' && [...plan.duplicateNames].sort()).toEqual(
      ['r1 core.cfg', 'r1_core.cfg', '_r1.cfg', 'r1.cfg', '\u{6771}\u{4eac}_core01.cfg', '\u{5927}\u{962a}_core01.cfg'].sort()
    )
  })

  it('lists the names of each stored name together, ordered by stored name, and each original name once', () => {
    const plan = planFolderUpload(['root/a/r10.cfg', 'root/b/_r10.cfg', 'root/a/r2.cfg', 'root/b/r2.cfg'].map(candidate))

    expect(plan).toEqual({ status: 'duplicates', duplicateNames: ['r2.cfg', '_r10.cfg', 'r10.cfg'], skippedCount: 0 })
  })

  it('compares a name with a line feed as the browser sends it, with the line feed escaped as %0A', () => {
    const escapedClash = planFolderUpload(['root/x/a\nb.cfg', 'root/y/a0Ab.cfg'].map(candidate))
    const spaceLike = planFolderUpload(['root/a\nb.cfg', 'root/a_b.cfg'].map(candidate))

    expect(escapedClash.status === 'duplicates' && [...escapedClash.duplicateNames].sort()).toEqual(['a\nb.cfg', 'a0Ab.cfg'].sort())
    expect(spaceLike.status === 'ready' && fileNames(spaceLike.files)).toEqual(['a\nb.cfg', 'a_b.cfg'])
  })

  it('compares a name with a carriage return as the browser sends it, with the carriage return escaped as %0D', () => {
    const escapedClash = planFolderUpload(['root/x/a\rb.cfg', 'root/y/a0Db.cfg'].map(candidate))
    const spaceLike = planFolderUpload(['root/a\rb.cfg', 'root/a_b.cfg'].map(candidate))

    expect(escapedClash.status === 'duplicates' && [...escapedClash.duplicateNames].sort()).toEqual(['a\rb.cfg', 'a0Db.cfg'].sort())
    expect(spaceLike.status === 'ready' && fileNames(spaceLike.files)).toEqual(['a\rb.cfg', 'a_b.cfg'])
  })

  it('compares a name with a literal %22 as Werkzeug decodes it, as a removed quote', () => {
    const decodedClash = planFolderUpload(['root/site-a/r1%22.cfg', 'root/site-b/r1.cfg'].map(candidate))
    const digitsLike = planFolderUpload(['root/r1%22.cfg', 'root/r122.cfg'].map(candidate))

    expect(decodedClash.status === 'duplicates' && [...decodedClash.duplicateNames].sort()).toEqual(['r1%22.cfg', 'r1.cfg'].sort())
    expect(digitsLike.status === 'ready' && fileNames(digitsLike.files)).toEqual(['r1%22.cfg', 'r122.cfg'])
  })

  it('does not report a skipped file as a duplicate of a kept file', () => {
    const plan = planFolderUpload(['root/r1.cfg', 'root/.git/r1.cfg'].map(candidate))

    expect(plan.status === 'ready' && fileNames(plan.files)).toEqual(['r1.cfg'])
  })

  it('reports an empty plan when nothing is left to send', () => {
    expect(planFolderUpload(['root/.env.txt', 'root/image.png'].map(candidate))).toEqual({ status: 'empty', skippedCount: 2 })
    expect(planFolderUpload([])).toEqual({ status: 'empty', skippedCount: 0 })
  })
})

describe('getFolderPickerCandidates', () => {
  it('uses the relative path of each chosen file, or its name when the browser gives none', () => {
    const nested = makeFileWithPath('r1.cfg', 'configs/site/r1.cfg')
    const plain = new File(['x'], 'r2.cfg')

    expect(getFolderPickerCandidates([nested, plain]).map((entry) => entry.relativePath)).toEqual([
      'configs/site/r1.cfg',
      'r2.cfg',
    ])
  })
})

describe('getDroppedFolderItems', () => {
  it('returns null when no dropped item is a directory', () => {
    const file = new File(['x'], 'r1.cfg')
    const dataTransfer = makeDropData([makeFileEntry(file)], [file]) as unknown as DataTransfer

    expect(getDroppedFolderItems(dataTransfer)).toBeNull()
  })

  it('returns null when the browser gives no items', () => {
    expect(getDroppedFolderItems({ files: [] } as unknown as DataTransfer)).toBeNull()
  })

  it('returns every file item when one of them is a directory', () => {
    const file = new File(['x'], 'r1.cfg')
    const fileEntry = makeFileEntry(file)
    const directory = makeDirectoryEntry('configs', [])
    const dataTransfer = {
      items: [
        { kind: 'string', webkitGetAsEntry: () => null, getAsFile: () => null },
        { kind: 'file', webkitGetAsEntry: () => directory, getAsFile: () => null },
        { kind: 'file', webkitGetAsEntry: () => fileEntry, getAsFile: () => file },
      ],
      files: [file],
    } as unknown as DataTransfer

    expect(getDroppedFolderItems(dataTransfer)).toEqual([{ entry: directory }, { entry: fileEntry }])
  })
})

describe('collectDroppedFolderCandidates', () => {
  it('reads nested directories until each reader returns an empty batch', async () => {
    const onReadEntries = vi.fn()
    const leaf = makeDirectoryEntry('leaf', [makeFileEntry(new File(['x'], 'r5.cfg'))])
    const site = makeDirectoryEntry(
      'site',
      [...['r1.cfg', 'r2.cfg', 'r3.cfg', 'r4.cfg'].map((name) => makeFileEntry(new File(['x'], name))), leaf],
      { batchSize: 2, onReadEntries }
    )
    const root = makeDirectoryEntry('configs', [site, makeFileEntry(new File(['x'], 'core.cfg'))])
    const loose = new File(['x'], 'loose.cfg')

    const candidates = await collectDroppedFolderCandidates([{ entry: root }, { file: loose }])

    expect(candidates.map((entry) => entry.relativePath)).toEqual([
      'configs/site/r1.cfg',
      'configs/site/r2.cfg',
      'configs/site/r3.cfg',
      'configs/site/r4.cfg',
      'configs/site/leaf/r5.cfg',
      'configs/core.cfg',
      'loose.cfg',
    ])
    expect(candidates.map((entry) => entry.file.name)).toEqual([
      'r1.cfg',
      'r2.cfg',
      'r3.cfg',
      'r4.cfg',
      'r5.cfg',
      'core.cfg',
      'loose.cfg',
    ])
    expect(onReadEntries).toHaveBeenCalledTimes(4)
  })

  it('does not read hidden sub-folders of a dropped folder, but reads a dropped folder that is itself hidden', async () => {
    const onReadEntries = vi.fn()
    const root = makeDirectoryEntry('.configs', [
      makeFileEntry(new File(['x'], 'r1.cfg')),
      makeDirectoryEntry('.git', [makeFileEntry(new File(['x'], 'r9.cfg'))], { onReadEntries }),
      makeUnreadableDirectoryEntry('.svn'),
      makeDirectoryEntry('site', [makeFileEntry(new File(['x'], 'r2.cfg'))]),
    ])

    const candidates = await collectDroppedFolderCandidates([{ entry: root }])

    expect(candidates.map((entry) => entry.relativePath)).toEqual(['.configs/r1.cfg', '.configs/site/r2.cfg'])
    expect(onReadEntries).not.toHaveBeenCalled()
  })

  it('rejects when a directory cannot be read', async () => {
    await expect(collectDroppedFolderCandidates([{ entry: makeUnreadableDirectoryEntry('configs') }])).rejects.toMatchObject({
      name: 'NotReadableError',
    })
  })
})
