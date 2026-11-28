/**
 * Helpers for uploading the configuration files found in a folder chosen with the folder picker or dropped on the
 * upload area
 */

export const FOLDER_UPLOAD_ALLOWED_EXTENSIONS = ['.cfg', '.conf', '.txt', '.log'] as const

/** Number of duplicate file names listed in the duplicate-name error */
export const FOLDER_UPLOAD_DUPLICATE_LIST_LIMIT = 10

/**
 * A file found in a folder; `relativePath` starts with the name of the chosen or dropped folder, like
 * `File.webkitRelativePath`, and is just the file name for a file dropped next to a folder
 */
export interface FolderUploadCandidate {
  file: File
  relativePath: string
}

export type FolderUploadPlan =
  | { status: 'ready'; files: File[]; skippedCount: number }
  | { status: 'duplicates'; duplicateNames: string[]; skippedCount: number }
  | { status: 'empty'; skippedCount: number }

/** One dropped item: its file system entry, or the plain file when the browser gives no entry */
export type DroppedFolderItem = { entry: FileSystemEntry } | { file: File }

const fileNameCollator = new Intl.Collator(undefined, { numeric: true })

/** Characters that Python's `str.split()` treats as whitespace in an ASCII string */
const PYTHON_ASCII_WHITESPACE_CODES = new Set([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x1c, 0x1d, 0x1e, 0x1f, 0x20])

/**
 * The name under which the backend stores an uploaded file: Werkzeug 3.1 `secure_filename` on POSIX
 */
export function secureFilename(filename: string): string {
  const words = Array.from(filename.normalize('NFKD'))
    .filter((char) => char.charCodeAt(0) < 0x80)
    .map((char) => (char === '/' || PYTHON_ASCII_WHITESPACE_CODES.has(char.charCodeAt(0)) ? ' ' : char))
    .join('')
    .split(' ')
    .filter((word) => word !== '')
  return words
    .join('_')
    .replace(/[^A-Za-z0-9_.-]/g, '')
    .replace(/^[._]+|[._]+$/g, '')
}

/**
 * The name under which the backend stores an uploaded file whose name ends with an allowed extension. Browsers send
 * `"`, CR and LF in the multipart file name as `%22`, `%0D` and `%0A`, Werkzeug 3.1 `parse_options_header` turns
 * `\\`, `\"` and `%22` back into `\`, `"` and `"`, and the backend applies `secureFilename`; for such names this equals
 * `secureFilename` of the name with CR and LF escaped and `%22` turned into `"`.
 */
export const storedFilename = (fileName: string) =>
  secureFilename(fileName.replace(/\r/g, '%0D').replace(/\n/g, '%0A').replace(/%22/g, '"'))

const isHiddenName = (name: string) => name.startsWith('.')

const hasAllowedExtension = (fileName: string) => {
  const dotIndex = fileName.lastIndexOf('.')
  const extension = dotIndex >= 0 ? fileName.slice(dotIndex).toLowerCase() : ''
  return (FOLDER_UPLOAD_ALLOWED_EXTENSIONS as readonly string[]).includes(extension)
}

/**
 * Picks the files to upload from a folder: only `.cfg`, `.conf`, `.txt` and `.log` files, without hidden files and
 * without files inside hidden sub-folders of the chosen folder. Files are stored only by their `storedFilename`, so
 * kept files that would be stored under the same name are reported as duplicates, by their original names, instead
 * of being returned.
 */
export function planFolderUpload(candidates: readonly FolderUploadCandidate[]): FolderUploadPlan {
  const files: File[] = []
  const filesByStoredName = new Map<string, File[]>()
  let skippedCount = 0

  for (const { file, relativePath } of candidates) {
    const subFolderNames = relativePath.split('/').slice(1, -1)
    if (isHiddenName(file.name) || subFolderNames.some(isHiddenName) || !hasAllowedExtension(file.name)) {
      skippedCount += 1
      continue
    }
    files.push(file)
    const storedName = storedFilename(file.name)
    filesByStoredName.set(storedName, [...(filesByStoredName.get(storedName) ?? []), file])
  }

  const duplicateNames = Array.from(filesByStoredName)
    .filter(([, sameNameFiles]) => sameNameFiles.length > 1)
    .sort(([left], [right]) => fileNameCollator.compare(left, right))
    .flatMap(([, sameNameFiles]) => Array.from(new Set(sameNameFiles.map((file) => file.name))).sort(fileNameCollator.compare))

  if (duplicateNames.length > 0) return { status: 'duplicates', duplicateNames, skippedCount }
  if (files.length === 0) return { status: 'empty', skippedCount }
  return { status: 'ready', files, skippedCount }
}

/** Candidates for the files chosen with a `webkitdirectory` file input */
export const getFolderPickerCandidates = (files: readonly File[]): FolderUploadCandidate[] =>
  files.map((file) => ({ file, relativePath: file.webkitRelativePath || file.name }))

const isDirectoryEntry = (entry: FileSystemEntry): entry is FileSystemDirectoryEntry => entry.isDirectory

const isFileEntry = (entry: FileSystemEntry): entry is FileSystemFileEntry => entry.isFile

/**
 * Reads the dropped items; must run before the drop handler awaits anything, because the browser empties the
 * DataTransfer afterwards. Returns null when no dropped item is a directory.
 */
export function getDroppedFolderItems(dataTransfer: DataTransfer): DroppedFolderItem[] | null {
  const { items } = dataTransfer
  if (!items) return null

  const droppedItems: DroppedFolderItem[] = []
  let hasDirectory = false
  for (let index = 0; index < items.length; index += 1) {
    const item = items[index]
    if (item.kind !== 'file') continue

    const entry = typeof item.webkitGetAsEntry === 'function' ? item.webkitGetAsEntry() : null
    if (entry) {
      hasDirectory = hasDirectory || entry.isDirectory
      droppedItems.push({ entry })
      continue
    }

    const file = item.getAsFile()
    if (file) droppedItems.push({ file })
  }

  return hasDirectory ? droppedItems : null
}

const readDirectoryBatch = (reader: FileSystemDirectoryReader) =>
  new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject))

/** All entries of a directory; `readEntries` returns them in batches and an empty batch at the end */
const readAllDirectoryEntries = async (directory: FileSystemDirectoryEntry) => {
  const reader = directory.createReader()
  const entries: FileSystemEntry[] = []
  for (let batch = await readDirectoryBatch(reader); batch.length > 0; batch = await readDirectoryBatch(reader)) {
    entries.push(...batch)
  }
  return entries
}

const readEntryFile = (entry: FileSystemFileEntry) =>
  new Promise<File>((resolve, reject) => entry.file(resolve, reject))

const collectEntryCandidates = async (
  entry: FileSystemEntry,
  parentPath: string
): Promise<FolderUploadCandidate[]> => {
  const relativePath = parentPath ? `${parentPath}/${entry.name}` : entry.name
  if (isFileEntry(entry)) return [{ file: await readEntryFile(entry), relativePath }]
  if (!isDirectoryEntry(entry) || (parentPath !== '' && isHiddenName(entry.name))) return []

  const children = await readAllDirectoryEntries(entry)
  const nested = await Promise.all(children.map((child) => collectEntryCandidates(child, relativePath)))
  return nested.flat()
}

/**
 * Candidates for every file in the dropped items, including the files in nested directories; hidden sub-folders of
 * a dropped folder are not read
 */
export async function collectDroppedFolderCandidates(
  droppedItems: readonly DroppedFolderItem[]
): Promise<FolderUploadCandidate[]> {
  const nested = await Promise.all(
    droppedItems.map((item) =>
      'entry' in item ? collectEntryCandidates(item.entry, '') : [{ file: item.file, relativePath: item.file.name }]
    )
  )
  return nested.flat()
}
