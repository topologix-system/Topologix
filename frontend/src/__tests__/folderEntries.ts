/**
 * Fake file system entries and drop data for folder upload tests; callbacks run asynchronously like in browsers
 */

export function makeFileWithPath(name: string, relativePath: string, content = 'hostname x\n') {
  const file = new File([content], name, { type: 'text/plain' })
  Object.defineProperty(file, 'webkitRelativePath', { value: relativePath })
  return file
}

export function makeFileEntry(file: File): FileSystemFileEntry {
  return {
    isFile: true,
    isDirectory: false,
    name: file.name,
    file: (success: FileCallback) => {
      void Promise.resolve().then(() => success(file))
    },
  } as unknown as FileSystemFileEntry
}

/** A directory whose reader returns at most `batchSize` entries per `readEntries` call, then an empty batch */
export function makeDirectoryEntry(
  name: string,
  children: FileSystemEntry[],
  { batchSize = 2, onReadEntries }: { batchSize?: number; onReadEntries?: () => void } = {}
): FileSystemDirectoryEntry {
  return {
    isFile: false,
    isDirectory: true,
    name,
    createReader: () => {
      let offset = 0
      return {
        readEntries: (success: FileSystemEntriesCallback) => {
          onReadEntries?.()
          const batch = children.slice(offset, offset + batchSize)
          offset += batch.length
          void Promise.resolve().then(() => success(batch))
        },
      }
    },
  } as unknown as FileSystemDirectoryEntry
}

/** A directory whose reader returns its entries only after `release` is called */
export function makePendingDirectoryEntry(name: string, children: FileSystemEntry[]) {
  let released = false
  const waiting: Array<() => void> = []
  const entry = {
    isFile: false,
    isDirectory: true,
    name,
    createReader: () => {
      let delivered = false
      return {
        readEntries: (success: FileSystemEntriesCallback) => {
          const deliver = () => {
            const batch = delivered ? [] : children
            delivered = true
            success(batch)
          }
          if (released) void Promise.resolve().then(deliver)
          else waiting.push(deliver)
        },
      }
    },
  } as unknown as FileSystemDirectoryEntry
  const release = () => {
    released = true
    waiting.splice(0).forEach((deliver) => deliver())
  }
  return { entry, release }
}

/** A directory whose reader fails */
export function makeUnreadableDirectoryEntry(name: string): FileSystemDirectoryEntry {
  return {
    isFile: false,
    isDirectory: true,
    name,
    createReader: () => ({
      readEntries: (_success: FileSystemEntriesCallback, failure?: ErrorCallback) => {
        void Promise.resolve().then(() => failure?.(new DOMException('Not readable', 'NotReadableError')))
      },
    }),
  } as unknown as FileSystemDirectoryEntry
}

/** Drop data whose items give the entries and whose `files` holds the top-level files */
export function makeDropData(entries: FileSystemEntry[], files: File[] = []) {
  return {
    items: entries.map((entry) => ({ kind: 'file', webkitGetAsEntry: () => entry, getAsFile: () => null })),
    files,
    types: ['Files'],
  }
}
