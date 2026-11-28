import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClientProvider } from '@tanstack/react-query'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
  makeDirectoryEntry,
  makeDropData,
  makeFileEntry,
  makeFileWithPath,
  makePendingDirectoryEntry,
  makeUnreadableDirectoryEntry,
} from '../__tests__/folderEntries'
import { createTestQueryClient, hashKeyed, makeAllData, makeVersionState, versioningUnavailable } from '../__tests__/versioning'
import { useAllNetworkData } from '../hooks/useNetwork'
import { networkAPI, snapshotAPI, validationAPI } from '../services/api'
import { useSnapshotStore } from '../store'
import { SnapshotManagement } from './SnapshotManagement'

vi.mock('react-i18next', async () => {
  const { translateEn } = await import('../__tests__/translateEn')
  return {
    useTranslation: () => ({
      t: (key: string, params?: Record<string, unknown>) =>
        key.startsWith('snapshots.folderUpload.') ? translateEn(key, params) : key,
    }),
  }
})

vi.mock('../components/ConfigFileEditor', () => ({
  ConfigFileEditor: ({
    draft,
    onDraftChange,
    onSave,
  }: {
    draft: string
    onDraftChange: (content: string) => void
    onSave: () => void
  }) => (
    <>
      <textarea aria-label="editor" value={draft} onChange={(event) => onDraftChange(event.target.value)} />
      <button type="button" onClick={onSave}>
        save editor
      </button>
    </>
  ),
}))
vi.mock('../components/AdvancedArtifactPanel', () => ({ AdvancedArtifactPanel: () => null }))
vi.mock('../components/SnapshotFolderCombobox', () => ({ SnapshotFolderCombobox: () => null }))
vi.mock('../components/validation/ParseResultDetails', () => ({ ParseResultSummaryCard: () => null }))
vi.mock('../components/SnapshotHistoryPanel', () => ({ SnapshotHistoryPanel: () => null }))

const NAME = 'snap-a'

function TopologyObserver() {
  const { data } = useAllNetworkData()
  return <p>{data ? `topology:${data.node_properties[0].node}` : 'topology:none'}</p>
}

function renderPage() {
  const queryClient = createTestQueryClient()
  const router = createMemoryRouter(
    [
      {
        path: '/snapshots',
        element: (
          <>
            <SnapshotManagement />
            <TopologyObserver />
          </>
        ),
      },
    ],
    { initialEntries: ['/snapshots'] }
  )
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
  return queryClient
}

describe('SnapshotManagement upload batch', () => {
  beforeEach(() => {
    useSnapshotStore.setState({ currentSnapshotName: NAME, isSnapshotActivationInProgress: false, activatingSnapshotName: null })
    vi.spyOn(snapshotAPI, 'list').mockResolvedValue([{ name: NAME, file_count: 0, created_at: '2026-01-01T00:00:00Z', size_bytes: 0 }])
    vi.spyOn(snapshotAPI, 'getFiles').mockResolvedValue([])
    vi.spyOn(validationAPI, 'getFileParseStatus').mockResolvedValue([])
    vi.spyOn(validationAPI, 'getInitIssues').mockResolvedValue([])
    vi.spyOn(validationAPI, 'getParseWarnings').mockResolvedValue([])
    vi.spyOn(snapshotAPI, 'getVersionState').mockRejectedValue(versioningUnavailable('database'))
  })

  afterEach(() => vi.restoreAllMocks())

  it('uploads three files with the real mutation, activates once with if_stale and sends one all-data request after it', async () => {
    const allData = vi
      .spyOn(networkAPI, 'getAllData')
      .mockResolvedValueOnce(hashKeyed(makeAllData('before'), { snapshotId: 'snapshot-id-1', contentHash: '', cacheStatus: 'bypass' }))
      .mockResolvedValue(hashKeyed(makeAllData('after'), { snapshotId: 'snapshot-id-1', contentHash: '', cacheStatus: 'bypass' }))
    const upload = vi.spyOn(snapshotAPI, 'uploadFile').mockImplementation(async (_name, file) => ({
      name: file.name,
      size_bytes: 1,
      modified_at: '2026-01-01T00:00:00Z',
      requires_reinitialize: true,
    }))
    const activate = vi.spyOn(snapshotAPI, 'activate').mockResolvedValue({
      status: 'success',
      network: 'net',
      snapshot: NAME,
      file_parse_status: [],
      init_issues: [],
      parse_warnings: [],
      initialization_result: {},
      parsed: true,
    })
    renderPage()

    expect(await screen.findByText('topology:before')).toBeInTheDocument()
    expect(allData).toHaveBeenCalledTimes(1)
    fireEvent.click(await screen.findByRole('button', { name: /Snapshot snap-a / }))

    const files = ['r1.cfg', 'r2.cfg', 'r3.cfg'].map((name) => new File(['hostname x\n'], name, { type: 'text/plain' }))
    fireEvent.change(screen.getByLabelText('snapshots.chooseFilesAria'), { target: { files } })

    await waitFor(() => expect(activate).toHaveBeenCalledTimes(1))
    expect(upload).toHaveBeenCalledTimes(3)
    expect(activate).toHaveBeenCalledWith(NAME, { if_stale: true })
    expect(await screen.findByText('topology:after')).toBeInTheDocument()
    expect(allData).toHaveBeenCalledTimes(2)
    expect(allData.mock.invocationCallOrder[1]).toBeGreaterThan(activate.mock.invocationCallOrder[0])
    await waitFor(() => expect(screen.getByLabelText('snapshots.chooseFilesAria')).toBeEnabled())
    await act(() => new Promise<void>((resolve) => setTimeout(resolve, 50)))
    expect(activate).toHaveBeenCalledTimes(1)
    expect(allData).toHaveBeenCalledTimes(2)
  })
})

describe('SnapshotManagement editor save', () => {
  beforeEach(() => {
    useSnapshotStore.setState({ currentSnapshotName: NAME, isSnapshotActivationInProgress: false, activatingSnapshotName: null })
    vi.spyOn(snapshotAPI, 'list').mockResolvedValue([{ name: NAME, file_count: 1, created_at: '2026-01-01T00:00:00Z', size_bytes: 12 }])
    vi.spyOn(snapshotAPI, 'getFiles').mockResolvedValue([{ name: 'r1.cfg', size_bytes: 12, modified_at: '2026-01-01T00:00:00Z' }])
    vi.spyOn(validationAPI, 'getFileParseStatus').mockResolvedValue([])
    vi.spyOn(validationAPI, 'getInitIssues').mockResolvedValue([])
    vi.spyOn(validationAPI, 'getParseWarnings').mockResolvedValue([])
    vi.spyOn(snapshotAPI, 'getVersionState').mockResolvedValue(makeVersionState())
    vi.spyOn(networkAPI, 'getAllData').mockResolvedValue(
      hashKeyed(makeAllData('n1'), { snapshotId: 'snapshot-id-1', contentHash: '', cacheStatus: 'bypass' })
    )
    vi.spyOn(snapshotAPI, 'getConfigFileContent').mockResolvedValue({
      content: 'hostname r1\n',
      sha256: 'a'.repeat(64),
      size_bytes: 12,
    })
  })

  afterEach(() => vi.restoreAllMocks())

  it('re-activates the current snapshot once with if_stale after an editor save', async () => {
    const save = vi.spyOn(snapshotAPI, 'updateConfigFileContent').mockResolvedValue({
      name: 'r1.cfg',
      size_bytes: 14,
      modified_at: '2026-01-02T00:00:00Z',
      requires_reinitialize: true,
    })
    const activate = vi.spyOn(snapshotAPI, 'activate').mockResolvedValue({
      status: 'success',
      network: 'net',
      snapshot: NAME,
      file_parse_status: [],
      init_issues: [],
      parse_warnings: [],
      initialization_result: {},
      parsed: false,
    })
    renderPage()

    fireEvent.click(await screen.findByRole('button', { name: /Snapshot snap-a / }))
    fireEvent.click(await screen.findByRole('button', { name: 'snapshots.configEditor.viewEditAria' }))
    fireEvent.change(await screen.findByRole('textbox', { name: 'editor' }), { target: { value: 'hostname r1b\n' } })
    fireEvent.click(screen.getByRole('button', { name: 'save editor' }))

    await waitFor(() => expect(activate).toHaveBeenCalledTimes(1))
    expect(save).toHaveBeenCalledWith({ name: NAME, filename: 'r1.cfg', content: 'hostname r1b\n', expectedSha256: 'a'.repeat(64) })
    expect(activate).toHaveBeenCalledWith(NAME, { if_stale: true })
    await act(() => new Promise<void>((resolve) => setTimeout(resolve, 50)))
    expect(activate).toHaveBeenCalledTimes(1)
  })
})

describe('SnapshotManagement folder upload', () => {
  const SKIPPED_REASON = '(hidden files and folders, and files other than .cfg, .conf, .txt and .log).'

  beforeEach(() => {
    useSnapshotStore.setState({ currentSnapshotName: NAME, isSnapshotActivationInProgress: false, activatingSnapshotName: null })
    vi.spyOn(snapshotAPI, 'list').mockResolvedValue([{ name: NAME, file_count: 0, created_at: '2026-01-01T00:00:00Z', size_bytes: 0 }])
    vi.spyOn(snapshotAPI, 'getFiles').mockResolvedValue([])
    vi.spyOn(validationAPI, 'getFileParseStatus').mockResolvedValue([])
    vi.spyOn(validationAPI, 'getInitIssues').mockResolvedValue([])
    vi.spyOn(validationAPI, 'getParseWarnings').mockResolvedValue([])
    vi.spyOn(snapshotAPI, 'getVersionState').mockRejectedValue(versioningUnavailable('database'))
    vi.spyOn(networkAPI, 'getAllData').mockResolvedValue(
      hashKeyed(makeAllData('n1'), { snapshotId: 'snapshot-id-1', contentHash: '', cacheStatus: 'bypass' })
    )
  })

  afterEach(() => vi.restoreAllMocks())

  const mockUpload = () =>
    vi.spyOn(snapshotAPI, 'uploadFile').mockImplementation(async (_name, file) => ({
      name: file.name,
      size_bytes: 1,
      modified_at: '2026-01-01T00:00:00Z',
      requires_reinitialize: false,
    }))

  const uploadedNames = (upload: ReturnType<typeof mockUpload>) => upload.mock.calls.map(([, file]) => file.name)

  const openSnapshot = async () => {
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: /Snapshot snap-a / }))
    return screen.getByLabelText('snapshots.chooseFolderAria') as HTMLInputElement
  }

  const dropOnUploadArea = (dataTransfer: unknown) =>
    fireEvent.drop(screen.getByRole('region', { name: 'File upload area' }), { dataTransfer })

  it('offers a folder picker with the same disabled state as the file picker', async () => {
    const folderInput = await openSnapshot()

    expect(folderInput.type).toBe('file')
    expect(folderInput.webkitdirectory).toBe(true)
    expect(folderInput).toBeEnabled()

    act(() => useSnapshotStore.setState({ isSnapshotActivationInProgress: true }))

    expect(folderInput).toBeDisabled()
    expect(screen.getByLabelText('snapshots.chooseFilesAria')).toBeDisabled()
  })

  it('sends the supported files of a chosen folder, including files in sub-folders, and reports the counts', async () => {
    const upload = mockUpload()
    const folderInput = await openSnapshot()

    const files = [
      makeFileWithPath('r1.cfg', 'configs/r1.cfg'),
      makeFileWithPath('r2.conf', 'configs/site-a/r2.conf'),
      makeFileWithPath('r3.txt', 'configs/site-a/rack/r3.txt'),
      makeFileWithPath('show.LOG', 'configs/show.LOG'),
      makeFileWithPath('notes.md', 'configs/notes.md'),
      makeFileWithPath('.DS_Store', 'configs/.DS_Store'),
      makeFileWithPath('._r1.cfg', 'configs/._r1.cfg'),
      makeFileWithPath('r9.cfg', 'configs/.git/r9.cfg'),
      makeFileWithPath('r8.cfg', 'configs/site-a/.svn/r8.cfg'),
    ]
    fireEvent.change(folderInput, { target: { files } })

    const notice = await screen.findByText(`Uploaded 4 files from the folder. Skipped: 5 ${SKIPPED_REASON}`)
    expect(notice.closest('[role="status"]')).not.toBeNull()
    expect(uploadedNames(upload)).toEqual(['r1.cfg', 'r2.conf', 'r3.txt', 'show.LOG'])
    expect(upload.mock.calls.every(([name]) => name === NAME)).toBe(true)
  })

  it('reports only the sent count when nothing was skipped', async () => {
    const upload = mockUpload()
    const folderInput = await openSnapshot()

    fireEvent.change(folderInput, { target: { files: [makeFileWithPath('r1.cfg', 'configs/r1.cfg')] } })

    expect(await screen.findByText('Uploaded 1 file from the folder.')).toBeInTheDocument()
    expect(uploadedNames(upload)).toEqual(['r1.cfg'])
  })

  it('sends nothing and lists at most ten duplicated names when sent files would share a name', async () => {
    const upload = mockUpload()
    const folderInput = await openSnapshot()

    const files = Array.from({ length: 12 }, (_, index) => index + 1).flatMap((number) => [
      makeFileWithPath(`r${number}.cfg`, `configs/site-a/r${number}.cfg`),
      makeFileWithPath(`r${number}.cfg`, `configs/site-b/r${number}.cfg`),
    ])
    files.push(makeFileWithPath('core.cfg', 'configs/core.cfg'), makeFileWithPath('core.cfg', 'configs/.git/core.cfg'))
    fireEvent.change(folderInput, { target: { files } })

    const names = Array.from({ length: 10 }, (_, index) => `r${index + 1}.cfg`).join(', ')
    expect(await screen.findByRole('alert')).toHaveTextContent(`its own name: ${names} and 2 more`)
    await act(() => new Promise<void>((resolve) => setTimeout(resolve, 20)))
    expect(upload).not.toHaveBeenCalled()
  })

  it('says so when the chosen folder has nothing to send', async () => {
    const upload = mockUpload()
    const folderInput = await openSnapshot()

    fireEvent.change(folderInput, {
      target: { files: [makeFileWithPath('.hidden.cfg', 'configs/.hidden.cfg'), makeFileWithPath('readme.md', 'configs/readme.md')] },
    })

    const message = await screen.findByText(/^The folder has no files to upload \(skipped: 2\)\./)
    expect(message.closest('[role="status"]')).not.toBeNull()
    expect(upload).not.toHaveBeenCalled()
  })

  it('clears the folder picker after each choice so the same folder can be chosen again', async () => {
    const upload = mockUpload()
    const folderInput = await openSnapshot()
    const valueSetter = vi.fn()
    Object.defineProperty(folderInput, 'value', { configurable: true, get: () => '', set: valueSetter })

    const files = [makeFileWithPath('r1.cfg', 'configs/r1.cfg')]
    fireEvent.change(folderInput, { target: { files } })
    await waitFor(() => expect(upload).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(folderInput).toBeEnabled())
    fireEvent.change(folderInput, { target: { files } })

    await waitFor(() => expect(upload).toHaveBeenCalledTimes(2))
    expect(valueSetter).toHaveBeenNthCalledWith(1, '')
    expect(valueSetter).toHaveBeenNthCalledWith(2, '')
  })

  it('collects the files of a dropped folder from nested directories, without hidden sub-folders, and sends the supported ones', async () => {
    const upload = mockUpload()
    await openSnapshot()

    const rack = makeDirectoryEntry('rack', [makeFileEntry(new File(['x'], 'r4.cfg')), makeFileEntry(new File(['x'], 'r4.bak'))])
    const site = makeDirectoryEntry(
      'site-a',
      [
        ...['r1.cfg', 'r2.cfg', 'r3.conf'].map((name) => makeFileEntry(new File(['x'], name))),
        rack,
        makeDirectoryEntry('.git', [makeFileEntry(new File(['x'], 'r9.cfg'))]),
      ],
      { batchSize: 2 }
    )
    const root = makeDirectoryEntry('configs', [site, makeFileEntry(new File(['x'], 'core.txt'))])
    dropOnUploadArea(makeDropData([root]))

    expect(await screen.findByText(`Uploaded 5 files from the folder. Skipped: 1 ${SKIPPED_REASON}`)).toBeInTheDocument()
    expect(uploadedNames(upload)).toEqual(['r1.cfg', 'r2.cfg', 'r3.conf', 'r4.cfg', 'core.txt'])
  })

  it('sends nothing when files in a dropped folder would share a name', async () => {
    const upload = mockUpload()
    await openSnapshot()

    const root = makeDirectoryEntry('configs', [
      makeDirectoryEntry('site-a', [makeFileEntry(new File(['x'], 'r1.cfg'))]),
      makeDirectoryEntry('site-b', [makeFileEntry(new File(['x'], 'r1.cfg'))]),
    ])
    dropOnUploadArea(makeDropData([root]))

    expect(await screen.findByRole('alert')).toHaveTextContent('its own name: r1.cfg')
    await act(() => new Promise<void>((resolve) => setTimeout(resolve, 20)))
    expect(upload).not.toHaveBeenCalled()
  })

  it('reports a dropped folder that cannot be read', async () => {
    const upload = mockUpload()
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    await openSnapshot()

    dropOnUploadArea(makeDropData([makeUnreadableDirectoryEntry('configs')]))

    expect(await screen.findByRole('alert')).toHaveTextContent('Could not read the dropped folder. Nothing was uploaded.')
    expect(consoleError).toHaveBeenCalledWith('[SnapshotManagement] Failed to read the dropped folder:', expect.anything())
    expect(upload).not.toHaveBeenCalled()
  })

  it('sends every dropped file unfiltered as before when no dropped item is a folder', async () => {
    const upload = mockUpload()
    await openSnapshot()

    const files = ['r1.cfg', 'notes.md', '.hidden.cfg'].map((name) => new File(['x'], name))
    dropOnUploadArea(makeDropData(files.map(makeFileEntry), files))

    await waitFor(() => expect(upload).toHaveBeenCalledTimes(3))
    expect(uploadedNames(upload)).toEqual(['r1.cfg', 'notes.md', '.hidden.cfg'])
    await act(() => new Promise<void>((resolve) => setTimeout(resolve, 20)))
    expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
  })

  it('sends the dropped files as before when the browser gives no drop items', async () => {
    const upload = mockUpload()
    await openSnapshot()

    const files = ['r1.cfg', 'r2.cfg'].map((name) => new File(['x'], name))
    dropOnUploadArea({ files })

    await waitFor(() => expect(upload).toHaveBeenCalledTimes(2))
    expect(uploadedNames(upload)).toEqual(['r1.cfg', 'r2.cfg'])
  })

  it('lists the original names of files that would be stored under the same name and sends nothing', async () => {
    const upload = mockUpload()
    const folderInput = await openSnapshot()

    fireEvent.change(folderInput, {
      target: {
        files: [
          makeFileWithPath('r1 core.cfg', 'configs/site-a/r1 core.cfg'),
          makeFileWithPath('r1_core.cfg', 'configs/site-b/r1_core.cfg'),
          makeFileWithPath('r2.cfg', 'configs/r2.cfg'),
        ],
      },
    })

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('its own name: ')
    expect(alert).toHaveTextContent('r1 core.cfg')
    expect(alert).toHaveTextContent('r1_core.cfg')
    expect(alert).not.toHaveTextContent('r2.cfg')
    await act(() => new Promise<void>((resolve) => setTimeout(resolve, 20)))
    expect(upload).not.toHaveBeenCalled()
  })

  it('shows the existing upload error and no folder notice when some uploads of a folder fail', async () => {
    const upload = vi.spyOn(snapshotAPI, 'uploadFile').mockImplementation(async (_name, file) => {
      if (file.name === 'r2.cfg') throw new Error('disk full')
      return { name: file.name, size_bytes: 1, modified_at: '2026-01-01T00:00:00Z', requires_reinitialize: false }
    })
    const folderInput = await openSnapshot()

    fireEvent.change(folderInput, {
      target: { files: [makeFileWithPath('r1.cfg', 'configs/r1.cfg'), makeFileWithPath('r2.cfg', 'configs/r2.cfg')] },
    })

    expect(await screen.findByRole('alert')).toHaveTextContent('disk full')
    await waitFor(() => expect(folderInput).toBeEnabled())
    await act(() => new Promise<void>((resolve) => setTimeout(resolve, 20)))
    expect(uploadedNames(upload)).toEqual(['r1.cfg', 'r2.cfg'])
    expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
  })

  it('shows a status while a dropped folder is being read', async () => {
    const upload = mockUpload()
    await openSnapshot()

    const pending = makePendingDirectoryEntry('configs', [makeFileEntry(new File(['x'], 'r1.cfg'))])
    dropOnUploadArea(makeDropData([pending.entry]))

    const reading = await screen.findByText('Reading the dropped folder...')
    expect(reading.closest('[role="status"]')).not.toBeNull()
    expect(upload).not.toHaveBeenCalled()

    act(() => pending.release())

    expect(await screen.findByText('Uploaded 1 file from the folder.')).toBeInTheDocument()
    expect(screen.queryByText('Reading the dropped folder...')).not.toBeInTheDocument()
  })

  it('refuses the upload of a dropped folder when an activation of the active snapshot starts during the read', async () => {
    const upload = mockUpload()
    await openSnapshot()

    const pending = makePendingDirectoryEntry('configs', [makeFileEntry(new File(['x'], 'r1.cfg'))])
    dropOnUploadArea(makeDropData([pending.entry]))
    await screen.findByText('Reading the dropped folder...')
    act(() => useSnapshotStore.setState({ isSnapshotActivationInProgress: true, activatingSnapshotName: NAME }))

    act(() => pending.release())

    expect(await screen.findByText('snapshots.fileChangeBusy')).toBeInTheDocument()
    await act(() => new Promise<void>((resolve) => setTimeout(resolve, 30)))
    expect(upload).not.toHaveBeenCalled()
    expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
  })

  it('uploads a dropped folder when an activation running at the drop finishes before the read ends', async () => {
    const upload = mockUpload()
    await openSnapshot()

    act(() => useSnapshotStore.setState({ isSnapshotActivationInProgress: true, activatingSnapshotName: NAME }))
    const pending = makePendingDirectoryEntry('configs', [makeFileEntry(new File(['x'], 'r1.cfg'))])
    dropOnUploadArea(makeDropData([pending.entry]))
    await screen.findByText('Reading the dropped folder...')
    act(() => useSnapshotStore.setState({ isSnapshotActivationInProgress: false, activatingSnapshotName: null }))

    act(() => pending.release())

    expect(await screen.findByText('Uploaded 1 file from the folder.')).toBeInTheDocument()
    expect(uploadedNames(upload)).toEqual(['r1.cfg'])
    expect(screen.queryByText('snapshots.fileChangeBusy')).not.toBeInTheDocument()
  })

  it('sends nothing when the page is left during the read of a dropped folder', async () => {
    const upload = mockUpload()
    await openSnapshot()

    const pending = makePendingDirectoryEntry('configs', [makeFileEntry(new File(['x'], 'r1.cfg'))])
    dropOnUploadArea(makeDropData([pending.entry]))
    await screen.findByText('Reading the dropped folder...')

    cleanup()
    pending.release()
    await new Promise<void>((resolve) => setTimeout(resolve, 30))

    expect(upload).not.toHaveBeenCalled()
  })

  describe('when another snapshot is selected', () => {
    const OTHER = 'snap-b'
    const snapshotSummary = (name: string) => ({ name, file_count: 0, created_at: '2026-01-01T00:00:00Z', size_bytes: 0 })
    const activationResult = (snapshot: string) => ({
      status: 'success' as const,
      network: 'net',
      snapshot,
      file_parse_status: [],
      init_issues: [],
      parse_warnings: [],
      initialization_result: {},
      parsed: true,
    })

    beforeEach(() => {
      vi.spyOn(snapshotAPI, 'list').mockResolvedValue([snapshotSummary(NAME), snapshotSummary(OTHER)])
    })

    const selectOther = () => fireEvent.click(screen.getByRole('button', { name: /Snapshot snap-b / }))

    it.each<[string, () => FileSystemEntry[]]>([
      ['readable', () => [makeFileEntry(new File(['x'], 'r1.cfg'))]],
      ['unreadable', () => [makeUnreadableDirectoryEntry('site')]],
    ])('during the read of a dropped folder that is %s, sends nothing and shows nothing', async (_kind, makeChildren) => {
      const activate = vi.spyOn(snapshotAPI, 'activate').mockResolvedValue(activationResult(OTHER))
      vi.spyOn(console, 'error').mockImplementation(() => {})
      const upload = mockUpload()
      await openSnapshot()

      const pending = makePendingDirectoryEntry('configs', makeChildren())
      dropOnUploadArea(makeDropData([pending.entry]))
      await screen.findByText('Reading the dropped folder...')

      selectOther()
      await waitFor(() => expect(activate).toHaveBeenCalledTimes(1))
      expect(activate.mock.calls[0][0]).toBe(OTHER)
      expect(screen.queryByText('Reading the dropped folder...')).not.toBeInTheDocument()

      act(() => pending.release())
      await act(() => new Promise<void>((resolve) => setTimeout(resolve, 30)))

      expect(upload).not.toHaveBeenCalled()
      expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
      expect(screen.queryByText('Could not read the dropped folder. Nothing was uploaded.')).not.toBeInTheDocument()
    })

    it('during the upload of a chosen folder, finishes the upload without showing its notice', async () => {
      useSnapshotStore.setState({ currentSnapshotName: null })
      const activate = vi.spyOn(snapshotAPI, 'activate').mockRejectedValue(new Error('activation failed'))
      vi.spyOn(console, 'error').mockImplementation(() => {})
      const finishUploads: Array<() => void> = []
      const upload = vi.spyOn(snapshotAPI, 'uploadFile').mockImplementation(
        (_name, file) =>
          new Promise((resolve) => {
            finishUploads.push(() =>
              resolve({ name: file.name, size_bytes: 1, modified_at: '2026-01-01T00:00:00Z', requires_reinitialize: false })
            )
          })
      )
      const folderInput = await openSnapshot()
      await waitFor(() => expect(activate).toHaveBeenCalledTimes(1))
      await waitFor(() => expect(folderInput).toBeEnabled())

      fireEvent.change(folderInput, { target: { files: [makeFileWithPath('r1.cfg', 'configs/r1.cfg')] } })
      await waitFor(() => expect(upload).toHaveBeenCalledTimes(1))
      expect(upload.mock.calls[0][0]).toBe(NAME)

      selectOther()
      await waitFor(() => expect(activate).toHaveBeenCalledTimes(2))
      expect(activate.mock.calls[1][0]).toBe(OTHER)

      await act(async () => finishUploads.forEach((finish) => finish()))
      await act(() => new Promise<void>((resolve) => setTimeout(resolve, 30)))

      expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
    })

    const NEW = 'snap-new'
    const READING = 'Reading the dropped folder...'

    const settle = () => act(() => new Promise<void>((resolve) => setTimeout(resolve, 30)))

    const selectSnapshot = async (name: string) => {
      fireEvent.click(screen.getByRole('button', { name: new RegExp(`Snapshot ${name} `) }))
      await waitFor(() => expect(useSnapshotStore.getState().currentSnapshotName).toBe(name))
      await waitFor(() => expect(screen.getByLabelText('snapshots.chooseFolderAria')).toBeEnabled())
    }

    const createSnapshot = async (name: string) => {
      fireEvent.click(screen.getByRole('button', { name: 'snapshots.newSnapshot' }))
      fireEvent.change(await screen.findByLabelText('snapshots.createDialog.nameLabel'), { target: { value: name } })
      fireEvent.click(screen.getByRole('button', { name: 'common.create' }))
      await waitFor(() => expect(snapshotAPI.create).toHaveBeenCalledTimes(1))
      await settle()
    }

    const deleteSnapshot = async (name: string) => {
      fireEvent.click(screen.getByRole('button', { name: `Delete snapshot ${name}` }))
      fireEvent.click(await screen.findByRole('button', { name: 'common.delete' }))
      await waitFor(() => expect(snapshotAPI.delete).toHaveBeenCalledWith(name))
      await settle()
    }

    const dropPendingFolder = async () => {
      const pending = makePendingDirectoryEntry('configs', [makeFileEntry(new File(['x'], 'r1.cfg'))])
      dropOnUploadArea(makeDropData([pending.entry]))
      await screen.findByText(READING)
      return pending
    }

    it('during the read of a dropped folder, sends nothing after selecting another snapshot and back', async () => {
      vi.spyOn(snapshotAPI, 'activate').mockImplementation(async (name) => activationResult(name))
      const upload = mockUpload()
      await openSnapshot()

      const pending = await dropPendingFolder()
      await selectSnapshot(OTHER)
      expect(screen.queryByText(READING)).not.toBeInTheDocument()
      await selectSnapshot(NAME)

      act(() => pending.release())
      await settle()

      expect(upload).not.toHaveBeenCalled()
      expect(screen.queryByText(READING)).not.toBeInTheDocument()
      expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
    })

    it('during the read of a dropped folder, removes the reading status and sends nothing after creating a snapshot', async () => {
      vi.spyOn(snapshotAPI, 'create').mockResolvedValue(snapshotSummary(NEW))
      const upload = mockUpload()
      await openSnapshot()

      const pending = await dropPendingFolder()
      await createSnapshot(NEW)
      expect(screen.getByRole('region', { name: 'File upload area' })).toBeInTheDocument()
      expect(screen.queryByText(READING)).not.toBeInTheDocument()

      act(() => pending.release())
      await settle()

      expect(upload).not.toHaveBeenCalled()
      expect(screen.queryByText(READING)).not.toBeInTheDocument()
      expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
    })

    it('removes the folder notice after creating a snapshot', async () => {
      vi.spyOn(snapshotAPI, 'create').mockResolvedValue(snapshotSummary(NEW))
      mockUpload()
      const folderInput = await openSnapshot()

      fireEvent.change(folderInput, { target: { files: [makeFileWithPath('r1.cfg', 'configs/r1.cfg')] } })
      await screen.findByText('Uploaded 1 file from the folder.')
      await createSnapshot(NEW)

      expect(screen.getByRole('region', { name: 'File upload area' })).toBeInTheDocument()
      expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
    })

    it('removes the folder notice when deleting the selected snapshot clears the selection', async () => {
      vi.spyOn(snapshotAPI, 'delete').mockResolvedValue({ name: NAME })
      vi.spyOn(snapshotAPI, 'activate').mockImplementation(async (name) => activationResult(name))
      mockUpload()
      const folderInput = await openSnapshot()

      fireEvent.change(folderInput, { target: { files: [makeFileWithPath('r1.cfg', 'configs/r1.cfg')] } })
      await screen.findByText('Uploaded 1 file from the folder.')
      await deleteSnapshot(NAME)

      expect(screen.queryByRole('region', { name: 'File upload area' })).not.toBeInTheDocument()
      await selectSnapshot(OTHER)
      expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
    })

    it('during the read of a dropped folder, sends nothing after deleting the snapshot and selecting the same name again', async () => {
      vi.spyOn(snapshotAPI, 'delete').mockResolvedValue({ name: NAME })
      vi.spyOn(snapshotAPI, 'activate').mockImplementation(async (name) => activationResult(name))
      const upload = mockUpload()
      await openSnapshot()

      const pending = await dropPendingFolder()
      await deleteSnapshot(NAME)
      expect(screen.queryByRole('region', { name: 'File upload area' })).not.toBeInTheDocument()
      await selectSnapshot(NAME)

      act(() => pending.release())
      await settle()

      expect(upload).not.toHaveBeenCalled()
      expect(screen.queryByText(READING)).not.toBeInTheDocument()
      expect(screen.queryByText(/from the folder/)).not.toBeInTheDocument()
    })
  })
})
